using System.Buffers.Binary;
using System.Reflection;
using System.Reflection.Emit;

namespace Lrf.Auth.IntegrationTests.Architecture;

/// <summary>
/// DT-4: os tipos de que um tipo depende, lidos do codigo compilado por reflexao, sem biblioteca de terceiros.
/// Entram o tipo base, as interfaces, os atributos, os campos, as propriedades, os eventos, as assinaturas e as
/// variaveis locais dos metodos e os tipos, metodos e campos citados no IL (chamadas, <c>new</c>, <c>typeof</c>,
/// casts). Os tipos aninhados que o compilador gera para lambdas e metodos async sao tipos como os outros: quem
/// varre um namespace os encontra pelo <see cref="Assembly.GetTypes"/>.
/// </summary>
internal static class TypeDependencies
{
    private const BindingFlags Declared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    // Os opcodes de dois bytes comecam com 0xFE; o Value deles ja vem nesse formato (0xFE01, 0xFE02...).
    private static readonly Dictionary<short, OpCode> OpCodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(field => field.GetValue(null))
        .OfType<OpCode>()
        .GroupBy(opCode => opCode.Value)
        .ToDictionary(group => group.Key, group => group.First());

    public static IReadOnlySet<Type> Of(Type type)
    {
        var found = new HashSet<Type>();
        Add(found, type.BaseType);
        foreach (var contract in type.GetInterfaces())
        {
            Add(found, contract);
        }
        AddAttributes(found, type.GetCustomAttributesData());

        foreach (var field in type.GetFields(Declared))
        {
            Add(found, field.FieldType);
            AddAttributes(found, field.GetCustomAttributesData());
        }
        foreach (var property in type.GetProperties(Declared))
        {
            Add(found, property.PropertyType);
        }
        foreach (var handler in type.GetEvents(Declared))
        {
            Add(found, handler.EventHandlerType);
        }

        // Com Static, o GetConstructors traz tambem o construtor estatico (onde ficam os inicializadores).
        var methods = type.GetMethods(Declared).Cast<MethodBase>().Concat(type.GetConstructors(Declared));
        foreach (var method in methods)
        {
            if (method is MethodInfo info)
            {
                Add(found, info.ReturnType);
            }
            foreach (var parameter in method.GetParameters())
            {
                Add(found, parameter.ParameterType);
            }
            AddAttributes(found, method.GetCustomAttributesData());
            AddBody(found, method);
        }

        found.Remove(type);
        return found;
    }

    private static void AddBody(HashSet<Type> found, MethodBase method)
    {
        var body = method.GetMethodBody();
        if (body is null)
        {
            return;
        }
        foreach (var local in body.LocalVariables)
        {
            Add(found, local.LocalType);
        }

        var il = body.GetILAsByteArray();
        if (il is null)
        {
            return;
        }

        // Contexto generico para resolver tokens que citam os parametros do tipo (!0) ou do metodo (!!0).
        var typeArguments = method.DeclaringType is { IsGenericType: true } owner ? owner.GetGenericArguments() : null;
        var methodArguments = method is MethodInfo { IsGenericMethod: true } generic ? generic.GetGenericArguments() : null;

        var position = 0;
        while (position < il.Length)
        {
            short value = il[position++];
            if (value == 0xFE)
            {
                value = unchecked((short)(0xFE00 | il[position++]));
            }

            var opCode = OpCodesByValue[value];
            switch (opCode.OperandType)
            {
                case OperandType.InlineField:
                case OperandType.InlineMethod:
                case OperandType.InlineTok:
                case OperandType.InlineType:
                    var token = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(position));
                    AddMember(found, method.Module.ResolveMember(token, typeArguments, methodArguments));
                    position += 4;
                    break;
                case OperandType.InlineSwitch:
                    var targets = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(position));
                    position += 4 + (4 * targets);
                    break;
                default:
                    position += OperandSize(opCode.OperandType);
                    break;
            }
        }
    }

    private static int OperandSize(OperandType operand) => operand switch
    {
        OperandType.InlineNone => 0,
        OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
        OperandType.InlineVar => 2,
        OperandType.InlineI8 or OperandType.InlineR => 8,
        // InlineBrTarget, InlineI, InlineSig, InlineString e ShortInlineR.
        _ => 4,
    };

    private static void AddMember(HashSet<Type> found, MemberInfo? member)
    {
        switch (member)
        {
            case Type type:
                Add(found, type);
                break;
            case FieldInfo field:
                Add(found, field.DeclaringType);
                Add(found, field.FieldType);
                break;
            case MethodBase method:
                Add(found, method.DeclaringType);
                if (method is MethodInfo info)
                {
                    Add(found, info.ReturnType);
                    if (info.IsGenericMethod)
                    {
                        foreach (var argument in info.GetGenericArguments())
                        {
                            Add(found, argument);
                        }
                    }
                }
                foreach (var parameter in method.GetParameters())
                {
                    Add(found, parameter.ParameterType);
                }
                break;
        }
    }

    private static void AddAttributes(HashSet<Type> found, IEnumerable<CustomAttributeData> attributes)
    {
        foreach (var attribute in attributes)
        {
            Add(found, attribute.AttributeType);
        }
    }

    // Array, ponteiro e ref viram o tipo do elemento; List<Foo> vira List<> e Foo.
    private static void Add(HashSet<Type> found, Type? type)
    {
        while (type is { HasElementType: true })
        {
            type = type.GetElementType();
        }
        if (type is null || type.IsGenericParameter)
        {
            return;
        }
        if (type.IsGenericType && !type.IsGenericTypeDefinition)
        {
            foreach (var argument in type.GetGenericArguments())
            {
                Add(found, argument);
            }
            type = type.GetGenericTypeDefinition();
        }
        found.Add(type);
    }
}
