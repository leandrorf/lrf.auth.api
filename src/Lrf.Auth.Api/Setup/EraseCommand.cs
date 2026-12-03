using Lrf.Auth.Application.Users;

namespace Lrf.Auth.Api.Setup;

/// <summary>
/// BETA-6: o comando <c>erase &lt;id&gt;</c> roda a mesma exclusao da pagina <c>/account/delete</c>, sem e-mail e sem
/// registrar de novo (a restauracao reaplica exclusoes ja registradas e avisadas). Idempotente: conta que nao existe
/// termina bem.
/// </summary>
public static class EraseCommand
{
    public const string Name = "erase";

    /// <summary>
    /// Tira o comando dos argumentos (o resto segue para a configuracao). Devolve o argumento do id, ou nulo sem comando.
    /// </summary>
    public static string? Parse(ref string[] args)
    {
        if (args.Length == 0 || !string.Equals(args[0], Name, StringComparison.Ordinal))
        {
            return null;
        }

        var id = args.Length > 1 ? args[1] : string.Empty;
        args = args.Skip(2).ToArray();
        return id;
    }

    public static async Task<int> RunAsync(IServiceProvider services, string idArgument, TextWriter output)
    {
        if (!Guid.TryParse(idArgument, out var userId))
        {
            await output.WriteLineAsync($"Uso: {Name} <id da conta>. '{idArgument}' nao e um id.");
            return 2;
        }

        using var scope = services.CreateScope();
        var deletion = await scope.ServiceProvider.GetRequiredService<DeleteAccountHandler>()
            .HandleAsync(userId, notify: false, record: false, CancellationToken.None);
        await output.WriteLineAsync(deletion.Existed ? $"Conta {userId} excluida." : $"Conta {userId} nao existe (nada a excluir).");
        return 0;
    }
}
