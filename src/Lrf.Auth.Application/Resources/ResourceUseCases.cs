using Lrf.Auth.Application.Abstractions;
using Lrf.Auth.Domain.Common;
using Lrf.Auth.Domain.Resources;

namespace Lrf.Auth.Application.Resources;

public sealed record ScopeDefinition(string? Name, string? DisplayName = null, string? Description = null);

public sealed record CreateResourceCommand(
    string? Name,
    string? Audience,
    string? DisplayName,
    string? Description,
    IReadOnlyList<ScopeDefinition> Scopes);

public sealed record ResourceSummary(Guid Id, string Name, string Audience, string DisplayName, IReadOnlyList<string> Scopes)
{
    public static ResourceSummary From(ApiResource resource) => new(
        resource.Id,
        resource.Name,
        resource.Audience,
        resource.DisplayName,
        resource.Scopes.Select(s => s.Name).Order(StringComparer.Ordinal).ToList());
}

/// <summary>Cadastra uma API como recurso, com a audiencia e os escopos dela (IDP-4).</summary>
public sealed class CreateResourceHandler(IResourceRepository resources, IUnitOfWork unitOfWork, TimeProvider timeProvider)
{
    public async Task<Result<ResourceSummary>> HandleAsync(CreateResourceCommand command, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var created = ApiResource.Create(command.Name, command.Audience, command.DisplayName, command.Description, now);
        if (created.IsFailure)
        {
            return Result.Failure<ResourceSummary>(created.Error);
        }

        var resource = created.Value;
        foreach (var scope in command.Scopes)
        {
            var added = resource.AddScope(scope.Name, scope.DisplayName, scope.Description, now);
            if (added.IsFailure)
            {
                return Result.Failure<ResourceSummary>(added.Error);
            }
        }

        if (await resources.ExistsByNameOrAudienceAsync(resource.Name, resource.Audience, cancellationToken))
        {
            return Result.Failure<ResourceSummary>(Error.Conflict(
                "resource.already_exists", $"Ja existe um recurso com o nome '{resource.Name}' ou a audiencia '{resource.Audience}'."));
        }

        var taken = await resources.FindTakenScopeNamesAsync(resource.Scopes.Select(s => s.Name).ToList(), cancellationToken);
        if (taken.Count > 0)
        {
            return Result.Failure<ResourceSummary>(ScopeInUse(taken));
        }

        await resources.AddAsync(resource, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return ResourceSummary.From(resource);
    }

    internal static Error ScopeInUse(IEnumerable<string> names) => Error.Conflict(
        "scope.in_use",
        $"Escopo ja pertence a outro recurso: {string.Join(", ", names.Order(StringComparer.Ordinal))}. Um escopo pertence a um recurso so.");
}

public sealed record UpdateResourceCommand(string ResourceName, string? DisplayName, string? Description);

/// <summary>Altera nome de exibicao e descricao de um recurso (IDP-8).</summary>
public sealed class UpdateResourceHandler(IResourceRepository resources, IUnitOfWork unitOfWork, TimeProvider timeProvider)
{
    public async Task<Result<ResourceSummary>> HandleAsync(UpdateResourceCommand command, CancellationToken cancellationToken)
    {
        var resource = await resources.GetByNameAsync(command.ResourceName, cancellationToken);
        if (resource is null)
        {
            return Result.Failure<ResourceSummary>(ResourceErrors.NotFound(command.ResourceName));
        }

        var updated = resource.UpdateDetails(command.DisplayName, command.Description, timeProvider.GetUtcNow());
        if (updated.IsFailure)
        {
            return Result.Failure<ResourceSummary>(updated.Error);
        }

        await unitOfWork.SaveChangesAsync(cancellationToken);
        return ResourceSummary.From(resource);
    }
}

/// <summary>
/// Remove um escopo do recurso (IDP-8). A partir dai ele e <c>invalid_scope</c> em qualquer pedido, mesmo de app que
/// ainda tenha a permissao; tokens ja emitidos continuam com ele ate vencer.
/// </summary>
public sealed class RemoveScopeHandler(IResourceRepository resources, IUnitOfWork unitOfWork, TimeProvider timeProvider)
{
    public async Task<Result<ResourceSummary>> HandleAsync(string resourceName, string scopeName, CancellationToken cancellationToken)
    {
        var resource = await resources.GetByNameAsync(resourceName, cancellationToken);
        if (resource is null)
        {
            return Result.Failure<ResourceSummary>(ResourceErrors.NotFound(resourceName));
        }

        var removed = resource.RemoveScope(scopeName, timeProvider.GetUtcNow());
        if (removed.IsFailure)
        {
            return Result.Failure<ResourceSummary>(removed.Error);
        }

        await unitOfWork.SaveChangesAsync(cancellationToken);
        return ResourceSummary.From(resource);
    }
}

public static class ResourceErrors
{
    public static Error NotFound(string name) => Error.NotFound("resource.not_found", $"Recurso '{name}' nao encontrado.");
}

public sealed record AddScopeCommand(string? ResourceName, ScopeDefinition Scope);

/// <summary>Acrescenta um escopo a um recurso existente (IDP-4).</summary>
public sealed class AddScopeHandler(IResourceRepository resources, IUnitOfWork unitOfWork, TimeProvider timeProvider)
{
    public async Task<Result<ResourceSummary>> HandleAsync(AddScopeCommand command, CancellationToken cancellationToken)
    {
        var resource = await resources.GetByNameAsync(command.ResourceName?.Trim() ?? string.Empty, cancellationToken);
        if (resource is null)
        {
            return Result.Failure<ResourceSummary>(ResourceErrors.NotFound(command.ResourceName ?? string.Empty));
        }

        var added = resource.AddScope(command.Scope.Name, command.Scope.DisplayName, command.Scope.Description, timeProvider.GetUtcNow());
        if (added.IsFailure)
        {
            return Result.Failure<ResourceSummary>(added.Error);
        }

        var taken = await resources.FindTakenScopeNamesAsync([added.Value.Name], cancellationToken);
        if (taken.Count > 0)
        {
            return Result.Failure<ResourceSummary>(CreateResourceHandler.ScopeInUse(taken));
        }

        await unitOfWork.SaveChangesAsync(cancellationToken);
        return ResourceSummary.From(resource);
    }
}
