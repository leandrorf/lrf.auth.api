using Lrf.Auth.Domain.Common;

namespace Lrf.Auth.Api.Endpoints;

/// <summary>Traduz erros do dominio/aplicacao para status HTTP e problem details com o <c>code</c> estavel.</summary>
internal static class ErrorResults
{
    public static int StatusFor(Error error) => error.Type switch
    {
        ErrorType.Validation => StatusCodes.Status400BadRequest,
        ErrorType.Unauthorized => StatusCodes.Status401Unauthorized,
        ErrorType.Forbidden => StatusCodes.Status403Forbidden,
        ErrorType.NotFound => StatusCodes.Status404NotFound,
        ErrorType.Conflict => StatusCodes.Status409Conflict,
        _ => StatusCodes.Status500InternalServerError,
    };

    public static IResult Problem(Error error) => Results.Problem(
        title: error.Description,
        statusCode: StatusFor(error),
        extensions: new Dictionary<string, object?> { ["code"] = error.Code });
}
