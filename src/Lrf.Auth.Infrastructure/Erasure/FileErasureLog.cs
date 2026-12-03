using System.Globalization;
using Lrf.Auth.Application.Users;

namespace Lrf.Auth.Infrastructure.Erasure;

/// <summary>Registro das exclusoes (secao <c>Erasure</c>). Sem <see cref="LogPath"/>, nada e registrado.</summary>
public sealed class ErasureOptions
{
    public const string SectionName = "Erasure";

    /// <summary>Arquivo, fora dos bancos, que recebe uma linha por conta excluida: <c>&lt;id&gt; &lt;data UTC&gt;</c>.</summary>
    public string? LogPath { get; set; }
}

/// <summary>
/// BETA-6: uma linha por exclusao, so com o id e a data (sem e-mail), para a restauracao de um backup reaplicar o
/// comando <c>erase</c> de cada id. O arquivo so cresce; o primeiro campo de cada linha e o id.
/// </summary>
internal sealed class FileErasureLog(ErasureOptions options) : IErasureLog
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public async Task RecordAsync(Guid userId, DateTimeOffset erasedAtUtc, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(options.LogPath))
        {
            return;
        }

        var line = string.Create(CultureInfo.InvariantCulture, $"{userId:D} {erasedAtUtc.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}\n");
        await Gate.WaitAsync(cancellationToken);
        try
        {
            if (Path.GetDirectoryName(Path.GetFullPath(options.LogPath)) is { Length: > 0 } directory)
            {
                Directory.CreateDirectory(directory);
            }

            await File.AppendAllTextAsync(options.LogPath, line, cancellationToken);
        }
        finally
        {
            Gate.Release();
        }
    }
}
