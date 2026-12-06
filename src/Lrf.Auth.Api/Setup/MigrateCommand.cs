using Microsoft.EntityFrameworkCore;

namespace Lrf.Auth.Api.Setup;

/// <summary>
/// Modo "so migrar", para varias replicas (Kubernetes): o estado do banco sai da subida do servidor.
/// <list type="bullet">
/// <item><c>migrate</c> aplica as migrations e o bootstrap declarativo e termina, sem subir o servidor. Roda num Job
/// antes da versao nova.</item>
/// <item><c>wait-migrations</c> espera ate o banco nao ter migration pendente e termina. Roda no init container das
/// replicas, que assim so sobem depois do Job.</item>
/// <item><c>Database:MigrateOnStartup=false</c> tira as migrations e o bootstrap da subida normal: varias replicas nao
/// disputam a criacao dos mesmos clientes. Sem a chave, o provedor faz os dois ao subir, como antes.</item>
/// </list>
/// </summary>
public static class MigrateCommand
{
    public const string ApplyName = "migrate";
    public const string WaitName = "wait-migrations";
    public const string OnStartupKey = "Database:MigrateOnStartup";

    public enum Mode { None, Apply, Wait }

    /// <summary>Tira o comando dos argumentos (o resto segue para a configuracao).</summary>
    public static Mode Parse(ref string[] args)
    {
        var mode = args.Length == 0 ? Mode.None : args[0] switch
        {
            ApplyName => Mode.Apply,
            WaitName => Mode.Wait,
            _ => Mode.None,
        };
        if (mode != Mode.None)
        {
            args = args.Skip(1).ToArray();
        }

        return mode;
    }

    /// <summary>Espera o banco ficar sem migration pendente. 0 quando fica; 1 quando o prazo acaba.</summary>
    public static async Task<int> WaitAsync(DbContext db, ILogger logger, TimeSpan timeout, TimeSpan interval)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (true)
        {
            try
            {
                var pending = (await db.Database.GetPendingMigrationsAsync()).ToList();
                if (pending.Count == 0)
                {
                    logger.LogInformation("Banco sem migration pendente.");
                    return 0;
                }

                logger.LogInformation("Esperando {Count} migrations (a primeira: {First}).", pending.Count, pending[0]);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Banco indisponivel. Retentando...");
            }

            if (DateTimeOffset.UtcNow + interval > deadline)
            {
                logger.LogError("As migrations nao foram aplicadas em {Timeout}.", timeout);
                return 1;
            }

            await Task.Delay(interval);
        }
    }
}
