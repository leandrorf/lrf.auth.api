using Lrf.Auth.Api.Setup;

namespace Lrf.Auth.IntegrationTests;

/// <summary>Os comandos do modo "so migrar" saem dos argumentos; o resto vai para a configuracao.</summary>
public sealed class MigrateCommandTests
{
    [Fact]
    public void Migrate_IsTakenOutOfTheArguments()
    {
        string[] args = ["migrate", "--Logging:LogLevel:Default=Warning"];
        Assert.Equal(MigrateCommand.Mode.Apply, MigrateCommand.Parse(ref args));
        Assert.Equal(["--Logging:LogLevel:Default=Warning"], args);
    }

    [Fact]
    public void WaitMigrations_IsTakenOutOfTheArguments()
    {
        string[] args = ["wait-migrations"];
        Assert.Equal(MigrateCommand.Mode.Wait, MigrateCommand.Parse(ref args));
        Assert.Empty(args);
    }

    [Fact]
    public void Server_KeepsItsArguments()
    {
        string[] server = ["--urls", "http://+:8080"];
        Assert.Equal(MigrateCommand.Mode.None, MigrateCommand.Parse(ref server));
        Assert.Equal(["--urls", "http://+:8080"], server);

        string[] none = [];
        Assert.Equal(MigrateCommand.Mode.None, MigrateCommand.Parse(ref none));
    }
}
