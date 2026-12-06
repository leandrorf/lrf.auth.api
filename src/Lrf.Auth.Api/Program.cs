using Lrf.Auth.Api.Endpoints;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Infrastructure;
using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

// BETA-6 (ADR-0031 do budgetplus.api): "erase <id>" apaga uma conta e termina, sem subir o servidor. A restauracao de um
// backup roda o comando para cada id do registro de exclusoes (Erasure:LogPath).
var eraseUserId = EraseCommand.Parse(ref args);
// Modo "so migrar" (MigrateCommand): "migrate" e "wait-migrations" cuidam do banco e terminam, tambem sem servidor.
var migrateMode = MigrateCommand.Parse(ref args);

var builder = WebApplication.CreateBuilder(args);
builder.AddStructuredLogging();
builder.AddTelemetry();
builder.AddStandardHealthChecks()
    .AddDbContextCheck<AuthDbContext>("database", tags: [ObservabilitySetup.ReadyTag]);

builder.Services
    .AddAuthInfrastructure(builder.Configuration)
    .AddAuthServer(builder.Configuration, builder.Environment)
    .AddAdminValidation();
builder.Services.AddProviderSession(builder.Configuration);
builder.Services.AddClientCors();
builder.Services.AddTrustedProxies(builder.Configuration);
builder.Services.AddProviderRateLimiting(builder.Configuration);
builder.Services.AddAdminAuthorization();
// Enums como texto no JSON da API de administracao ("Public", "Confidential").
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter()));
builder.Services.AddProblemDetails();

var app = builder.Build();

switch (migrateMode)
{
    case MigrateCommand.Mode.Apply:
        await InitializeDatabaseAsync(app);
        await app.RunBootstrapAsync();
        app.Logger.LogInformation("Migrations e bootstrap aplicados.");
        return 0;
    case MigrateCommand.Mode.Wait:
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            return await MigrateCommand.WaitAsync(db, app.Logger, TimeSpan.FromMinutes(10), TimeSpan.FromSeconds(3));
        }
}

if (eraseUserId is not null)
{
    await InitializeDatabaseAsync(app);
    return await EraseCommand.RunAsync(app.Services, eraseUserId, Console.Out);
}

// Primeiro: o IP real do cliente (atras de proxy) e os cabecalhos de seguranca valem para tudo que vem depois.
app.UseHttpHardening();
app.UseCorrelationId();

// Antes da autenticacao: o preflight do /oauth/token e respondido aqui, sem chegar ao OpenIddict.
app.UseClientCors();

// Limite de requisicoes antes da autenticacao: o OpenIddict trata o /oauth/token dentro dela (IDP-12).
app.UseRateLimiter();

// O OpenIddict trata os pedidos do protocolo (discovery, JWKS, authorize, token) pelo middleware de
// autenticacao; o cookie de sessao tambem e lido aqui.
app.UseAuthentication();
app.UseAuthorization();

app.MapHealthEndpoints();
app.MapAccountEndpoints();
app.MapMfaEndpoints();
app.MapPasskeyEndpoints();
app.MapPasswordResetEndpoints();
app.MapAccountDeletionEndpoints();
app.MapOAuthEndpoints();
app.MapAdminEndpoints();

// Com a migration num Job (Database:MigrateOnStartup=false), a subida nao mexe no esquema nem no bootstrap.
if (app.Configuration.GetValue(MigrateCommand.OnStartupKey, true))
{
    await InitializeDatabaseAsync(app);
    await app.RunBootstrapAsync();
}

app.Run();
return 0;

static async Task InitializeDatabaseAsync(WebApplication app)
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

    if (db.Database.IsRelational())
    {
        await ApplyMigrationsWithRetryAsync(db, app.Logger);
    }
    else
    {
        await db.Database.EnsureCreatedAsync();
    }
}

static async Task ApplyMigrationsWithRetryAsync(AuthDbContext db, ILogger logger)
{
    const int maxAttempts = 10;
    for (var attempt = 1; attempt <= maxAttempts; attempt++)
    {
        try
        {
            await db.Database.MigrateAsync();
            return;
        }
        catch (Exception ex) when (attempt < maxAttempts)
        {
            logger.LogWarning(ex, "Banco indisponivel (tentativa {Attempt}/{Max}). Retentando...", attempt, maxAttempts);
            await Task.Delay(TimeSpan.FromSeconds(3));
        }
    }
}

// Necessario para WebApplicationFactory nos testes de integracao.
public partial class Program;
