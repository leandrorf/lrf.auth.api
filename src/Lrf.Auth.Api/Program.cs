using Lrf.Auth.Api.Endpoints;
using Lrf.Auth.Api.Setup;
using Lrf.Auth.Infrastructure;
using Lrf.Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.AddStructuredLogging();
builder.AddTelemetry();
builder.AddStandardHealthChecks()
    .AddDbContextCheck<AuthDbContext>("database", tags: [ObservabilitySetup.ReadyTag]);

builder.Services
    .AddAuthInfrastructure(builder.Configuration)
    .AddAuthServer(builder.Configuration, builder.Environment);
builder.Services.AddProviderSession(builder.Configuration);
builder.Services.AddClientCors();
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();

var app = builder.Build();

app.UseCorrelationId();

// Antes da autenticacao: o preflight do /oauth/token e respondido aqui, sem chegar ao OpenIddict.
app.UseClientCors();

// O OpenIddict trata os pedidos do protocolo (discovery, JWKS, authorize, token) pelo middleware de
// autenticacao; o cookie de sessao tambem e lido aqui.
app.UseAuthentication();
app.UseAuthorization();

app.MapHealthEndpoints();
app.MapAccountEndpoints();
app.MapOAuthEndpoints();

await InitializeDatabaseAsync(app);

app.Run();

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
