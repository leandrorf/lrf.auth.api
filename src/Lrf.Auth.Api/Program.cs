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
app.MapOAuthEndpoints();
app.MapAdminEndpoints();

await InitializeDatabaseAsync(app);
await app.RunBootstrapAsync();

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
