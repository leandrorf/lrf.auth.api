using Lrf.Auth.Application.Users;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Logging;
using MimeKit;

namespace Lrf.Auth.Infrastructure.Mail;

/// <summary>Servidor SMTP (secao <c>Smtp</c>), como no reporting do expense.tracking. Sem <see cref="Host"/>, nada e enviado.</summary>
public sealed class SmtpOptions
{
    public const string SectionName = "Smtp";

    public string? Host { get; set; }

    public int Port { get; set; } = 25;

    public string From { get; set; } = "nao-responda@lrf.auth.local";

    public string? User { get; set; }

    public string? Password { get; set; }

    public bool UseTls { get; set; }
}

internal sealed class SmtpEmailSender(SmtpOptions options, ILogger<SmtpEmailSender> logger) : IEmailSender
{
    public async Task SendAsync(string to, string subject, string textBody, CancellationToken cancellationToken)
    {
        try
        {
            await SendCoreAsync(to, subject, textBody, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Sem o destinatario no log (dado pessoal); quem chama decide se a falha muda a resposta.
            logger.LogError(ex, "Falha no SMTP ({Host}:{Port}): e-mail '{Subject}' nao enviado.", options.Host, options.Port, subject);
            throw;
        }
    }

    private async Task SendCoreAsync(string to, string subject, string textBody, CancellationToken cancellationToken)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(options.From));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = textBody };

        using var client = new SmtpClient();
        // So registrado com Host configurado (DependencyInjection).
        await client.ConnectAsync(
            options.Host!, options.Port, options.UseTls ? SecureSocketOptions.StartTls : SecureSocketOptions.None, cancellationToken);
        if (!string.IsNullOrEmpty(options.User))
        {
            await client.AuthenticateAsync(options.User, options.Password ?? string.Empty, cancellationToken);
        }

        // MailKit 5: o envio recebe um pedido (SendRequest) com a mensagem, nao mais a mensagem direto.
        await client.SendAsync(new SendRequest(message), cancellationToken);
        await client.DisconnectAsync(quit: true, cancellationToken);
    }
}

/// <summary>Sem SMTP configurado: registra que o e-mail nao saiu (o link de recuperacao fica sem envio).</summary>
internal sealed class DisabledEmailSender(ILogger<DisabledEmailSender> logger) : IEmailSender
{
    public Task SendAsync(string to, string subject, string textBody, CancellationToken cancellationToken)
    {
        logger.LogWarning("Smtp:Host nao configurado: e-mail '{Subject}' nao enviado.", subject);
        return Task.CompletedTask;
    }
}
