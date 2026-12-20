<?php

declare(strict_types=1);

namespace App\Mail;

use App\Support\Throttle;
use PHPMailer\PHPMailer\Exception as PHPMailerException;
use PHPMailer\PHPMailer\PHPMailer;

/**
 * Sends through the configured relay with PHPMailer, synchronously and within MAIL_TIMEOUT seconds (default
 * TIMEOUT) for the whole conversation (DeadlineSmtp). TLS certificates are verified against the system CA store
 * and the host name unless the administrator turned verification off. PHPMailer's debug output stays
 * off, and every failure becomes a MailError whose text has been through Scrub with the username and
 * password, so a 535 that echoes them never reaches an answer, the audit log or the PHP log.
 */
final class SmtpTransport implements Transport
{
    public const TIMEOUT = 15;

    /** @param array{host: string, port: int, encryption: string, verify_tls: bool, username: string, from_address: string, from_name: string} $cfg */
    public function __construct(private readonly array $cfg, private readonly string $password, private readonly int $timeout = self::TIMEOUT)
    {
    }

    /** The relay of $scope (SmtpConfig::MAIN or a tenant id), as saved. */
    public static function fromSettings(int $scope = SmtpConfig::MAIN): self
    {
        $cfg = SmtpConfig::load($scope);
        if (!SmtpConfig::configured($cfg)) {
            throw new MailError('not_configured', $scope === SmtpConfig::MAIN
                ? 'Mail is not set up: a super-admin enters the SMTP server under System settings > Main SMTP'
                : "This organisation's SMTP is not set up: an admin enters it under Settings > Mail");
        }
        $password = SmtpConfig::password($cfg);
        if ($password === null) {
            throw new MailError('config', 'The stored SMTP password of ' . SmtpConfig::label($scope) . ' cannot be decrypted; ' . SmtpConfig::where($scope) . ' again');
        }
        return new self($cfg, $password, self::timeout());
    }

    /** MAIL_TIMEOUT in .env (1-60 seconds), else TIMEOUT. */
    public static function timeout(): int
    {
        $t = filter_var(env('MAIL_TIMEOUT', self::TIMEOUT), FILTER_VALIDATE_INT);
        return $t === false ? self::TIMEOUT : max(1, min(60, $t));
    }

    /** The tenant whose own relay this is, null for the Main SMTP. */
    private function tenant(): ?int
    {
        $scope = (int) ($this->cfg['scope'] ?? SmtpConfig::MAIN);
        return $scope === SmtpConfig::MAIN ? null : $scope;
    }

    public function send(Message $message): void
    {
        $secrets = [$this->cfg['username'], $this->password];
        if (filter_var($message->to, FILTER_VALIDATE_EMAIL) === false) {
            throw new MailError('recipient', 'The recipient address is not valid');
        }
        $tenant = $this->tenant();
        $connectTo = $this->cfg['host'];
        if ($tenant !== null) {
            $retry = Throttle::lockedFor('smtp-tenant-fail', (string) $tenant);
            if ($retry > 0) {
                throw new MailError('connect', "This organisation's SMTP is paused for " . Throttle::minutes($retry) . ' minute(s) after repeated failures to reach it; check the host, port and encryption under Settings > Mail');
            }
            $egress = SmtpEgress::check($this->cfg['host'], $this->cfg['port']);
            if (!$egress['ok']) {
                Throttle::fail('smtp-tenant-fail', (string) $tenant);
                throw new MailError('config', $egress['error']);
            }
            $connectTo = $egress['address'];
        }
        try {
            $this->deliver($message, $connectTo, $secrets);
        } catch (MailError $e) {
            if ($tenant !== null && in_array($e->category, ['connect', 'timeout'], true)) {
                Throttle::fail('smtp-tenant-fail', (string) $tenant);
            }
            throw $e;
        }
    }

    /** @param list<string> $secrets */
    private function deliver(Message $message, string $connectTo, array $secrets): void
    {
        $smtp = new DeadlineSmtp(microtime(true) + $this->timeout);
        $mail = new PHPMailer(true);
        $mail->setSMTPInstance($smtp);
        $mail->isSMTP();
        $mail->SMTPDebug = 0;
        $mail->Debugoutput = static function (): void {
        };
        $mail->Host = str_contains($connectTo, ':') ? '[' . $connectTo . ']' : $connectTo;
        $mail->Port = $this->cfg['port'];
        $mail->Timeout = $this->timeout;
        $mail->SMTPKeepAlive = false;
        $mail->CharSet = PHPMailer::CHARSET_UTF8;
        $mail->Encoding = PHPMailer::ENCODING_QUOTED_PRINTABLE;
        $mail->XMailer = ' ';
        $mail->Hostname = strtolower((string) substr((string) strrchr($this->cfg['from_address'], '@'), 1)) ?: 'localhost';
        $mail->SMTPAutoTLS = false;
        $mail->SMTPSecure = match ($this->cfg['encryption']) {
            'tls' => PHPMailer::ENCRYPTION_SMTPS,
            'starttls' => PHPMailer::ENCRYPTION_STARTTLS,
            default => '',
        };
        $mail->SMTPOptions = ['ssl' => $this->cfg['verify_tls']
            ? ['verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false, 'peer_name' => $this->cfg['host'], 'SNI_enabled' => true]
            : ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true, 'peer_name' => $this->cfg['host'], 'SNI_enabled' => true]];
        if ($this->cfg['username'] !== '') {
            $mail->SMTPAuth = true;
            $mail->Username = $this->cfg['username'];
            $mail->Password = $this->password;
        }

        try {
            $mail->setFrom($this->cfg['from_address'], $this->cfg['from_name'], false);
            $mail->addAddress($message->to);
            $mail->isHTML(true);
            $mail->Subject = $message->subject;
            $mail->Body = $message->html;
            $mail->AltBody = $message->text;
            $mail->send();
        } catch (PHPMailerException $e) {
            throw $this->explain($smtp, $e->getMessage(), $secrets);
        } catch (MailError $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new MailError('other', 'Sending failed: ' . Scrub::text($e->getMessage(), $secrets));
        } finally {
            $mail->smtpClose();
        }
    }

    /** @param list<string> $secrets */
    private function explain(DeadlineSmtp $smtp, string $fallback, array $secrets): MailError
    {
        $where = $this->cfg['host'] . ':' . $this->cfg['port'];
        $err = $smtp->failure;
        $stage = $err !== null ? $smtp->failureStage : $smtp->stage;
        $code = $err['smtp_code'] ?? '';
        $detail = Scrub::text(trim(($err['detail'] ?? '') !== '' ? (string) $err['detail'] : (string) ($err['error'] ?? $fallback)), $secrets);
        $detail = trim((string) preg_replace(['/\b[a-z_]+\(\): /', '/^SSL operation failed with code \d+\. OpenSSL Error messages: /'], '', $detail));
        $said = $detail !== '' ? ': ' . $detail : '';
        $codeText = $code !== '' && $code !== '0' && ctype_digit($code) && strlen($code) === 3 ? " ({$code})" : '';
        if ($this->tenant() !== null && ($smtp->expired() || in_array($stage, ['connect', 'hello'], true))) {
            error_log("roxipam: tenant {$this->tenant()} SMTP {$where} failed while " . self::doing($stage) . ($detail !== '' ? ": {$detail}" : ''));
            return new MailError('connect', "Could not reach {$where} as an SMTP server within " . $this->timeout . ' seconds: no connection, no answer or no SMTP greeting. Check the host, port and encryption');
        }
        if ($smtp->expired() || preg_match('/timed? ?out/i', $detail)) {
            return new MailError('timeout', "No answer from {$where} within " . $this->timeout . ' seconds (while ' . self::doing($stage) . ')');
        }
        if (preg_match('/certificate|ssl|tls|crypto|handshake/i', $detail) || $stage === 'tls') {
            return new MailError('tls', "TLS with {$where} failed{$said}. Check the encryption setting and that the certificate is valid for '{$this->cfg['host']}'", $code);
        }
        return match ($stage) {
            'connect' => new MailError('connect', "Could not connect to {$where}{$said}", $code),
            'hello' => new MailError('connect', "{$where} refused the greeting{$codeText}{$said}", $code),
            'auth' => new MailError('auth', "The server refused the username or password{$codeText}{$said}", $code),
            'sender' => new MailError('sender', "The server refused the sender address {$this->cfg['from_address']}{$codeText}{$said}", $code),
            'recipient' => new MailError('recipient', "The server refused the recipient{$codeText}{$said}", $code),
            'data' => new MailError('data', "The server refused the message{$codeText}{$said}", $code),
            default => new MailError('other', 'Sending failed' . $codeText . $said, $code),
        };
    }

    private static function doing(string $stage): string
    {
        return match ($stage) {
            'connect' => 'connecting',
            'tls' => 'starting TLS',
            'auth' => 'signing in',
            'sender', 'recipient' => 'sending the envelope',
            'data' => 'sending the message',
            default => 'greeting the server',
        };
    }
}
