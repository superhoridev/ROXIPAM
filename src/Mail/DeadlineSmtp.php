<?php

declare(strict_types=1);

namespace App\Mail;

use PHPMailer\PHPMailer\SMTP;

/**
 * PHPMailer's SMTP client held to one deadline for the whole conversation: every read, the TLS
 * handshake and each write get only the time that is left, so a server that drips one byte at a
 * time cannot keep a request open past SmtpTransport::TIMEOUT. It also remembers the step that
 * failed and its error, which PHPMailer would otherwise overwrite while it quits.
 */
final class DeadlineSmtp extends SMTP
{
    public string $stage = 'connect';
    /** @var array{error: string, detail: string, smtp_code: string, smtp_code_ex: string}|null */
    public ?array $failure = null;
    public string $failureStage = '';
    private bool $closing = false;

    public function __construct(private readonly float $deadline)
    {
    }

    public function remaining(): int
    {
        return max(1, (int) ceil($this->deadline - microtime(true)));
    }

    public function expired(): bool
    {
        return microtime(true) >= $this->deadline - 0.05;
    }

    public function connect($host, $port = null, $timeout = 30, $options = [])
    {
        $this->stage = 'connect';
        return parent::connect($host, $port, min((int) $timeout, $this->remaining()), $options);
    }

    /**
     * PHPMailer's startTLS() with the handshake held to the deadline: the time left is measured
     * after the server's reply to STARTTLS (which may itself come late), and the negotiation runs
     * non-blocking, since a blocking one waits for the connect timeout whatever the stream's is.
     */
    public function startTLS()
    {
        $this->stage = 'tls';
        if (!$this->sendCommand('STARTTLS', 'STARTTLS', 220)) {
            return false;
        }
        if (!is_resource($this->smtp_conn)) {
            return false;
        }
        if ((int) (stream_get_meta_data($this->smtp_conn)['unread_bytes'] ?? 0) > 0) {
            $this->setError('STARTTLS command failed', 'Unexpected data received before TLS negotiation');
            $this->close();
            return false;
        }
        if ($this->expired()) {
            $this->setError('timed out', 'the time limit for the whole conversation was reached before TLS negotiation');
            return false;
        }
        $conn = $this->smtp_conn;
        $method = STREAM_CRYPTO_METHOD_TLS_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
        set_error_handler(function (...$args) {
            return $this->errorHandler(...$args);
        });
        stream_set_blocking($conn, false);
        try {
            do {
                $ok = stream_socket_enable_crypto($conn, true, $method);
                if ($ok !== 0) {
                    break;
                }
                $left = $this->deadline - microtime(true);
                if ($left <= 0) {
                    break;
                }
                $r = [$conn];
                $w = $e = null;
                if (@stream_select($r, $w, $e, (int) $left, (int) (($left - (int) $left) * 1_000_000)) === false) {
                    break;
                }
            } while (true);
        } finally {
            if (is_resource($conn)) {
                stream_set_blocking($conn, true);
            }
            restore_error_handler();
        }
        if ($ok !== true && $this->expired()) {
            $this->setError('timed out', 'the time limit for the whole conversation was reached during TLS negotiation');
        }
        return $ok === true;
    }

    public function authenticate($username, $password, $authtype = null, $OAuth = null)
    {
        $this->stage = 'auth';
        $ok = parent::authenticate($username, $password, $authtype, $OAuth);
        $this->stage = 'sender';
        return $ok;
    }

    protected function sendCommand($command, $commandstring, $expect)
    {
        if (in_array($command, ['QUIT', 'RSET'], true)) {
            $this->closing = true;
            return parent::sendCommand($command, $commandstring, $expect);
        }
        $this->stage = match (true) {
            str_starts_with((string) $command, 'MAIL') => 'sender',
            $command === 'RCPT TO' => 'recipient',
            in_array($command, ['DATA', 'DATA END'], true) => 'data',
            $command === 'STARTTLS' => 'tls',
            in_array($command, ['AUTH', 'User & Password', 'Username', 'Password', 'CRAM-MD5'], true) || str_starts_with((string) $command, 'AUTH') => 'auth',
            in_array($command, ['EHLO', 'HELO'], true) => $this->stage === 'tls' ? 'tls' : 'hello',
            default => $this->stage,
        };
        return parent::sendCommand($command, $commandstring, $expect);
    }

    public function client_send($data, $command = '')
    {
        if (is_resource($this->smtp_conn)) {
            stream_set_timeout($this->smtp_conn, $this->remaining());
        }
        if ($this->expired()) {
            return false;
        }
        return parent::client_send($data, $command);
    }

    /**
     * Reads one reply, one byte per readable wake-up, so nothing blocks past the deadline: fgets(),
     * which PHPMailer uses, waits for a whole line and a server that drips a byte a second keeps it
     * waiting for ever. A reply ends at a line whose fourth character is not '-', as in PHPMailer.
     */
    protected function get_lines()
    {
        $data = '';
        $line = '';
        $conn = $this->smtp_conn;
        while (is_resource($conn) && !feof($conn) && strlen($data) < 65536) {
            $left = $this->deadline - microtime(true);
            if ($left <= 0) {
                $this->setError('timed out', 'the time limit for the whole conversation was reached');
                return '';
            }
            if ((int) (stream_get_meta_data($conn)['unread_bytes'] ?? 0) === 0) {
                $r = [$conn];
                $w = $e = null;
                $n = @stream_select($r, $w, $e, (int) $left, (int) (($left - (int) $left) * 1_000_000));
                if ($n === false) {
                    break;
                }
                if ($n === 0) {
                    continue;
                }
            }
            $ch = @fread($conn, 1);
            if ($ch === false || $ch === '') {
                if (feof($conn)) {
                    break;
                }
                continue;
            }
            $line .= $ch;
            if ($ch === "\n") {
                $data .= $line;
                $done = !isset($line[3]) || $line[3] === ' ' || $line[3] === "\r" || $line[3] === "\n";
                $line = '';
                if ($done) {
                    break;
                }
            }
        }
        return $data . $line;
    }

    protected function setError($message, $detail = '', $smtp_code = '', $smtp_code_ex = '')
    {
        parent::setError($message, $detail, $smtp_code, $smtp_code_ex);
        if ($message !== '' && !$this->closing && !str_starts_with((string) $message, 'Called ')) {
            $this->failure = ['error' => (string) $message, 'detail' => (string) $detail, 'smtp_code' => (string) $smtp_code, 'smtp_code_ex' => (string) $smtp_code_ex];
            $this->failureStage = $this->stage;
        }
    }
}
