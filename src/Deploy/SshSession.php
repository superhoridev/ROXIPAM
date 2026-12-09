<?php

namespace App\Deploy;

use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Exception\NoKeyLoadedException;
use phpseclib3\Net\SSH2;

/**
 * One SSH connection to a deploy target. Key and password methods connect directly; the
 * Tailscale method tunnels through `tailscale nc` on this server, so the node's Tailscale SSH
 * server authenticates us by tailnet identity and no secret is needed.
 */
final class SshSession
{
    public const METHODS = ['key', 'password', 'tailscale'];

    private SSH2 $ssh;
    /** @var resource|null */
    private $proc = null;
    /** @var resource|null */
    private $procErr = null;
    private string $procStderr = '';
    private string $privilege = 'root';
    private ?string $sudoPassword = null;

    private function __construct(private string $method, private string $host, private int $port)
    {
    }

    public static function connect(string $method, string $host, int $port, int $timeout = 15): self
    {
        $s = new self($method, $host, $port);
        try {
            if ($method === 'tailscale') {
                $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
                if ($pair === false) {
                    throw new DeployError('connect_failed', 'Could not create a socket pair for tailscale nc');
                }
                $bin = Tailnet::binary();
                $s->proc = @proc_open([$bin, 'nc', $host, (string) $port], [0 => $pair[1], 1 => $pair[1], 2 => ['pipe', 'w']], $pipes);
                fclose($pair[1]);
                if (!is_resource($s->proc)) {
                    throw new DeployError('connect_failed', "Could not run {$bin} nc");
                }
                $s->procErr = $pipes[2];
                stream_set_blocking($s->procErr, false);
                $s->ssh = new SSH2($pair[0], $port, $timeout);
            } else {
                $s->ssh = new SSH2($host, $port, $timeout);
            }
            $s->ssh->setTimeout($timeout);
        } catch (DeployError $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw $s->translate($e, 'connect_failed', "Could not connect to {$host}:{$port}");
        }
        return $s;
    }

    /** @return array{type:string, fingerprint:string} OpenSSH-style SHA256 fingerprint of the server host key */
    public function hostKey(): array
    {
        try {
            $key = $this->ssh->getServerPublicHostKey();
        } catch (\Throwable $e) {
            throw $this->translate($e, 'connect_failed', "SSH handshake with {$this->host}:{$this->port} failed");
        }
        if (!is_string($key) || !str_contains($key, ' ')) {
            throw $this->translate(null, 'connect_failed', "SSH handshake with {$this->host}:{$this->port} failed");
        }
        [$type, $blob] = explode(' ', $key, 2);
        $raw = base64_decode($blob, true);
        return ['type' => $type, 'fingerprint' => 'SHA256:' . rtrim(base64_encode(hash('sha256', (string) $raw, true)), '=')];
    }

    public function login(string $user, array $secrets): void
    {
        try {
            if ($this->method === 'key') {
                try {
                    $key = PublicKeyLoader::loadPrivateKey((string) ($secrets['private_key'] ?? ''), ($secrets['passphrase'] ?? '') !== '' ? $secrets['passphrase'] : false);
                } catch (NoKeyLoadedException) {
                    throw new DeployError('bad_key', 'The private key could not be read (wrong passphrase, or not an OpenSSH/PEM/PuTTY private key)');
                }
                $ok = $this->ssh->login($user, $key);
            } elseif ($this->method === 'password') {
                $ok = $this->ssh->login($user, (string) ($secrets['password'] ?? ''));
            } else {
                $ok = $this->ssh->login($user);
            }
        } catch (DeployError $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw $this->translate($e, 'auth_failed', "SSH login as {$user} failed");
        }
        if (!$ok) {
            throw $this->translate(null, 'auth_failed', match ($this->method) {
                'key' => "The server rejected the key for {$user}",
                'password' => "The server rejected the password for {$user}",
                default => "Tailscale SSH did not let {$user} in",
            });
        }
        $this->sudoPassword = ($secrets['sudo_password'] ?? '') !== '' ? $secrets['sudo_password']
            : ($this->method === 'password' ? (string) ($secrets['password'] ?? '') : null);
    }

    /** Works out how to become root: already root, passwordless sudo, or sudo with the password. */
    public function resolvePrivilege(string $user): string
    {
        $uid = trim($this->capture('id -u'));
        if ($uid === '0') {
            return $this->privilege = 'root';
        }
        if ($this->rawRun('sudo -n true 2>&1', '') === 0) {
            return $this->privilege = 'sudo-nopasswd';
        }
        if ($this->sudoPassword === null || $this->sudoPassword === '') {
            throw new DeployError('sudo_required', "{$user} is not root and sudo asks for a password. Use the password method, add a sudo password, or allow passwordless sudo for {$user}.");
        }
        if ($this->rawRun("sudo -k -S -p '' true 2>/dev/null", $this->sudoPassword . "\n") !== 0) {
            throw new DeployError('sudo_failed', "sudo refused the password for {$user} (wrong password, or {$user} is not in sudoers)");
        }
        return $this->privilege = 'sudo-password';
    }

    /**
     * Runs a bash script as root, feeding it through stdin so neither the script (which holds the
     * agent token) nor the sudo password ever appears in a process argument list.
     */
    public function runScript(string $script, callable $onOutput, int $timeoutSeconds, ?callable $tick = null): int
    {
        [$cmd, $prefix] = match ($this->privilege) {
            'root' => ['bash -s 2>&1', ''],
            'sudo-nopasswd' => ['sudo -n bash -s 2>&1', ''],
            default => ["sudo -k -S -p '' bash -s 2>&1", $this->sudoPassword . "\n"],
        };
        return $this->rawRun($cmd, $prefix . $script, $onOutput, $timeoutSeconds, $tick);
    }

    public function capture(string $cmd, int $timeout = 30): string
    {
        $out = '';
        $this->rawRun($cmd, '', static function (string $d) use (&$out): void {
            $out .= $d;
        }, $timeout);
        return $out;
    }

    private function rawRun(string $cmd, string $stdin, ?callable $onOutput = null, int $timeoutSeconds = 60, ?callable $tick = null): int
    {
        $deadline = time() + $timeoutSeconds;
        try {
            $this->ssh->setTimeout(5);
            $this->ssh->exec($cmd, false);
            if ($stdin !== '') {
                $this->ssh->write($stdin, SSH2::CHANNEL_EXEC);
            }
            $this->ssh->sendEOF(SSH2::CHANNEL_EXEC);
            while (true) {
                $data = $this->ssh->read('', SSH2::READ_NEXT, SSH2::CHANNEL_EXEC);
                if (is_string($data)) {
                    if ($data !== '' && $onOutput) {
                        $onOutput($data);
                    }
                    continue;
                }
                if ($data === true && $this->ssh->isTimeout()) {
                    if ($tick) {
                        $tick();
                    }
                    if (time() > $deadline) {
                        $this->ssh->reset(SSH2::CHANNEL_EXEC);
                        throw new DeployError('timeout', "The remote command did not finish within {$timeoutSeconds}s");
                    }
                    continue;
                }
                break;
            }
            $status = $this->ssh->getExitStatus();
            return $status === false ? 255 : (int) $status;
        } catch (DeployError $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw $this->translate($e, 'connection_lost', 'The SSH connection dropped');
        }
    }

    /** Turns a low-level failure into a message an admin can act on, spotting Tailscale policy denials. */
    private function translate(?\Throwable $e, string $reason, string $message): DeployError
    {
        $detail = [];
        if ($e) {
            $detail[] = $e->getMessage();
        }
        if (isset($this->ssh)) {
            $banner = (string) $this->ssh->getBannerMessage();
            if ($banner !== '') {
                $detail[] = trim($banner);
            }
            foreach (array_slice((array) $this->ssh->getErrors(), -3) as $err) {
                $detail[] = is_string($err) ? $err : json_encode($err);
            }
        }
        $stderr = trim($this->drainStderr());
        if ($stderr !== '') {
            $detail[] = $stderr;
        }
        $text = implode(' | ', array_unique(array_filter(array_map('trim', $detail))));
        if ($this->method === 'tailscale') {
            if (Tailnet::isPolicyDenied($text)) {
                return new DeployError('tailscale_policy', "Tailscale SSH refused the connection: the tailnet policy does not permit this server to SSH to {$this->host}. Add an \"ssh\" rule to the tailnet policy file that lets this server's Tailscale identity connect to {$this->host} as the chosen user (action \"accept\"), then deploy again. Details: {$text}");
            }
            if (preg_match('#https://login\.tailscale\.com/\S+#', $text, $m)) {
                return new DeployError('tailscale_check', "Tailscale SSH wants an interactive browser check ({$m[0]}). Automated deploys need an \"accept\" rule, not \"check\", for this server in the tailnet policy.");
            }
        }
        return new DeployError($reason, $text !== '' ? "{$message}: {$text}" : $message);
    }

    private function drainStderr(): string
    {
        if (is_resource($this->procErr)) {
            $chunk = @stream_get_contents($this->procErr);
            if (is_string($chunk)) {
                $this->procStderr .= $chunk;
            }
        }
        return substr($this->procStderr, -2000);
    }

    public function close(): void
    {
        try {
            if (isset($this->ssh)) {
                $this->ssh->disconnect();
            }
        } catch (\Throwable) {
        }
        if (is_resource($this->procErr)) {
            fclose($this->procErr);
        }
        if (is_resource($this->proc)) {
            proc_terminate($this->proc);
            proc_close($this->proc);
        }
    }
}
