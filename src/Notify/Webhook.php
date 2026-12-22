<?php

declare(strict_types=1);

namespace App\Notify;

use App\Mail\MailBrand;
use App\Mail\Scrub;
use App\Support\Tenant;

/**
 * One webhook POST: the body in the chosen format, the signature headers and the request itself.
 *
 * Titles and messages carry text from scans, hypervisors and users, so the chat formats escape it
 * (Discord markdown and mentions, Slack control sequences); JSON receivers get it as it is.
 * With a signing secret every request carries X-ROXIPAM-Timestamp and X-ROXIPAM-Signature
 * (`sha256=` and the hex HMAC-SHA256 of "<timestamp>.<body>"). Redirects are not followed, TLS is
 * always verified, and the answer's body is discarded: only its status is kept.
 */
final class Webhook
{
    public const FORMATS = ['json', 'discord', 'slack'];
    /** Notifications per request; Discord takes at most 10 embeds. */
    public const BATCH = ['json' => 25, 'discord' => 10, 'slack' => 10];

    private const COLORS = ['danger' => 0xE5484D, 'warning' => 0xF5A623, 'success' => 0x30A46C];
    private const MAX_ANSWER = 65536;

    /** @param list<array<string, mixed>> $events Outbox::event() rows */
    public static function body(string $format, array $events, string $deliveryId, string $createdAt, MailBrand $brand, bool $test = false): string
    {
        $link = static fn (array $e): ?string => $brand->domain !== '' && str_starts_with((string) $e['target_url'], '/') ? $brand->url((string) $e['target_url']) : null;
        $data = match ($format) {
            'discord' => self::discord($events, $brand, $link),
            'slack' => self::slack($events, $brand, $link),
            default => [
                'version' => 1,
                'event' => $test ? 'test' : 'notifications',
                'delivery_id' => $deliveryId,
                'created_at' => self::iso($createdAt),
                'organization' => ['id' => Tenant::id(), 'name' => Tenant::find(Tenant::id())['name'] ?? '', 'url' => $brand->domain !== '' ? $brand->baseUrl : null],
                'count' => count($events),
                'notifications' => array_map(static fn (array $e): array => [
                    'id' => $e['id'],
                    'type' => $e['type'],
                    'severity' => $e['severity'],
                    'title' => $e['title'],
                    'message' => $e['message'],
                    'subject' => $e['subject'],
                    'guest' => $e['guest'],
                    'url' => $link($e),
                    'occurred_at' => self::iso((string) $e['at']),
                ], $events),
            ],
        };
        return (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    private static function iso(string $utc): string
    {
        return str_replace(' ', 'T', $utc) . 'Z';
    }

    /** @param list<array<string, mixed>> $events */
    private static function discord(array $events, MailBrand $brand, callable $link): array
    {
        $out = ['allowed_mentions' => ['parse' => []], 'embeds' => []];
        if (!preg_match('/discord|clyde/i', $brand->siteName())) {
            $out['username'] = mb_substr($brand->siteName(), 0, 80);
        }
        foreach ($events as $e) {
            $embed = [
                'title' => self::markdown((string) $e['title'], 200),
                'description' => self::markdown((string) $e['message'], 300),
                'color' => self::COLORS[$e['severity']] ?? 0x5B8DEF,
                'timestamp' => self::iso((string) $e['at']),
            ];
            if ($link($e) !== null) {
                $embed['url'] = $link($e);
            }
            $out['embeds'][] = $embed;
        }
        return $out;
    }

    /** Text Discord shows as written: every markdown character escaped, mentions broken, cut to $max characters. */
    private static function markdown(string $s, int $max): string
    {
        $s = (string) preg_replace('/([\\\\*_~`|>#\[\]()<:-])/', '\\\\$1', self::line($s));
        $s = str_replace('@', "@\u{200B}", $s);
        if (mb_strlen($s) > $max) {
            $s = preg_replace('/(?<!\\\\)((?:\\\\\\\\)*)\\\\$/', '$1', mb_substr($s, 0, $max - 1)) . '…';
        }
        return $s;
    }

    /** @param list<array<string, mixed>> $events */
    private static function slack(array $events, MailBrand $brand, callable $link): array
    {
        $n = count($events);
        $esc = static fn (string $s, int $max): string => strtr(mb_strimwidth(self::line($s), 0, $max, '…'), ['&' => '&amp;', '<' => '&lt;', '>' => '&gt;']);
        $out = ['text' => $esc($brand->siteName(), 100) . ': ' . ($n === 1 ? $esc((string) $events[0]['title'], 200) : "{$n} notifications"), 'attachments' => []];
        foreach ($events as $e) {
            $a = [
                'fallback' => $esc((string) $e['title'], 200),
                'color' => sprintf('#%06X', self::COLORS[$e['severity']] ?? 0x5B8DEF),
                'title' => $esc((string) $e['title'], 200),
                'text' => $esc((string) $e['message'], 500),
                'mrkdwn_in' => [],
                'ts' => (int) strtotime($e['at'] . ' UTC'),
            ];
            if ($link($e) !== null) {
                $a['title_link'] = $link($e);
            }
            $out['attachments'][] = $a;
        }
        return $out;
    }

    private static function line(string $s): string
    {
        return trim((string) preg_replace('/[\s\p{Cc}]+/u', ' ', mb_scrub($s, 'UTF-8')));
    }

    public static function signature(#[\SensitiveParameter] string $secret, int $timestamp, string $body): string
    {
        return 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $body, $secret);
    }

    /**
     * Posts $body once. `retry`: another attempt later may succeed (no answer, 408, 425, 429, 5xx);
     * `after`: the seconds the receiver asked to wait. `error` never contains the URL's path or the secret.
     *
     * @return array{ok: bool, status: ?int, error: string, retry: bool, after: ?int}
     */
    public static function post(#[\SensitiveParameter] string $url, #[\SensitiveParameter] string $secret, string $body, string $deliveryId, string $event, int $timeout): array
    {
        $fail = static fn (string $error, bool $retry, ?int $status = null, ?int $after = null): array => ['ok' => false, 'status' => $status, 'error' => $error, 'retry' => $retry, 'after' => $after];
        try {
            $target = WebhookTarget::parse($url);
        } catch (\InvalidArgumentException $e) {
            return $fail($e->getMessage(), false);
        }
        $dest = $target->check();
        if (!$dest['ok']) {
            return $fail($dest['error'], $dest['retry']);
        }
        $headers = ['Content-Type: application/json', 'Accept: */*', 'Expect:', "X-ROXIPAM-Event: {$event}", "X-ROXIPAM-Delivery: {$deliveryId}"];
        if ($secret !== '') {
            $ts = time();
            $headers[] = "X-ROXIPAM-Timestamp: {$ts}";
            $headers[] = 'X-ROXIPAM-Signature: ' . self::signature($secret, $ts, $body);
        }
        $proto = $target->scheme === 'https' ? CURLPROTO_HTTPS : CURLPROTO_HTTP;
        $seen = 0;
        $after = null;
        $ch = curl_init($target->url());
        curl_setopt_array($ch, [
            CURLOPT_POST            => true,
            CURLOPT_POSTFIELDS      => $body,
            CURLOPT_HTTPHEADER      => $headers,
            CURLOPT_FOLLOWLOCATION  => false,
            CURLOPT_PROTOCOLS       => $proto,
            CURLOPT_REDIR_PROTOCOLS => $proto,
            CURLOPT_PROXY           => '',
            CURLOPT_NOPROXY         => '*',
            CURLOPT_TIMEOUT         => $timeout,
            CURLOPT_CONNECTTIMEOUT  => min(10, $timeout),
            CURLOPT_SSL_VERIFYPEER  => true,
            CURLOPT_SSL_VERIFYHOST  => 2,
            CURLOPT_USERAGENT       => 'ROXIPAM',
            CURLOPT_RESOLVE         => $dest['resolve'],
            CURLOPT_HEADERFUNCTION  => static function ($ch, string $line) use (&$seen, &$after): int {
                $seen += strlen($line);
                if (preg_match('/^retry-after:\s*(\d{1,6})\s*$/i', $line, $m)) {
                    $after = (int) $m[1];
                }
                return $seen > self::MAX_ANSWER ? 0 : strlen($line);
            },
            CURLOPT_WRITEFUNCTION   => static function ($ch, string $chunk) use (&$seen): int {
                $seen += strlen($chunk);
                return $seen > self::MAX_ANSWER ? 0 : strlen($chunk);
            },
        ]);
        curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        if ($status >= 200 && $status < 300 && ($errno === 0 || $seen > self::MAX_ANSWER)) {
            return ['ok' => true, 'status' => $status, 'error' => '', 'retry' => false, 'after' => null];
        }
        if ($status === 0 || $errno !== 0 && $seen <= self::MAX_ANSWER) {
            $said = Scrub::text($error !== '' ? $error : 'no answer', array_values(array_filter([$target->path === '/' ? '' : $target->path, $secret])));
            return $fail("No complete answer from {$target->origin()} within {$timeout} s: {$said}", true, $status ?: null);
        }
        if ($status >= 300 && $status < 400) {
            return $fail("{$target->origin()} answered with a redirect (HTTP {$status}), which is not followed: enter the final URL", false, $status);
        }
        $retry = $status >= 500 || in_array($status, [408, 425, 429], true);
        return $fail("{$target->origin()} answered HTTP {$status}", $retry, $status, $after);
    }
}
