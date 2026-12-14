<?php

declare(strict_types=1);

/*
 * Ignored address ranges: the CIDR matcher and the setting's validation. No database and no
 * network, so it runs anywhere `composer install` has:
 *
 *   php tests/ignored-ranges.php
 *
 * Covers the boundaries of every built-in class, /0, /32 and /128, mixed-case IPv6, IPv4-mapped
 * addresses (family-strict: an IPv4 range never matches an IPv6 address and the other way round),
 * custom-range parsing (blanks, # comments, canonicalisation, duplicates), every input the API must
 * refuse (not a CIDR, a SQL fragment, markup, an over-long string), and that turning every class
 * off with an empty box lets everything through again.
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

use App\Proxmox\Discovery;
use App\Support\IgnoredAddresses;

$failures = 0;
$checks = 0;
$ok = static function (bool $cond, string $what) use (&$failures, &$checks): bool {
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL  {$what}\n";
    }
    return $cond;
};
$step = static fn (string $s) => print("== {$s}\n");
$on = static fn (): array => array_fill_keys(array_keys(IgnoredAddresses::CLASSES), true);
$off = static function (array $except = []): array {
    $classes = array_fill_keys(array_keys(IgnoredAddresses::CLASSES), false);
    foreach ($except as $key) {
        $classes[$key] = true;
    }
    return $classes;
};

// ---------------------------------------------------------------------------------------------
$step('The defaults: five classes, every range, nothing custom');
$defaults = IgnoredAddresses::defaults();
$ok($defaults->isDefault() === true, 'a tenant with no override uses the defaults');
$ok(array_keys($defaults->classes()) === ['private_ipv4', 'loopback', 'link_local', 'cgnat', 'unique_local'], 'all five built-in classes: ' . implode(',', array_keys($defaults->classes())));
$ok(count(array_filter($defaults->classes())) === 5, 'every built-in class is on by default');
$ok($defaults->custom() === [], 'no custom range by default');
$api = $defaults->forApi();
$ok(count($api['classes']) === 5 && $api['classes'][0]['ranges'] === ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], 'the API lists each class with its ranges: ' . json_encode($api['classes'][0]));
$ok($api['classes'][1]['ranges'] === ['127.0.0.0/8', '::1/128'] && $api['classes'][3]['ranges'] === ['100.64.0.0/10'], 'loopback and carrier-grade NAT ranges');
$ok($defaults->cidrs() === ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1/128', '169.254.0.0/16', 'fe80::/10', '100.64.0.0/10', 'fc00::/7'], 'nine ranges in total: ' . implode(' ', $defaults->cidrs()));

// ---------------------------------------------------------------------------------------------
$step('Boundaries: the first and last address inside every default range, and the neighbours');
$inside = [
    '10.0.0.0', '10.0.0.1', '10.255.255.255',
    '172.16.0.0', '172.31.255.255',
    '192.168.0.0', '192.168.255.255',
    '127.0.0.1', '127.255.255.255',
    '169.254.0.1', '169.254.255.254',
    '100.64.0.0', '100.127.255.255',
];
$outside = ['9.255.255.255', '11.0.0.0', '172.15.255.255', '172.32.0.0', '192.167.255.255', '192.169.0.0', '126.255.255.255', '128.0.0.0', '169.253.255.255', '169.255.0.0', '100.63.255.255', '100.128.0.0'];
foreach ($inside as $ip) {
    $ok($defaults->matches($ip), "{$ip} is inside a default range");
}
foreach ($outside as $ip) {
    $ok(!$defaults->matches($ip), "{$ip} is not");
}
$inside6 = ['::1', 'fe80::1', 'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'fc00::1', 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'];
$outside6 = ['::2', 'fec0::1', 'feff::1', 'fbff::1', '2001:db8::1'];
foreach ($inside6 as $ip) {
    $ok($defaults->matches($ip), "{$ip} is inside a default range");
}
foreach ($outside6 as $ip) {
    $ok(!$defaults->matches($ip), "{$ip} is not");
}

// ---------------------------------------------------------------------------------------------
$step('/0, /32 and /128');
$everything = IgnoredAddresses::fromState($off(), ['0.0.0.0/0']);
$ok($everything->matches('203.0.113.7') && $everything->matches('0.0.0.0') && $everything->matches('255.255.255.255'), '0.0.0.0/0 matches every IPv4 address');
$ok(!$everything->matches('2001:db8::1') && !$everything->matches('::1'), '0.0.0.0/0 never matches an IPv6 address');
$everything6 = IgnoredAddresses::fromState($off(), ['::/0']);
$ok($everything6->matches('2001:db8::1') && $everything6->matches('::1') && $everything6->matches('::ffff:192.0.2.1'), '::/0 matches every IPv6 address');
$ok(!$everything6->matches('192.0.2.1') && !$everything6->matches('10.0.0.1'), '::/0 never matches an IPv4 address');
$one = IgnoredAddresses::fromState($off(), ['198.51.100.7/32', '2001:db8::7/128']);
$ok($one->matches('198.51.100.7') && $one->matches('2001:db8::7'), 'a /32 and a /128 match their address');
$ok(!$one->matches('198.51.100.8') && !$one->matches('198.51.100.6') && !$one->matches('2001:db8::8'), 'and nothing beside it');

// ---------------------------------------------------------------------------------------------
$step('Mixed case and IPv4-mapped addresses');
$mixed = IgnoredAddresses::fromState($on(), ['2001:DB8:AB::/48', 'FE80:1234::/32']);
$ok($mixed->matches('2001:db8:ab::1') && $mixed->matches('2001:DB8:AB:FFFF::1'), 'an upper-case custom IPv6 CIDR matches either case');
$ok($mixed->matches('fe80:1234::9') && $mixed->matches('FE80::1'), 'an upper-case address is matched by a lower-case range');
$ok(!$mixed->matches('2001:db8:ac::1'), 'a neighbouring /48 is not matched');
$mapped = IgnoredAddresses::fromState($off(), ['192.0.2.0/24']);
$ok(!$mapped->matches('::ffff:192.0.2.1') && !$mapped->matches('::ffff:10.0.0.1'), 'an IPv4 range does not match an IPv4-mapped IPv6 address');
$mapped6 = IgnoredAddresses::fromState($off(), ['::ffff:0:0/96']);
$ok($mapped6->matches('::ffff:192.0.2.1') && $mapped6->matches('::ffff:10.0.0.1'), 'the mapped /96 range does match it');
$ok(!$mapped6->matches('192.0.2.1') && !$mapped6->matches('2001:db8::1'), 'and neither an IPv4 address nor a plain IPv6 one');
$mappedDefaults = IgnoredAddresses::defaults();
$ok(!$mappedDefaults->matches('::ffff:10.0.0.1') && !$mappedDefaults->matches('64:ff9b::7f00:1'), 'the default private and loopback ranges do not reach into mapped or NAT64 forms');

// ---------------------------------------------------------------------------------------------
$step('Custom ranges: one CIDR per line, blanks and # comments, canonical network');
$parsed = IgnoredAddresses::normalizeCustom("  10.1.2.3/8 \n\n# docker bridges\n192.0.2.0/24 # test net\n2001:DB8::/32\n10.0.0.0/8\n");
$ok($parsed === ['10.0.0.0/8', '192.0.2.0/24', '2001:db8::/32'], 'trimmed, commented, canonicalised and deduplicated: ' . json_encode($parsed));
$ok(IgnoredAddresses::normalizeCidr('10.1.2.3/8') === '10.0.0.0/8', 'host bits are cleared');
$ok(IgnoredAddresses::normalizeCidr(' 192.0.2.0/24 ') === '192.0.2.0/24', 'surrounding spaces are trimmed');
$ok(IgnoredAddresses::normalizeCidr('2001:DB8::/32') === '2001:db8::/32', 'IPv6 is lower-cased');
$ok(IgnoredAddresses::normalizeCustom(['198.51.100.0/24']) === ['198.51.100.0/24'], 'a JSON list works as well as text');
$ok(IgnoredAddresses::normalizeCustom("  \n # only comments\n") === [], 'only blanks and comments is an empty list');
$ok(is_array(IgnoredAddresses::normalizeCustom('10.0.0.0/8')) === true, 'a single valid line is accepted');

// ---------------------------------------------------------------------------------------------
$step('Validation refuses everything that is not a CIDR (and names the line)');
$refused = [
    '10.0.0.0', '10.0.0.0/33', '10.0.0.256/8', 'fe80::/129', '10.0.0.0/-1', '10.0.0.0/8/1',
    'not-a-cidr', '10.0.0.0 / 8', 'onetwothree', "1'; DROP TABLE ip_addresses; --", '1 OR 1=1',
    '<img src=x onerror=alert(1)>', '"><svg onload=alert(1)>', '::1',
];
foreach ($refused as $value) {
    $result = IgnoredAddresses::normalizeCustom($value);
    $ok(is_string($result) && str_contains($result, 'line 1'), 'refused with its line: ' . substr((string) $result, 0, 90));
}
$ok(is_string(IgnoredAddresses::normalizeCustom(str_repeat('a', 4096))), 'a 4 KB string is refused (too long)');
$ok(is_string(IgnoredAddresses::normalizeCustom('10.0.0.0/8' . "\n" . 'garbage')), 'a bad line is refused even beside a good one');
$error = IgnoredAddresses::normalizeCustom("10.0.0.0/8\nnope");
$ok(is_string($error) && str_contains($error, 'line 2'), 'the message names the offending line: ' . (string) $error);
$ok(is_string(IgnoredAddresses::normalizeCustom('::1')), 'a bare address with no prefix is refused');
$ok(IgnoredAddresses::normalizeCustom('::1/128') === ['::1/128'], 'a valid /128 is accepted');
$many = implode("\n", array_map(static fn (int $i): string => '10.' . ($i % 256) . '.' . intdiv($i, 256) . '.0/24', range(1, IgnoredAddresses::MAX_CUSTOM + 1)));
$ok(is_string(IgnoredAddresses::normalizeCustom($many)), 'more than ' . IgnoredAddresses::MAX_CUSTOM . ' custom ranges are refused');
$ok(is_string(IgnoredAddresses::normalizeCustom([1, 2])), 'a list of non-strings is refused');
$ok(is_string(IgnoredAddresses::normalizeCustom(['class' => 'x'])), 'an object is refused');

// ---------------------------------------------------------------------------------------------
$step('Class switches');
$ok(IgnoredAddresses::normalizeClasses(null) === $on(), 'no classes in the body means every class on');
$ok(IgnoredAddresses::normalizeClasses(['private_ipv4' => false]) === ['private_ipv4' => false, 'loopback' => true, 'link_local' => true, 'cgnat' => true, 'unique_local' => true], 'a switch can be turned off');
$ok(IgnoredAddresses::normalizeClasses(['cgnat' => '0'])['cgnat'] === false, '"0" reads as off');
$ok(is_string(IgnoredAddresses::normalizeClasses(['docker' => true])), 'an unknown class is refused');
$ok(is_string(IgnoredAddresses::normalizeClasses(['cgnat' => 'maybe'])), 'a switch that is not on or off is refused');
$ok(is_string(IgnoredAddresses::normalizeClasses(['cgnat'])), 'a list instead of an object is refused');

// ---------------------------------------------------------------------------------------------
$step('Turning a class off, a custom range, and everything off');
$noPrivate = IgnoredAddresses::fromState(['private_ipv4' => false] + $on(), []);
$ok(!$noPrivate->matches('172.17.0.1') && !$noPrivate->matches('10.0.0.1'), 'private IPv4 off: docker bridges and 10/8 come back');
$ok($noPrivate->matches('127.0.0.1') && $noPrivate->matches('fe80::1') && $noPrivate->matches('100.64.0.1'), 'the other classes keep filtering');
$custom = IgnoredAddresses::fromState($on(), ['203.0.113.0/24']);
$ok($custom->matches('203.0.113.9') && !$custom->matches('203.0.114.9'), 'a custom range filters on top of the built-in classes');
$nothing = IgnoredAddresses::fromState($off(), []);
foreach (['10.0.0.1', '172.17.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '::1', 'fe80::1', 'fdba::1'] as $ip) {
    $ok(!$nothing->matches($ip), "every class off, empty box: {$ip} is back");
}
$ok($nothing->cidrs() === [], 'nothing filters at all');
$partition = IgnoredAddresses::defaults()->partition(['172.17.0.1', '192.0.2.40', '172.18.0.1'], ['fe80::1', '2001:db8::10']);
$ok($partition['ipv4'] === ['192.0.2.40'] && $partition['ipv6'] === ['2001:db8::10'] && $partition['dropped'] === 3, 'partition keeps the survivors in order and counts the drops: ' . json_encode($partition));

// ---------------------------------------------------------------------------------------------
$step('The stored override: round trip, reset, and a corrupt row');
$stored = IgnoredAddresses::fromState(['private_ipv4' => false] + $on(), ['203.0.113.0/24']);
$back = IgnoredAddresses::fromStored($stored->toJson());
$ok($back->classes() === $stored->classes() && $back->custom() === ['203.0.113.0/24'], 'the stored JSON round-trips: ' . $stored->toJson());
$ok($back->isDefault() === false, 'a stored override is not the default');
$ok(IgnoredAddresses::fromStored(null)->isDefault() === true && IgnoredAddresses::fromStored('')->isDefault() === true, 'no row (or an empty one) is the defaults');
$ok(IgnoredAddresses::fromStored('{not json')->isDefault() === true, 'a corrupt row falls back to the defaults instead of failing a sync');
$ok(IgnoredAddresses::fromStored('{"classes":["x"],"custom":[]}')->isDefault() === true, 'an invalid stored class list falls back to the defaults');
$ok(IgnoredAddresses::fromStored('{"classes":{"private_ipv4":false},"custom":["203.0.113.0/24"]}')->custom() === ['203.0.113.0/24'], 'a partial stored state still reads');
$ok($stored->toJson() === '{"classes":{"private_ipv4":false,"loopback":true,"link_local":true,"cgnat":true,"unique_local":true},"custom":["203.0.113.0/24"]}', 'the stored shape is stable: ' . $stored->toJson());

// ---------------------------------------------------------------------------------------------
$step('Discovery: only what is not an address at all is dropped before the filter');
$ok(Discovery::usable('fe80::1') === 'fe80::1', 'link-local now survives discovery so the setting can bring it back');
$ok(Discovery::usable('127.0.0.1') === '127.0.0.1', 'loopback too');
$ok(Discovery::usable('10.1.2.3/24') === '10.1.2.3' && Discovery::usable('FE80::1%eth0') === 'fe80::1', 'prefix and zone are stripped');
$ok(Discovery::usable('0.0.0.0') === null && Discovery::usable('::') === null && Discovery::usable('999.1.1.1') === null, 'unspecified and invalid are not addresses');
$ok(Discovery::loopbackOrLinkLocal('127.0.0.1') && Discovery::loopbackOrLinkLocal('::1') && Discovery::loopbackOrLinkLocal('169.254.1.1') && Discovery::loopbackOrLinkLocal('fe80::1'), 'the override still refuses loopback and link-local');
$ok(!Discovery::loopbackOrLinkLocal('192.0.2.1') && !Discovery::loopbackOrLinkLocal('2001:db8::1') && !Discovery::loopbackOrLinkLocal('172.17.0.1'), 'and allows everything else');

// ---------------------------------------------------------------------------------------------
echo "\n{$checks} checks, {$failures} failed.\n";
exit($failures === 0 ? 0 : 1);
