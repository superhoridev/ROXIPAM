<?php

namespace App\Scanner;

/**
 * The fixed set of operating system keys ip_addresses.os may hold, how each is recognised in what
 * scans and hypervisors report, and which key is a more specific kind of which.
 *
 * Every key is lower-case ASCII; anything that is not a key is never stored as an OS by detection.
 * 'virtualizor' is a legacy value (a Virtualizor guest whose distribution was not recognised).
 */
final class OsCatalog
{
    /** key => [label, parent key or null]. The parent is the more generic family the key belongs to. */
    public const KEYS = [
        'windows' => ['Windows', null],
        'macos' => ['macOS', null],
        'ios' => ['iOS / iPadOS', null],
        'android' => ['Android', 'linux'],
        'chromeos' => ['ChromeOS', 'linux'],
        'linux' => ['Linux', null],
        'debian' => ['Debian', 'linux'],
        'ubuntu' => ['Ubuntu', 'debian'],
        'mint' => ['Linux Mint', 'ubuntu'],
        'kali' => ['Kali Linux', 'debian'],
        'raspbian' => ['Raspberry Pi OS', 'debian'],
        'proxmox' => ['Proxmox VE', 'debian'],
        'rhel' => ['Red Hat Enterprise Linux', 'linux'],
        'centos' => ['CentOS', 'rhel'],
        'fedora' => ['Fedora', 'linux'],
        'rocky' => ['Rocky Linux', 'rhel'],
        'almalinux' => ['AlmaLinux', 'rhel'],
        'oracle' => ['Oracle Linux', 'rhel'],
        'suse' => ['SUSE / openSUSE', 'linux'],
        'arch' => ['Arch Linux', 'linux'],
        'alpine' => ['Alpine Linux', 'linux'],
        'gentoo' => ['Gentoo', 'linux'],
        'nixos' => ['NixOS', 'linux'],
        'openwrt' => ['OpenWrt', 'linux'],
        'routeros' => ['MikroTik RouterOS', 'linux'],
        'synology' => ['Synology DSM', 'linux'],
        'unraid' => ['Unraid', 'linux'],
        'qnap' => ['QNAP QTS', 'linux'],
        'freebsd' => ['FreeBSD', null],
        'truenas' => ['TrueNAS', null],
        'pfsense' => ['pfSense', 'freebsd'],
        'opnsense' => ['OPNsense', 'freebsd'],
        'openbsd' => ['OpenBSD', null],
        'netbsd' => ['NetBSD', null],
        'solaris' => ['Solaris / illumos', null],
        'esxi' => ['VMware ESXi', null],
        'cisco' => ['Cisco IOS', null],
        'junos' => ['Juniper Junos', null],
        'fortios' => ['FortiOS', null],
        'virtualizor' => ['Virtualizor guest', null],
    ];

    /**
     * Recognisers, most specific first: the first pattern that matches the lower-cased text wins.
     * Derivatives come before their base (Mint before Ubuntu before Debian, Rocky before Red Hat),
     * products built on an OS before that OS (Proxmox before Debian, pfSense before FreeBSD), and
     * Cisco IOS before Apple iOS.
     */
    private const PATTERNS = [
        ['cisco', '/\bcisco\b|\bios[- ]?xe\b|\bnx-?os\b/'],
        ['junos', '/\bjunos\b|\bjuniper\b/'],
        ['fortios', '/\bforti(os|gate|net)\b/'],
        ['esxi', '/\besxi?\b|vmware[ _:]esx|vmware vsphere|vmware:esxi/'],
        ['proxmox', '/\bproxmox\b|\bpve\b/'],
        ['truenas', '/\btrue ?nas\b|\bfree ?nas\b|ixsystems/'],
        ['unraid', '/\bunraid\b|lime-?technology/'],
        ['synology', '/\bsynology\b|diskstation|\bdsm\b/'],
        ['qnap', '/\bqnap\b|\bqts\b/'],
        ['pfsense', '/\bpfsense\b/'],
        ['opnsense', '/\bopnsense\b/'],
        ['openwrt', '/\bopen ?wrt\b|\blede\b/'],
        ['routeros', '/\brouter ?os\b|\bmikrotik\b/'],
        ['android', '/\bandroid\b/'],
        ['chromeos', '/\bchrome ?os\b|\bchromium ?os\b|\bchromebook\b|google:chrome_os/'],
        ['ios', '/\biphone ?os\b|\bipados\b|\bapple:iphone_os\b|\bapple ios\b|\bios \d|\bipad\b|\biphone\b|\bwatchos\b|\btvos\b/'],
        ['macos', '/\bmac ?os\b|\bos ?x\b|\bmacos\b|\bdarwin\b|apple:mac_os|\bmacbook\b|\bimac\b/'],
        ['windows', '/\bwindows\b|\bwin(xp|vista|7|8|10|11|2k\d*|20\d\d)\b|\bmicrosoft\b|^w2k|^wxp$/'],
        ['mint', '/\blinux ?mint\b|\blinuxmint\b/'],
        ['kali', '/\bkali\b/'],
        ['raspbian', '/\braspbian\b|raspberry ?pi ?os|\braspberry\b/'],
        ['ubuntu', '/\bubuntu\b|canonical/'],
        ['rocky', '/\brocky\b|rockylinux/'],
        ['almalinux', '/\balma ?linux\b|\balma\b/'],
        ['oracle', '/\boracle ?linux\b|oracle:linux|\boel\b/'],
        ['centos', '/\bcentos\b/'],
        ['rhel', '/\bred ?hat\b|\brhel\b|\bcloud ?linux\b|\bvirtuozzo\b|\beuro ?linux\b/'],
        ['fedora', '/\bfedora\b/'],
        ['suse', '/\bsuse\b|\bopensuse\b|\bsles\b|\bsled\b|\bopensuse-/'],
        ['arch', '/\barch ?linux\b|\barchlinux\b|\bmanjaro\b|^arch$/'],
        ['alpine', '/\balpine\b/'],
        ['gentoo', '/\bgentoo\b/'],
        ['nixos', '/\bnix ?os\b/'],
        ['debian', '/\bdebian\b|\bdevuan\b/'],
        ['freebsd', '/\bfreebsd\b/'],
        ['openbsd', '/\bopenbsd\b/'],
        ['netbsd', '/\bnetbsd\b/'],
        ['solaris', '/\bsolaris\b|\bsunos\b|\billumos\b|\bopenindiana\b|\bsmartos\b|\bomnios\b/'],
        ['linux', '/\blinux\b|^l2[46]$/'],
    ];

    public static function isKey(string $os): bool
    {
        return isset(self::KEYS[$os]);
    }

    public static function label(string $os): string
    {
        return self::KEYS[$os][0] ?? $os;
    }

    /** The first recognised key in $text, or null. */
    public static function detect(string $text): ?string
    {
        $text = strtolower(str_replace(['_', '/'], [' ', ' '], substr($text, 0, 2000)));
        if (trim($text) === '') {
            return null;
        }
        foreach (self::PATTERNS as [$key, $re]) {
            if (preg_match($re, $text)) {
                return $key;
            }
        }
        return null;
    }

    /** $key and its parents, most specific first. */
    public static function lineage(string $key): array
    {
        $out = [];
        while ($key !== null && isset(self::KEYS[$key]) && !in_array($key, $out, true)) {
            $out[] = $key;
            $key = self::KEYS[$key][1];
        }
        return $out;
    }

    /** True when $specific is a more specific kind of $generic (Ubuntu of Debian, Debian of Linux). */
    public static function refines(string $specific, string $generic): bool
    {
        return $specific !== $generic && in_array($generic, self::lineage($specific), true);
    }

    /**
     * The more informative of two readings: the most specific when one refines the other, else
     * the first one that is known. Never returns a value that is not a key ('unknown' aside).
     */
    public static function best(string ...$candidates): string
    {
        $best = 'unknown';
        foreach ($candidates as $c) {
            if (!self::isKey($c)) {
                continue;
            }
            if ($best === 'unknown' || self::refines($c, $best)) {
                $best = $c;
            }
        }
        return $best;
    }

    /**
     * What a hypervisor sync may do to an address's OS, as [os, os_source], or null to leave it.
     * A hypervisor fills an unknown OS and keeps its own earlier value current (a reinstalled guest),
     * but never replaces an OS a scan detected or someone set by hand; the one exception is a
     * scan's generic reading the hypervisor makes more specific (a scan's "linux", the guest's
     * "ubuntu"). A generic hypervisor reading never replaces a more specific one either.
     */
    public static function fromHypervisor(string $current, ?string $source, ?string $hypervisorOs, string $provider): ?array
    {
        $h = $hypervisorOs;
        if ($h === null || !self::isKey($h)) {
            return null;
        }
        if ($source === 'manual' && $current !== '' && $current !== 'unknown') {
            return null;
        }
        if (!self::isKey($current)) {
            return [$h, $provider];
        }
        if ($h === 'virtualizor') {
            return null;
        }
        if ($source === 'scan' || $source === 'manual') {
            return $source === 'scan' && self::refines($h, $current) ? [$h, $provider] : null;
        }
        if ($current !== 'virtualizor' && self::refines($current, $h)) {
            return null;
        }
        return $h === $current && $source === $provider ? null : [$h, $provider];
    }
}
