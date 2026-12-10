<?php

declare(strict_types=1);

/*
 * The made-up network the documentation demo shows. Only documentation address ranges
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737) and example.com / example.net names.
 *
 * hosts: ip => [hostname, os, ports, latency ms, options]. A port is [port, service, product,
 * version, flags]; flags: 'int' = only reachable from inside (internal nodes see it, external
 * nodes do not), ['from' => N] = opens in scan phase N, ['until' => N] = closed after phase N.
 * options: 'down_on' => nodes that cannot reach the host (a disagreement between nodes),
 * 'gone_in' => the phase from which the host no longer answers.
 */

return [
    'password' => 'demo-password',

    'tenants' => [
        'acme' => [
            'name' => 'Acme Hosting',
            'domain' => 'ipam.example.com',
            'branding' => [
                'tagline' => 'Acme Hosting network',
                'login_subtitle' => 'Acme Hosting - IP address management',
                'footer_text' => 'Acme Hosting NOC - demo data',
            ],
        ],
        'globex' => [
            'name' => 'Globex Labs',
            'domain' => 'ipam.globex.example.net',
            'branding' => [
                'site_name' => 'Globex IPAM',
                'tagline' => 'Globex Labs',
                'login_subtitle' => 'Globex Labs network inventory',
                'primary_color' => '#22c7a9',
                'accent_color' => '#4da3ff',
                'color_magenta' => '#22c7a9',
                'color_amber' => '#4da3ff',
                'color_pink' => '#7ee8d2',
                'color_bg' => '#06100f',
                'color_bg2' => '#081614',
                'color_surface' => '#0d1f1c',
                'color_surface2' => '#122824',
                'color_text' => '#eefaf7',
                'color_text_dim' => '#8fb8b0',
            ],
        ],
    ],

    'users' => [
        'acme' => [
            ['ops-alice', 'operator', 'alice@example.com', null],
            ['noc-viewer', 'viewer', 'noc@example.com', null],
            ['client-initech', 'client', 'it@initech.example.net', 'Customer: Initech'],
        ],
        'globex' => [
            ['globex-admin', 'admin', 'admin@globex.example.net', null],
            ['globex-viewer', 'viewer', 'viewer@globex.example.net', null],
        ],
    ],

    'subnets' => [
        'acme' => [
            ['Frontend DMZ', '192.0.2.0/24', 10, 'Public web, mail and DNS front ends'],
            ['Customer VPS', '198.51.100.0/24', 20, 'Customer virtual servers on the Virtualizor cluster'],
            ['Lab', '203.0.113.0/24', 30, 'Homelab and staging hardware, only reachable from inside'],
        ],
        'globex' => [
            ['Globex Web', '192.0.2.128/25', 110, 'Globex public services'],
            ['Globex Office', '203.0.113.64/26', 120, 'Office LAN'],
        ],
    ],

    'pools' => [
        'acme' => [
            ['Migration pool', 'custom:migration-pool', 'Addresses set aside for the move to the new cluster', [
                '198.51.100.200', '198.51.100.201', '198.51.100.202', '203.0.113.200', '203.0.113.201',
            ]],
        ],
    ],

    'nodes' => [
        'acme' => [
            ['edge-ams-1', 'external', null, 'Linux 6.8.0-45-generic x86_64', 'edge-ams-1', true],
            ['edge-nyc-1', 'external', null, 'Linux 6.1.0-25-amd64 x86_64', 'edge-nyc-1', false],
            ['lab-pi', 'internal', ['203.0.113.0/24'], 'Linux 6.6.51-v8+ aarch64', 'lab-pi', false],
        ],
        'globex' => [
            ['globex-office', 'internal', ['203.0.113.64/26'], 'Linux 6.1.0-25-amd64 x86_64', 'scanner-office', false],
        ],
    ],

    'hosts' => [
        'acme' => [
            '192.0.2.1' => ['gw-dmz.example.com', 'linux', [[53, 'domain', 'dnsmasq', '2.90', 'int']], 2],
            '192.0.2.5' => ['bastion-01.example.com', 'ubuntu', [[22, 'ssh', 'OpenSSH', '9.6p1 Ubuntu 3ubuntu13']], 9],
            '192.0.2.10' => ['web-01.example.com', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0']], 4],
            '192.0.2.11' => ['web-02.example.com', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0']], 5],
            '192.0.2.12' => ['lb-01.example.com', 'debian', [[80, 'http', 'HAProxy http proxy', '2.8'], [443, 'https', 'HAProxy http proxy', '2.8']], 3],
            '192.0.2.20' => ['mail-01.example.com', 'debian', [[25, 'smtp', 'Postfix smtpd', ''], [465, 'smtps', 'Postfix smtpd', ''], [993, 'imaps', 'Dovecot imapd', '']], 7],
            '192.0.2.30' => ['dns-01.example.com', 'debian', [[53, 'domain', 'ISC BIND', '9.18.24']], 6],
            '192.0.2.40' => ['monitor-01.example.com', 'centos', [[80, 'http', 'nginx', '1.20.1'], [9090, 'zeus-admin', 'Cockpit web service', '', 'int']], 8],
            '192.0.2.41' => ['pg-01.example.com', 'debian', [[5432, 'postgresql', 'PostgreSQL DB', '16.2', 'int']], 3],
            '192.0.2.50' => ['ci-runner.example.com', 'ubuntu', [[80, 'http', 'Caddy httpd', '']], 12, ['down_on' => ['edge-nyc-1']]],
            '198.51.100.10' => ['vps-1001.example.net', 'ubuntu', [[22, 'ssh', 'OpenSSH', '8.9p1'], [80, 'http', 'Apache httpd', '2.4.58'], [443, 'https', 'Apache httpd', '2.4.58']], 21],
            '198.51.100.11' => ['vps-1002.example.net', 'debian', [[25565, 'minecraft', 'Minecraft', '1.21.1']], 34],
            '198.51.100.12' => ['vps-1003.example.net', 'windows', [[3389, 'ms-wbt-server', 'Microsoft Terminal Services', '']], 41],
            '198.51.100.13' => ['vps-1004.example.net', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0']], 19],
            '198.51.100.14' => ['vps-1005.example.net', 'debian', [[80, 'http', 'lighttpd', '1.4.69']], 25, ['gone_in' => 2]],
            '198.51.100.23' => ['db-legacy.example.net', 'centos', [[3306, 'mysql', 'MySQL', '5.7.44'], [80, 'http', 'Apache httpd', '2.4.6']], 17],
            '198.51.100.30' => ['cache-01.example.net', 'debian', [[6379, 'redis', 'Redis key-value store', '7.0.15', ['until' => 1]], [80, 'http', 'nginx', '1.22.1']], 15],
            '198.51.100.40' => ['panel-01.example.net', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0'], [8443, 'https-alt', 'nginx', '1.24.0', ['from' => 2]]], 22],
            '198.51.100.41' => ['vps-1010.example.net', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0']], 23],
            '198.51.100.42' => ['vps-1011.example.net', 'debian', [[443, 'https', 'Caddy httpd', '']], 28],
            '198.51.100.43' => ['vps-1012.example.net', 'ubuntu', [[80, 'http', 'nginx', '1.24.0']], 31],
            '203.0.113.1' => ['lab-gw.example.com', 'linux', [[53, 'domain', 'dnsmasq', '2.89']], 1],
            '203.0.113.10' => ['pve-01.example.com', 'debian', [[8006, 'wpl-analytics', 'Proxmox Virtual Environment', '8.2'], [22, 'ssh', 'OpenSSH', '9.2p1']], 2],
            '203.0.113.11' => ['pve-02.example.com', 'debian', [[8006, 'wpl-analytics', 'Proxmox Virtual Environment', '8.2'], [22, 'ssh', 'OpenSSH', '9.2p1']], 2],
            '203.0.113.20' => ['nas-01.example.com', 'linux', [[445, 'microsoft-ds', 'Samba smbd', '4.19'], [80, 'http', 'nginx', '']], 3],
            '203.0.113.30' => ['k3s-01.example.com', 'ubuntu', [[22, 'ssh', 'OpenSSH', '9.6p1'], [443, 'https', 'Traefik', '']], 4],
            '203.0.113.42' => ['printer.example.com', 'unknown', [[80, 'http', 'HP printer http config', '']], 9],
        ],
        'globex' => [
            '192.0.2.130' => ['www.globex.example.net', 'ubuntu', [[80, 'http', 'nginx', '1.24.0'], [443, 'https', 'nginx', '1.24.0']], 11],
            '192.0.2.131' => ['api.globex.example.net', 'ubuntu', [[443, 'https', 'Envoy', '1.30']], 13],
            '192.0.2.140' => ['git.globex.example.net', 'debian', [[22, 'ssh', 'OpenSSH', '9.2p1'], [443, 'https', 'Gitea', '1.22']], 16],
            '203.0.113.70' => ['fs-01.globex.example.net', 'windows', [[445, 'microsoft-ds', 'Microsoft Windows SMB', '']], 2],
            '203.0.113.71' => ['print-01.globex.example.net', 'unknown', [[631, 'ipp', 'CUPS', '2.4']], 4],
        ],
    ],

    'manual' => [
        'acme' => [
            '192.0.2.60' => ['reserved', 'lb-02.example.com', 'Reserved for the second load balancer (rack B3)'],
            '192.0.2.61' => ['reserved', '', 'Keep free: future VRRP address'],
            '198.51.100.50' => ['reserved', 'vps-1020.example.net', 'Ordered by Initech, provisioning on Monday'],
        ],
    ],

    'groups' => [
        'acme' => [
            ['Web cluster', '#3b82f6', 'Public web front ends and the load balancer', ['192.0.2.10', '192.0.2.11', '192.0.2.12', '192.0.2.60']],
            ['Core network', '#f59e0b', 'Gateways, DNS and the bastion host', ['192.0.2.1', '192.0.2.5', '192.0.2.30', '203.0.113.1']],
            ['Customer: Initech', '#22c55e', 'Virtual servers rented by Initech', ['198.51.100.10', '198.51.100.11', '198.51.100.13', '198.51.100.50']],
        ],
        'globex' => [
            ['Public services', '#22c7a9', 'Everything on the internet', ['192.0.2.130', '192.0.2.131', '192.0.2.140']],
        ],
    ],

    'tags' => [
        'acme' => [
            'production' => ['192.0.2.10', '192.0.2.11', '192.0.2.12', '192.0.2.20', '192.0.2.30', '198.51.100.23'],
            'web-server' => ['192.0.2.10', '192.0.2.11', '198.51.100.13', '198.51.100.41'],
            'database' => ['192.0.2.41', '198.51.100.23'],
            'monitoring' => ['192.0.2.40'],
            'game-server' => ['198.51.100.11'],
            'staging' => ['203.0.113.30'],
            'backup' => ['203.0.113.20'],
        ],
        'globex' => [
            'production' => ['192.0.2.130', '192.0.2.131'],
        ],
    ],

    'ping' => [
        'acme' => ['192.0.2.10', '192.0.2.12', '192.0.2.30', '198.51.100.23'],
    ],

    'virtualizor' => [
        'acme' => [
            'name' => 'virt-ams-01',
            'host' => 'virt-ams-01.example.net',
            'vps' => [
                ['1001', 'vsv1001', 'vps-1001.example.net', '198.51.100.10', 'running', 'Ubuntu 24.04', 'VPS-2G', 2048, 2, 40],
                ['1002', 'vsv1002', 'vps-1002.example.net', '198.51.100.11', 'running', 'Debian 12', 'Game-8G', 8192, 4, 120],
                ['1003', 'vsv1003', 'vps-1003.example.net', '198.51.100.12', 'running', 'Windows Server 2022', 'Win-4G', 4096, 2, 80],
                ['1004', 'vsv1004', 'vps-1004.example.net', '198.51.100.13', 'running', 'Ubuntu 22.04', 'VPS-2G', 2048, 2, 40],
                ['1005', 'vsv1005', 'vps-1005.example.net', '198.51.100.14', 'stopped', 'Debian 12', 'VPS-1G', 1024, 1, 20],
                ['1017', 'vsv1017', 'db-legacy.example.net', '198.51.100.23', 'running', 'CentOS 7', 'VPS-4G', 4096, 2, 80],
                ['1040', 'vsv1040', 'panel-01.example.net', '198.51.100.40', 'running', 'Ubuntu 24.04', 'VPS-4G', 4096, 4, 80],
                ['1050', 'vsv1050', 'vps-1020.example.net', '198.51.100.50', 'suspended', 'Ubuntu 24.04', 'VPS-2G', 2048, 2, 40],
            ],
        ],
    ],
];
