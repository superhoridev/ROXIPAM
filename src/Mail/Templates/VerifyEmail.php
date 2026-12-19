<?php

declare(strict_types=1);

namespace App\Mail\Templates;

use App\Mail\Layout;
use App\Mail\MailBrand;
use App\Mail\Template;

/** Confirms that an address belongs to the account. Data: url, username, hours (validity), address. */
final class VerifyEmail implements Template
{
    public static function label(): string
    {
        return 'Verify your email address';
    }

    public static function subject(MailBrand $brand, array $data): string
    {
        return 'Verify your email address for ' . $brand->siteName();
    }

    public static function sample(): array
    {
        return ['url' => 'https://ipam.example.com/verify-email?token=sample-token-not-valid', 'username' => 'jdoe', 'hours' => 24, 'address' => 'jdoe@example.com'];
    }

    public static function content(MailBrand $brand, array $data): array
    {
        $url = (string) $data['url'];
        $hours = (int) ($data['hours'] ?? 24);
        $user = (string) ($data['username'] ?? '');
        $address = (string) ($data['address'] ?? '');
        $site = $brand->siteName();
        $html = Layout::para($brand, 'Confirm that <b>' . Layout::e($address) . '</b> is the address of the ' . Layout::e($site) . ' account <b>' . Layout::e($user) . '</b>. Until it is confirmed it cannot receive sign-in codes.')
            . Layout::button($brand, $url, 'Verify email address')
            . Layout::para($brand, "The link works once, for {$hours} hours, and only for this address. If you did not expect this, ignore it: nothing changes until the link is opened.", true)
            . Layout::end($brand);
        $text = "Confirm that {$address} is the address of the {$site} account {$user}. Until it is confirmed it cannot receive sign-in codes.\n\n"
            . "Open this link to verify it:\n{$url}\n\nThe link works once, for {$hours} hours, and only for this address. If you did not expect this, ignore it: nothing changes until the link is opened.";
        return [
            'heading' => 'Verify your email address',
            'preheader' => "Confirm {$address} for {$user} on {$site}.",
            'html' => $html,
            'text' => $text,
            'reason' => "You received this because this address was entered for the account {$user} on {$brand->domain}.",
        ];
    }
}
