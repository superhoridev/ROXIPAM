<?php

declare(strict_types=1);

namespace App\Mail\Templates;

use App\Mail\Layout;
use App\Mail\MailBrand;
use App\Mail\Template;

/** The emailed sign-in code. Data: code, username, minutes (validity), ip, at (UTC time). */
final class TwoFactorCode implements Template
{
    public static function label(): string
    {
        return 'Sign-in code (email two-factor)';
    }

    public static function subject(MailBrand $brand, array $data): string
    {
        return 'Your ' . $brand->siteName() . ' sign-in code: ' . (string) $data['code'];
    }

    public static function sample(): array
    {
        return ['code' => '482913', 'username' => 'jdoe', 'minutes' => 10, 'ip' => '192.0.2.44', 'at' => '2026-12-19 12:30 UTC'];
    }

    public static function content(MailBrand $brand, array $data): array
    {
        $code = (string) $data['code'];
        $minutes = (int) ($data['minutes'] ?? 10);
        $user = (string) ($data['username'] ?? '');
        $site = $brand->siteName();
        $facts = ['Account' => $user, 'Sign-in from' => (string) ($data['ip'] ?? ''), 'Requested' => (string) ($data['at'] ?? '')];
        $html = Layout::para($brand, 'Enter this code on the ' . Layout::e($site) . ' sign-in page to finish signing in.')
            . Layout::code($brand, $code, "Valid for {$minutes} minutes, once")
            . Layout::facts($brand, $facts)
            . Layout::para($brand, 'If you did not just sign in, someone has your password. Change it from the Security page and tell your administrator. Nobody from ' . Layout::e($site) . ' will ask you for this code.', true)
            . Layout::end($brand);
        $text = "Enter this code on the {$site} sign-in page to finish signing in:\n\n    {$code}\n\nIt is valid for {$minutes} minutes and works once.\n\n"
            . "Account:      {$user}\nSign-in from: {$facts['Sign-in from']}\nRequested:    {$facts['Requested']}\n\n"
            . "If you did not just sign in, someone has your password. Change it from the Security page and tell your administrator. Nobody from {$site} will ask you for this code.";
        return [
            'heading' => 'Your sign-in code',
            'preheader' => "{$code} is your {$site} sign-in code. It expires in {$minutes} minutes.",
            'html' => $html,
            'text' => $text,
            'reason' => "You received this because someone signed in to {$user} on {$brand->domain} with the right password, and this address receives that account's sign-in codes.",
        ];
    }
}
