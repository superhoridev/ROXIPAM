<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * The branded frame every email shares, built the way mail clients need it: one 600 px table
 * (fluid below that, with an Outlook ghost table), inline styles only, no <style>, no remote CSS
 * or fonts, no scripts and no tracking. The only remote resource is the tenant's logo on the
 * tenant's own host, with its site name as the alt text.
 *
 * It follows the panel: the void background, a framed panel with the magenta and amber corner
 * marks of the sign-in page, Michroma for the heading, Rajdhani for text and Share Tech Mono for
 * codes and facts, each with email-safe fallbacks. Every cell that holds text carries its
 * background both as a bgcolor attribute and inline, so a client that drops CSS backgrounds still
 * keeps the dark ground under the light text instead of showing it on white.
 */
final class Layout
{
    public const HERO = "Michroma,'Trebuchet MS',Verdana,Arial,sans-serif";
    public const BODY = "Rajdhani,'Segoe UI',Helvetica,Arial,sans-serif";
    public const MONO = "'Share Tech Mono',Consolas,'Courier New',monospace";

    public static function e(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function html(MailBrand $brand, string $subject, string $heading, string $preheader, string $inner, string $reason): string
    {
        $bg = $brand->color('color_bg');
        $surface = $brand->color('color_surface');
        $line = $brand->color('color_surface2');
        $text = $brand->color('color_text');
        $dim = $brand->color('color_text_dim');
        $magenta = $brand->color('color_magenta');
        $amber = $brand->color('color_amber');
        $site = self::e($brand->siteName());
        $tagline = self::e($brand->tagline());
        $logo = self::e($brand->logoUrl());
        $home = self::e($brand->baseUrl);
        $domain = self::e($brand->domain);
        $hero = self::HERO;
        $body = self::BODY;
        $mono = self::MONO;
        $pre = self::e($preheader);
        $title = self::e($subject);
        $h = self::e($heading);
        $why = self::e($reason);
        $taglineCell = $tagline !== '' ? "<div style=\"font-family:{$mono};font-size:11px;line-height:16px;letter-spacing:1.5px;color:{$dim};\">{$tagline}</div>" : '';

        return <<<HTML
<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="x-apple-disable-message-reformatting">
<meta name="color-scheme" content="dark">
<meta name="supported-color-schemes" content="dark">
<title>{$title}</title>
<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
</head>
<body bgcolor="{$bg}" style="margin:0;padding:0;width:100%;background-color:{$bg};color:{$text};-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;">
<div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;color:{$bg};">{$pre}&#8199;&#65279;&#847;&#8199;&#65279;&#847;&#8199;&#65279;&#847;&#8199;&#65279;&#847;</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{$bg}" style="width:100%;background-color:{$bg};border-collapse:collapse;">
<tr><td align="center" bgcolor="{$bg}" style="padding:32px 12px;background-color:{$bg};">
<!--[if mso]><table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" align="center"><tr><td><![endif]-->
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" align="center" style="width:100%;max-width:600px;border-collapse:collapse;">
<tr><td bgcolor="{$bg}" style="padding:0 4px 18px 4px;background-color:{$bg};">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><tr>
<td width="44" valign="middle" bgcolor="{$bg}" style="width:44px;background-color:{$bg};"><a href="{$home}" style="text-decoration:none;color:{$text};"><img src="{$logo}" width="40" height="40" alt="{$site}" style="display:block;width:40px;height:40px;border:0;outline:none;font-family:{$hero};font-size:10px;color:{$text};"></a></td>
<td valign="middle" bgcolor="{$bg}" style="padding-left:12px;background-color:{$bg};"><div style="font-family:{$hero};font-size:15px;line-height:20px;letter-spacing:1px;text-transform:uppercase;color:{$text};">{$site}</div>{$taglineCell}</td>
</tr></table>
</td></tr>
<tr><td bgcolor="{$surface}" style="background-color:{$surface};border:1px solid {$line};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
<tr><td height="3" bgcolor="{$magenta}" style="height:3px;line-height:3px;font-size:3px;background-color:{$magenta};background-image:linear-gradient(90deg,{$magenta},{$amber});">&nbsp;</td></tr>
<tr><td bgcolor="{$surface}" style="padding:0;background-color:{$surface};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><tr>
<td width="18" height="18" bgcolor="{$surface}" style="width:18px;height:18px;font-size:1px;line-height:1px;background-color:{$surface};border-left:2px solid {$magenta};">&nbsp;</td>
<td bgcolor="{$surface}" style="font-size:1px;line-height:1px;background-color:{$surface};">&nbsp;</td>
</tr></table>
</td></tr>
<tr><td bgcolor="{$surface}" style="padding:6px 36px 8px 36px;background-color:{$surface};">
<h1 style="margin:0;font-family:{$hero};font-size:22px;line-height:30px;font-weight:400;letter-spacing:.5px;text-transform:uppercase;color:{$text};">{$h}</h1>
</td></tr>
{$inner}
<tr><td bgcolor="{$surface}" style="padding:0;background-color:{$surface};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><tr>
<td bgcolor="{$surface}" style="font-size:1px;line-height:1px;background-color:{$surface};">&nbsp;</td>
<td width="18" height="18" bgcolor="{$surface}" style="width:18px;height:18px;font-size:1px;line-height:1px;background-color:{$surface};border-right:2px solid {$amber};border-bottom:2px solid {$amber};">&nbsp;</td>
</tr></table>
</td></tr>
</table>
</td></tr>
<tr><td bgcolor="{$bg}" style="padding:18px 4px 0 4px;background-color:{$bg};font-family:{$body};font-size:13px;line-height:19px;color:{$dim};">
{$why}
</td></tr>
<tr><td bgcolor="{$bg}" style="padding:10px 4px 0 4px;background-color:{$bg};font-family:{$mono};font-size:11px;line-height:16px;letter-spacing:.5px;color:{$dim};">
{$site} &middot; <a href="{$home}" style="color:{$dim};text-decoration:underline;">{$domain}</a>
</td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr>
</table>
</body>
</html>
HTML;
    }

    public static function text(MailBrand $brand, string $heading, string $body, string $reason): string
    {
        $site = $brand->siteName();
        $rule = str_repeat('-', 40);
        return "{$site}\n{$rule}\n\n{$heading}\n\n" . trim($body) . "\n\n{$rule}\n{$reason}\n{$site} - {$brand->baseUrl}\n";
    }

    /** A paragraph row. $html is trusted markup built by the template (escape every value). */
    public static function para(MailBrand $brand, string $html, bool $dim = false): string
    {
        $surface = $brand->color('color_surface');
        $color = $brand->color($dim ? 'color_text_dim' : 'color_text');
        $font = self::BODY;
        return "<tr><td bgcolor=\"{$surface}\" style=\"padding:10px 36px 6px 36px;background-color:{$surface};font-family:{$font};font-size:16px;line-height:24px;color:{$color};\">{$html}</td></tr>\n";
    }

    /** The one-time code, large, spaced and selectable, with a caption under it. */
    public static function code(MailBrand $brand, string $code, string $caption): string
    {
        $surface = $brand->color('color_surface');
        $well = $brand->color('color_bg');
        $cyan = $brand->color('color_cyan');
        $magenta = $brand->color('color_magenta');
        $dim = $brand->color('color_text_dim');
        $mono = self::MONO;
        $c = self::e($code);
        $cap = self::e($caption);
        return <<<HTML
<tr><td bgcolor="{$surface}" style="padding:18px 36px 6px 36px;background-color:{$surface};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
<tr><td align="center" bgcolor="{$well}" style="padding:22px 8px 20px 8px;background-color:{$well};border:1px solid {$magenta};">
<div style="font-family:{$mono};font-size:38px;line-height:44px;letter-spacing:12px;color:{$cyan};padding-left:12px;">{$c}</div>
<div style="font-family:{$mono};font-size:11px;line-height:16px;letter-spacing:1px;color:{$dim};padding-top:10px;">{$cap}</div>
</td></tr>
</table>
</td></tr>

HTML;
    }

    /** A call to action, a bulletproof button (a padded link in a coloured cell), with the URL in text under it. Only http(s) URLs. */
    public static function button(MailBrand $brand, string $url, string $label): string
    {
        $surface = $brand->color('color_surface');
        $magenta = $brand->color('color_magenta');
        $bg = $brand->color('color_bg');
        $dim = $brand->color('color_text_dim');
        $cyan = $brand->color('color_cyan');
        $body = self::BODY;
        $mono = self::MONO;
        if (preg_match('~^https?://[^\s/?#]~i', $url) !== 1) {
            throw new \InvalidArgumentException('A mail button links only to an http(s) URL');
        }
        $u = self::e($url);
        $l = self::e($label);
        return <<<HTML
<tr><td bgcolor="{$surface}" style="padding:18px 36px 4px 36px;background-color:{$surface};">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><tr>
<td bgcolor="{$magenta}" style="background-color:{$magenta};"><a href="{$u}" style="display:inline-block;padding:13px 26px;font-family:{$body};font-size:15px;line-height:18px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;color:{$bg};text-decoration:none;">{$l}</a></td>
</tr></table>
</td></tr>
<tr><td bgcolor="{$surface}" style="padding:12px 36px 4px 36px;background-color:{$surface};font-family:{$mono};font-size:12px;line-height:18px;color:{$dim};word-break:break-all;">
<a href="{$u}" style="color:{$cyan};text-decoration:underline;">{$u}</a>
</td></tr>

HTML;
    }

    /**
     * Facts as label and value rows in the mono face (who, where, when).
     *
     * @param array<string, string> $facts
     */
    public static function facts(MailBrand $brand, array $facts): string
    {
        $surface = $brand->color('color_surface');
        $line = $brand->color('color_surface2');
        $dim = $brand->color('color_text_dim');
        $text = $brand->color('color_text');
        $mono = self::MONO;
        $rows = '';
        foreach ($facts as $k => $v) {
            $rows .= "<tr><td width=\"120\" valign=\"top\" bgcolor=\"{$surface}\" style=\"width:120px;padding:7px 10px 7px 0;background-color:{$surface};border-top:1px solid {$line};font-family:{$mono};font-size:12px;line-height:18px;color:{$dim};\">" . self::e($k) . "</td>"
                . "<td valign=\"top\" bgcolor=\"{$surface}\" style=\"padding:7px 0;background-color:{$surface};border-top:1px solid {$line};font-family:{$mono};font-size:13px;line-height:18px;color:{$text};word-break:break-word;\">" . self::e($v) . "</td></tr>";
        }
        return "<tr><td bgcolor=\"{$surface}\" style=\"padding:16px 36px 6px 36px;background-color:{$surface};\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"border-collapse:collapse;\">{$rows}</table></td></tr>\n";
    }

    /**
     * One event as a card: a bar in the severity's colour, a line of context, the title (a link when
     * $url is not empty) and the message. Every value is escaped here. Only http(s) URLs.
     */
    public static function notice(MailBrand $brand, string $color, string $context, string $title, string $message, string $url): string
    {
        $surface = $brand->color('color_surface');
        $well = $brand->color('color_bg');
        $text = $brand->color('color_text');
        $dim = $brand->color('color_text_dim');
        $body = self::BODY;
        $mono = self::MONO;
        $ctx = self::e($context);
        $t = self::e($title);
        if ($url !== '') {
            if (preg_match('~^https?://[^\s/?#]~i', $url) !== 1) {
                throw new \InvalidArgumentException('A mail notice links only to an http(s) URL');
            }
            $t = '<a href="' . self::e($url) . "\" style=\"color:{$text};text-decoration:underline;\">{$t}</a>";
        }
        $m = $message === '' ? '' : "<div style=\"font-family:{$body};font-size:15px;line-height:21px;color:{$dim};padding-top:4px;word-break:break-word;\">" . self::e($message) . '</div>';
        return <<<HTML
<tr><td bgcolor="{$surface}" style="padding:10px 36px 2px 36px;background-color:{$surface};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><tr>
<td width="4" bgcolor="{$color}" style="width:4px;font-size:1px;line-height:1px;background-color:{$color};">&nbsp;</td>
<td bgcolor="{$well}" style="padding:10px 14px 12px 14px;background-color:{$well};">
<div style="font-family:{$mono};font-size:11px;line-height:16px;color:{$dim};word-break:break-word;">{$ctx}</div>
<div style="font-family:{$body};font-size:17px;line-height:23px;font-weight:700;color:{$text};padding-top:3px;word-break:break-word;">{$t}</div>{$m}
</td></tr></table>
</td></tr>

HTML;
    }

    /** Space at the end of the panel body. */
    public static function end(MailBrand $brand): string
    {
        $surface = $brand->color('color_surface');
        return "<tr><td height=\"20\" bgcolor=\"{$surface}\" style=\"height:20px;font-size:1px;line-height:1px;background-color:{$surface};\">&nbsp;</td></tr>\n";
    }
}
