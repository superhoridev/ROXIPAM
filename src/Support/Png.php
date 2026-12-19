<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Just enough PNG to make app icons without the GD extension (production installs do not have
 * it): decode a non-interlaced PNG of any colour type and bit depth to 8-bit RGBA, scale it into a
 * square on a solid background, and write an opaque RGB PNG. Images are RGBA byte strings, four
 * bytes per pixel, row by row.
 */
final class Png
{
    /** Larger sources are refused: decoding is a PHP loop over every byte. */
    public const MAX_PIXELS = 2048 * 2048;

    private const SIGNATURE = "\x89PNG\r\n\x1a\n";

    /** @return array{0: int, 1: int, 2: string}|null width, height and RGBA bytes, or null when the data is not a PNG this can read */
    public static function decode(string $data): ?array
    {
        if (!str_starts_with($data, self::SIGNATURE)) {
            return null;
        }
        $pos = 8;
        $len = strlen($data);
        $header = null;
        $palette = '';
        $trns = null;
        $idat = '';
        while ($pos + 12 <= $len) {
            $size = unpack('N', substr($data, $pos, 4))[1];
            $type = substr($data, $pos + 4, 4);
            if ($size > $len - $pos - 12) {
                return null;
            }
            $chunk = substr($data, $pos + 8, $size);
            $pos += 12 + $size;
            if ($type === 'IHDR' && $size === 13) {
                $header = unpack('Nw/Nh/Cdepth/Ctype/Ccompression/Cfilter/Cinterlace', $chunk);
            } elseif ($type === 'PLTE') {
                $palette = $chunk;
            } elseif ($type === 'tRNS') {
                $trns = $chunk;
            } elseif ($type === 'IDAT') {
                $idat .= $chunk;
            } elseif ($type === 'IEND') {
                break;
            }
        }
        if ($header === null || $idat === '') {
            return null;
        }
        ['w' => $w, 'h' => $h, 'depth' => $depth, 'type' => $type] = $header;
        $valid = [0 => [1, 2, 4, 8, 16], 2 => [8, 16], 3 => [1, 2, 4, 8], 4 => [8, 16], 6 => [8, 16]];
        if ($w < 1 || $h < 1 || $w * $h > self::MAX_PIXELS || !in_array($depth, $valid[$type] ?? [], true)
            || $header['compression'] !== 0 || $header['filter'] !== 0 || $header['interlace'] !== 0
            || ($type === 3 && $palette === '')) {
            return null;
        }
        $channels = [0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4][$type];
        $bits = $channels * $depth;
        $rowBytes = intdiv($w * $bits + 7, 8);
        $step = max(1, intdiv($bits, 8));
        $expected = $h * ($rowBytes + 1);
        $raw = @gzuncompress($idat, $expected + 1);
        if (!is_string($raw) || strlen($raw) < $expected) {
            return null;
        }

        $alphaOf = [];
        if ($type === 3 && $trns !== null) {
            $alphaOf = array_values(unpack('C*', $trns) ?: []);
        }
        $key = null;
        if ($type === 0 && $trns !== null && strlen($trns) >= 2) {
            $key = [unpack('n', $trns)[1]];
        } elseif ($type === 2 && $trns !== null && strlen($trns) >= 6) {
            $key = array_values(unpack('n3', $trns));
        }
        $maxSample = (1 << $depth) - 1;

        $out = '';
        $prev = array_fill(0, $rowBytes, 0);
        for ($y = 0; $y < $h; $y++) {
            $offset = $y * ($rowBytes + 1);
            $filter = ord($raw[$offset]);
            $cur = array_values(unpack('C*', substr($raw, $offset + 1, $rowBytes)));
            switch ($filter) {
                case 0:
                    break;
                case 1:
                    for ($i = $step; $i < $rowBytes; $i++) {
                        $cur[$i] = ($cur[$i] + $cur[$i - $step]) & 0xff;
                    }
                    break;
                case 2:
                    for ($i = 0; $i < $rowBytes; $i++) {
                        $cur[$i] = ($cur[$i] + $prev[$i]) & 0xff;
                    }
                    break;
                case 3:
                    for ($i = 0; $i < $rowBytes; $i++) {
                        $left = $i >= $step ? $cur[$i - $step] : 0;
                        $cur[$i] = ($cur[$i] + (($left + $prev[$i]) >> 1)) & 0xff;
                    }
                    break;
                case 4:
                    for ($i = 0; $i < $rowBytes; $i++) {
                        $a = $i >= $step ? $cur[$i - $step] : 0;
                        $b = $prev[$i];
                        $c = $i >= $step ? $prev[$i - $step] : 0;
                        $p = $a + $b - $c;
                        $pa = abs($p - $a);
                        $pb = abs($p - $b);
                        $pc = abs($p - $c);
                        $cur[$i] = ($cur[$i] + ($pa <= $pb && $pa <= $pc ? $a : ($pb <= $pc ? $b : $c))) & 0xff;
                    }
                    break;
                default:
                    return null;
            }
            $prev = $cur;

            $samples = self::samples($cur, $w * $channels, $depth);
            $px = [];
            for ($x = 0; $x < $w; $x++) {
                $s = $x * $channels;
                switch ($type) {
                    case 0:
                        $v = $depth === 16 ? $samples[$s] >> 8 : intdiv($samples[$s] * 255, $maxSample);
                        array_push($px, $v, $v, $v, $key !== null && $samples[$s] === $key[0] ? 0 : 255);
                        break;
                    case 2:
                        $transparent = $key !== null && $samples[$s] === $key[0] && $samples[$s + 1] === $key[1] && $samples[$s + 2] === $key[2];
                        $shift = $depth === 16 ? 8 : 0;
                        array_push($px, $samples[$s] >> $shift, $samples[$s + 1] >> $shift, $samples[$s + 2] >> $shift, $transparent ? 0 : 255);
                        break;
                    case 3:
                        $i = $samples[$s];
                        if (3 * $i + 2 >= strlen($palette)) {
                            return null;
                        }
                        array_push($px, ord($palette[3 * $i]), ord($palette[3 * $i + 1]), ord($palette[3 * $i + 2]), $alphaOf[$i] ?? 255);
                        break;
                    case 4:
                        $shift = $depth === 16 ? 8 : 0;
                        $v = $samples[$s] >> $shift;
                        array_push($px, $v, $v, $v, $samples[$s + 1] >> $shift);
                        break;
                    default:
                        $shift = $depth === 16 ? 8 : 0;
                        array_push($px, $samples[$s] >> $shift, $samples[$s + 1] >> $shift, $samples[$s + 2] >> $shift, $samples[$s + 3] >> $shift);
                }
            }
            $out .= pack('C*', ...$px);
        }
        return [$w, $h, $out];
    }

    /**
     * The RGBA image scaled to fit a $box x $box square (aspect kept), centred on a $size x $size
     * canvas of $background (#rrggbb), flattened to an opaque RGB PNG.
     */
    public static function icon(int $w, int $h, string $rgba, int $size, int $box, string $background): string
    {
        $bg = array_map('hexdec', str_split(ltrim($background, '#'), 2));
        $scale = min($box / $w, $box / $h);
        $dw = max(1, (int) round($w * $scale));
        $dh = max(1, (int) round($h * $scale));
        $left = intdiv($size - $dw, 2);
        $top = intdiv($size - $dh, 2);
        $xs = self::weights($w, $dw);
        $ys = self::weights($h, $dh);
        $bgPixel = pack('C3', ...$bg);
        $bgRow = str_repeat($bgPixel, $size);

        $raw = '';
        for ($y = 0; $y < $size; $y++) {
            $dy = $y - $top;
            if ($dy < 0 || $dy >= $dh) {
                $raw .= "\0" . $bgRow;
                continue;
            }
            $row = [];
            foreach ($xs as $col) {
                $r = $g = $b = $a = 0.0;
                foreach ($ys[$dy] as [$sy, $wy]) {
                    $base = $sy * $w;
                    foreach ($col as [$sx, $wx]) {
                        $o = 4 * ($base + $sx);
                        $weight = $wy * $wx;
                        $alpha = ord($rgba[$o + 3]) * $weight;
                        $r += ord($rgba[$o]) * $alpha;
                        $g += ord($rgba[$o + 1]) * $alpha;
                        $b += ord($rgba[$o + 2]) * $alpha;
                        $a += $alpha;
                    }
                }
                $coverage = $a / 255;
                array_push(
                    $row,
                    (int) round($r / 255 + $bg[0] * (1 - $coverage)),
                    (int) round($g / 255 + $bg[1] * (1 - $coverage)),
                    (int) round($b / 255 + $bg[2] * (1 - $coverage)),
                );
            }
            $raw .= "\0" . substr($bgRow, 0, 3 * $left) . pack('C*', ...array_map(static fn ($v) => max(0, min(255, $v)), $row))
                . substr($bgRow, 0, 3 * ($size - $left - $dw));
        }
        return self::SIGNATURE
            . self::chunk('IHDR', pack('NNCCCCC', $size, $size, 8, 2, 0, 0, 0))
            . self::chunk('IDAT', (string) gzcompress($raw, 9))
            . self::chunk('IEND', '');
    }

    /** @return array{0: int, 1: int}|null width and height from the header, without decoding */
    public static function size(string $data): ?array
    {
        if (!str_starts_with($data, self::SIGNATURE) || substr($data, 12, 4) !== 'IHDR') {
            return null;
        }
        $d = unpack('Nw/Nh', substr($data, 16, 8));
        return [$d['w'], $d['h']];
    }

    /** @param list<int> $bytes @return list<int> one value per sample */
    private static function samples(array $bytes, int $count, int $depth): array
    {
        if ($depth === 8) {
            return $bytes;
        }
        $out = [];
        if ($depth === 16) {
            for ($i = 0; $i < $count; $i++) {
                $out[] = ($bytes[2 * $i] << 8) | $bytes[2 * $i + 1];
            }
            return $out;
        }
        $perByte = intdiv(8, $depth);
        $mask = (1 << $depth) - 1;
        for ($i = 0; $i < $count; $i++) {
            $byte = $bytes[intdiv($i, $perByte)];
            $out[] = ($byte >> (8 - $depth * ($i % $perByte + 1))) & $mask;
        }
        return $out;
    }

    /**
     * For each of $dst output positions, the source positions and weights (summing to 1) that make
     * it: an area average when shrinking, linear interpolation between pixel centres when growing.
     *
     * @return list<list<array{0: int, 1: float}>>
     */
    private static function weights(int $src, int $dst): array
    {
        $ratio = $src / $dst;
        $out = [];
        for ($i = 0; $i < $dst; $i++) {
            $taps = [];
            if ($ratio > 1) {
                $from = $i * $ratio;
                $to = $from + $ratio;
                for ($s = (int) floor($from); $s < min($src, (int) ceil($to)); $s++) {
                    $cover = min($to, $s + 1) - max($from, $s);
                    if ($cover > 0) {
                        $taps[] = [$s, $cover / $ratio];
                    }
                }
            } else {
                $pos = max(0.0, min($src - 1.0, ($i + 0.5) * $ratio - 0.5));
                $s = (int) floor($pos);
                $f = $pos - $s;
                $taps[] = [$s, 1 - $f];
                if ($f > 0 && $s + 1 < $src) {
                    $taps[] = [$s + 1, $f];
                }
            }
            $out[] = $taps;
        }
        return $out;
    }

    private static function chunk(string $type, string $data): string
    {
        return pack('N', strlen($data)) . $type . $data . pack('N', crc32($type . $data));
    }
}
