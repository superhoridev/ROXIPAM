<?php

namespace App\Support;

/**
 * Decides whether an uploaded SVG is a plain picture. Anything that can run script, load another
 * document or reach the network is refused rather than cleaned: no script or foreign-HTML
 * elements, no event-handler attributes, no links other than to the image itself or an inline
 * raster image, no DOCTYPE, entities or processing instructions, no CSS that imports or fetches.
 * Branding images are also served only through BrandingController::sendImage() with a sandbox
 * CSP, so this is the first of two locks.
 */
final class SvgGuard
{
    private const SVG_NS = 'http://www.w3.org/2000/svg';
    private const XLINK_NS = 'http://www.w3.org/1999/xlink';

    /** Editor metadata namespaces browsers ignore. */
    private const INERT_NS = [
        'http://www.inkscape.org/namespaces/inkscape',
        'http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd',
        'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
        'http://purl.org/dc/elements/1.1/',
        'http://creativecommons.org/ns#',
        'http://web.resource.org/cc/',
        'http://ns.adobe.com/AdobeIllustrator/10.0/',
        'http://ns.adobe.com/Graphs/1.0/',
        'http://ns.adobe.com/SaveForWeb/1.0/',
        'http://ns.adobe.com/Extensibility/1.0/',
        'http://www.bohemiancoding.com/sketch/ns',
    ];

    private const ELEMENTS = [
        'svg', 'g', 'defs', 'symbol', 'use', 'title', 'desc', 'metadata', 'switch',
        'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
        'text', 'tspan', 'textpath',
        'lineargradient', 'radialgradient', 'stop', 'pattern', 'clippath', 'mask', 'marker',
        'image', 'style',
        'filter', 'feblend', 'fecolormatrix', 'fecomponenttransfer', 'fecomposite', 'feconvolvematrix',
        'fediffuselighting', 'fedisplacementmap', 'fedistantlight', 'fedropshadow', 'feflood', 'fefunca',
        'fefuncb', 'fefuncg', 'fefuncr', 'fegaussianblur', 'femerge', 'femergenode',
        'femorphology', 'feoffset', 'fepointlight', 'fespecularlighting', 'fespotlight', 'fetile', 'feturbulence',
    ];

    /** Returns null for a plain picture, otherwise why it was refused. */
    public static function problem(string $svg): ?string
    {
        if (preg_match('/<!DOCTYPE|<!ENTITY/i', $svg)) {
            return 'it declares a DOCTYPE or entities';
        }
        $doc = new \DOMDocument();
        $prev = libxml_use_internal_errors(true);
        try {
            $loaded = $doc->loadXML($svg, LIBXML_NONET | LIBXML_NOCDATA);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($prev);
        }
        if (!$loaded || !$doc->documentElement) {
            return 'it is not well-formed XML';
        }
        $root = $doc->documentElement;
        if ($root->namespaceURI !== self::SVG_NS || strtolower($root->localName) !== 'svg') {
            return 'its root element is not <svg>';
        }
        return self::walk($doc);
    }

    private static function walk(\DOMNode $node): ?string
    {
        foreach ($node->childNodes as $child) {
            if ($child instanceof \DOMProcessingInstruction) {
                return 'it contains a processing instruction';
            }
            if ($child instanceof \DOMEntityReference) {
                return 'it uses entities';
            }
            if (!$child instanceof \DOMElement) {
                continue;
            }
            $ns = (string) $child->namespaceURI;
            $name = strtolower((string) $child->localName);
            if ($ns === self::SVG_NS) {
                if (!in_array($name, self::ELEMENTS, true)) {
                    return "it contains a <{$name}> element";
                }
                if ($name === 'style' && ($why = self::cssProblem((string) $child->textContent)) !== null) {
                    return $why;
                }
            } elseif (!in_array($ns, self::INERT_NS, true)) {
                return 'it contains an element from another namespace (' . ($ns === '' ? 'none' : $ns) . ')';
            }
            foreach ($child->attributes ?? [] as $attr) {
                if (($why = self::attributeProblem($attr)) !== null) {
                    return $why;
                }
            }
            if (($why = self::walk($child)) !== null) {
                return $why;
            }
        }
        return null;
    }

    private static function attributeProblem(\DOMAttr $attr): ?string
    {
        $name = strtolower((string) $attr->localName);
        $ns = (string) $attr->namespaceURI;
        $value = (string) $attr->value;
        if (str_starts_with($name, 'on')) {
            return "it has an event handler ({$name})";
        }
        if ($name === 'href' || $name === 'src' || ($ns === self::XLINK_NS)) {
            $v = trim($value);
            if ($v !== '' && !str_starts_with($v, '#') && !preg_match('#^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]*$#i', $v)) {
                return 'it links to something other than itself or an inline raster image';
            }
        }
        if ($name === 'style' || $name === 'filter' || $name === 'mask' || $name === 'clip-path' || $name === 'fill' || $name === 'stroke'
            || $name === 'marker-start' || $name === 'marker-mid' || $name === 'marker-end' || $name === 'cursor') {
            return self::cssProblem($value);
        }
        if (preg_match('/(java|vb)script\s*:|data\s*:\s*text\/html/i', preg_replace('/[\x00-\x20]+/', '', $value) ?? '')) {
            return "it has a script URL in {$name}";
        }
        return null;
    }

    private static function cssProblem(string $css): ?string
    {
        $flat = strtolower(preg_replace('/\/\*.*?\*\/|\\\\/s', '', $css) ?? '');
        if (str_contains($flat, '@import') || str_contains($flat, 'expression(') || str_contains($flat, 'javascript:') || str_contains($flat, '-moz-binding') || str_contains($flat, 'behavior:')) {
            return 'its CSS imports or runs something';
        }
        if (preg_match_all('/url\s*\(\s*([\'"]?)\s*([^)\'"]*)/i', $flat, $m)) {
            foreach ($m[2] as $target) {
                if (!str_starts_with(trim($target), '#')) {
                    return 'its CSS loads an outside resource';
                }
            }
        }
        return null;
    }
}
