<?php
/**
 * Argus real-ip — resolve the real client IP behind proxies/CDNs, fail-closed.
 * Zero dependencies. Byte-identical to the Node reference (../spec/README.md).
 */

const DEFAULT_TRUSTED = ['127.0.0.0/8', '::1/128'];
const DEFAULT_ORDER = ['x-forwarded-for', 'forwarded', 'x-real-ip'];

// advisory CDN signatures: [name, client header, [signature headers]]
const CDN_SIGNATURES = [
    ['cloudflare', 'cf-connecting-ip', ['cf-connecting-ip', 'cf-ray']],
    ['cloudfront', 'cloudfront-viewer-address', ['x-amz-cf-id']],
    ['fastly', 'fastly-client-ip', ['fastly-client-ip']],
    ['akamai', 'true-client-ip', ['true-client-ip']],
    ['azure', 'x-azure-clientip', ['x-azure-clientip', 'x-azure-ref']],
];

function parse_v4(string $s): ?array {
    $parts = explode('.', $s);
    if (count($parts) !== 4) {
        return null;
    }
    $out = [];
    foreach ($parts as $p) {
        if (!preg_match('/^(0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$/', $p)) {
            return null;
        }
        $out[] = (int) $p;
    }
    return $out;
}

function parse_v6(string $in): ?array {
    if (strpos($in, ':') === false) {
        return null;
    }
    $s = $in;
    $embedded = null;
    if (preg_match('/:((?:\d{1,3}\.){3}\d{1,3})$/', $s, $m, PREG_OFFSET_CAPTURE)) {
        $v = parse_v4($m[1][0]);
        if ($v === null) {
            return null;
        }
        $embedded = [($v[0] << 8) | $v[1], ($v[2] << 8) | $v[3]];
        $s = substr($s, 0, $m[0][1]);
    }
    $compress = strpos($s, '::') !== false;
    if ($compress) {
        if (substr_count($s, '::') !== 1) {
            return null;
        }
        $idx = strpos($s, '::');
        $l = substr($s, 0, $idx);
        $r = substr($s, $idx + 2);
        $head = $l === '' ? [] : explode(':', $l);
        $tail = $r === '' ? [] : explode(':', $r);
    } else {
        $head = explode(':', $s);
        $tail = [];
    }
    $hv = [];
    foreach ($head as $h) {
        if (!preg_match('/^[0-9a-fA-F]{1,4}$/', $h)) {
            return null;
        }
        $hv[] = hexdec($h);
    }
    $tv = [];
    foreach ($tail as $h) {
        if (!preg_match('/^[0-9a-fA-F]{1,4}$/', $h)) {
            return null;
        }
        $tv[] = hexdec($h);
    }
    $ec = $embedded ? 2 : 0;
    if ($compress) {
        $need = 8 - count($hv) - count($tv) - $ec;
        if ($need < 1) {
            return null;
        }
        $groups = array_merge($hv, array_fill(0, $need, 0), $tv);
    } else {
        if (count($hv) + count($tv) + $ec !== 8) {
            return null;
        }
        $groups = array_merge($hv, $tv);
    }
    if ($embedded) {
        $groups = array_merge($groups, $embedded);
    }
    if (count($groups) !== 8) {
        return null;
    }
    $b = [];
    foreach ($groups as $g) {
        $b[] = ($g >> 8) & 0xff;
        $b[] = $g & 0xff;
    }
    return $b;
}

function to_bytes(string $s): ?array {
    $v4 = parse_v4($s);
    if ($v4 !== null) {
        return ['bytes' => $v4, 'fam' => 4];
    }
    $v6 = parse_v6($s);
    if ($v6 !== null) {
        return ['bytes' => $v6, 'fam' => 6];
    }
    return null;
}

function is_v4_mapped(array $b): bool {
    for ($i = 0; $i < 10; $i++) {
        if ($b[$i] !== 0) {
            return false;
        }
    }
    return $b[10] === 0xff && $b[11] === 0xff;
}

function canonical_v6(array $b): string {
    $g = [];
    for ($i = 0; $i < 8; $i++) {
        $g[] = (($b[$i * 2] << 8) | $b[$i * 2 + 1]) & 0xffff;
    }
    $bestStart = -1; $bestLen = 0; $cs = -1; $cl = 0;
    for ($i = 0; $i < 8; $i++) {
        if ($g[$i] === 0) {
            if ($cs === -1) { $cs = $i; $cl = 1; } else { $cl++; }
        } else {
            if ($cs !== -1 && $cl > $bestLen) { $bestStart = $cs; $bestLen = $cl; }
            $cs = -1;
        }
    }
    if ($cs !== -1 && $cl > $bestLen) { $bestStart = $cs; $bestLen = $cl; }
    $hx = array_map('dechex', $g);
    if ($bestLen >= 2) {
        $left = implode(':', array_slice($hx, 0, $bestStart));
        $right = implode(':', array_slice($hx, $bestStart + $bestLen));
        return $left . '::' . $right;
    }
    return implode(':', $hx);
}

/** @return ?string canonical IP or null */
function normalize($raw, bool $demap = true): ?string {
    $s = trim((string) $raw);
    if ($s === '') {
        return null;
    }
    if ($s[0] === '[') {
        $end = strpos($s, ']');
        if ($end === false) {
            return null;
        }
        $s = substr($s, 1, $end - 1);
    } elseif (preg_match('/^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/', $s, $m)) {
        $s = $m[1];
    }
    $pc = strpos($s, '%');
    if ($pc !== false) {
        $s = substr($s, 0, $pc);
    }
    $v4 = parse_v4($s);
    if ($v4 !== null) {
        return implode('.', $v4);
    }
    $v6 = parse_v6($s);
    if ($v6 === null) {
        return null;
    }
    if (is_v4_mapped($v6)) {
        $quad = $v6[12] . '.' . $v6[13] . '.' . $v6[14] . '.' . $v6[15];
        return $demap ? $quad : '::ffff:' . $quad;
    }
    return canonical_v6($v6);
}

function parse_net(string $entry): ?array {
    $slash = strpos($entry, '/');
    $addr = $slash === false ? $entry : substr($entry, 0, $slash);
    $a = to_bytes(trim($addr));
    if ($a === null) {
        return null;
    }
    if ($slash === false) {
        $bits = $a['fam'] === 4 ? 32 : 128;
    } else {
        $bits = (int) substr($entry, $slash + 1);
        if ($bits < 0 || $bits > ($a['fam'] === 4 ? 32 : 128)) {
            return null;
        }
    }
    return ['bytes' => $a['bytes'], 'fam' => $a['fam'], 'bits' => $bits];
}

function bits_match(array $a, array $b, int $bits): bool {
    for ($i = 0; $i < $bits; $i++) {
        $byte = $i >> 3;
        $shift = 7 - ($i % 8);
        if (((($a[$byte] >> $shift) & 1)) !== ((($b[$byte] >> $shift) & 1))) {
            return false;
        }
    }
    return true;
}

function is_trusted(string $ip, array $trusted): bool {
    $a = to_bytes($ip);
    if ($a === null) {
        return false;
    }
    foreach ($trusted as $e) {
        $net = parse_net($e);
        if ($net === null || $net['fam'] !== $a['fam']) {
            continue;
        }
        if (bits_match($a['bytes'], $net['bytes'], $net['bits'])) {
            return true;
        }
    }
    return false;
}

function for_tokens(string $value): array {
    $out = [];
    if (preg_match_all('/for=(?:"([^"]*)"|([^;,\s]+))/i', $value, $ms, PREG_SET_ORDER)) {
        foreach ($ms as $m) {
            $tok = ($m[1] ?? '') !== '' ? $m[1] : ($m[2] ?? '');
            if ($tok !== '') {
                $out[] = $tok;
            }
        }
    }
    return $out;
}

function extract_chain(string $name, array $lh, bool $demap): array {
    $key = strtolower($name);
    if (!isset($lh[$key])) {
        return [];
    }
    $vals = $lh[$key];
    $out = [];
    if ($key === 'forwarded') {
        foreach ($vals as $v) {
            foreach (for_tokens($v) as $tok) {
                $n = normalize($tok, $demap);
                if ($n !== null) { $out[] = $n; }
            }
        }
        return $out;
    }
    foreach ($vals as $v) {
        foreach (explode(',', (string) $v) as $tok) {
            $t = trim($tok);
            if ($t === '') { continue; }
            $n = normalize($t, $demap);
            if ($n !== null) { $out[] = $n; }
        }
    }
    return $out;
}

function lower_headers(array $headers): array {
    $lh = [];
    foreach ($headers as $k => $v) {
        $lh[strtolower((string) $k)] = is_array($v) ? $v : [$v];
    }
    return $lh;
}

function first_csv(?array $vals, bool $demap): ?string {
    if (!$vals || count($vals) === 0) {
        return null;
    }
    $tok = explode(',', (string) $vals[0])[0];
    return normalize($tok, $demap);
}

/** Authoritative: first configured CDN whose ranges contain the peer → ['name'=>, 'client_ip'=>]. */
function detect_cdn(string $remoteAddr, array $headers, ?array $cdn, bool $demap = true): ?array {
    if (!$cdn) {
        return null;
    }
    $peer = normalize($remoteAddr, $demap);
    if ($peer === null) {
        return null;
    }
    $lh = lower_headers($headers);
    foreach ($cdn as $e) {
        if (is_trusted($peer, $e['ranges'])) {
            return [
                'name' => $e['name'],
                'client_ip' => first_csv($lh[strtolower($e['header'])] ?? null, $demap),
            ];
        }
    }
    return null;
}

/** ADVISORY only: first known CDN whose signature header is present (for logging). */
function cdn_hint(array $headers): ?string {
    $lh = lower_headers($headers);
    foreach (CDN_SIGNATURES as $s) {
        foreach ($s[2] as $sig) {
            if (array_key_exists($sig, $lh)) {
                return $s[0];
            }
        }
    }
    return null;
}

/** @return ?string */
function real_ip(string $remoteAddr, array $headers, array $opts = []): ?string {
    $demap = $opts['demap_ipv4'] ?? true;
    $trusted = $opts['trusted_proxies'] ?? DEFAULT_TRUSTED;
    $order = $opts['header_order'] ?? DEFAULT_ORDER;
    $cdn = $opts['cdn'] ?? [];
    $peer = normalize($remoteAddr, $demap);
    if ($peer === null) {
        return null;
    }
    $lh = lower_headers($headers);

    // CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
    foreach ($cdn as $e) {
        if (is_trusted($peer, $e['ranges'])) {
            $client = first_csv($lh[strtolower($e['header'])] ?? null, $demap);
            if ($client !== null) {
                return $client;
            }
            break; // matched but header missing/invalid → fall through to the walk
        }
    }

    // Direct / own-proxy path. CDN ranges count as trusted.
    $trustedAll = $trusted;
    foreach ($cdn as $e) {
        $trustedAll = array_merge($trustedAll, $e['ranges']);
    }
    if (!is_trusted($peer, $trustedAll)) {
        return $peer;
    }
    foreach ($order as $name) {
        $chain = extract_chain($name, $lh, $demap);
        if (count($chain) === 0) {
            continue;
        }
        for ($i = count($chain) - 1; $i >= 0; $i--) {
            if (!is_trusted($chain[$i], $trustedAll)) {
                return $chain[$i];
            }
        }
        return $chain[0];
    }
    return $peer;
}
