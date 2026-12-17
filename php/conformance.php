<?php
// Replay the real-ip conformance vectors against argus_realip.
// Loads both realip-v1.json and its sibling cdn-v1.json.
// Usage: php conformance.php [vectors.json]
require __DIR__ . '/argus_realip.php';

$path = $argv[1] ?? __DIR__ . '/../spec/vectors/realip-v1.json';
$here = dirname(realpath($path));
$files = [$path];
foreach (['cdn-v1.json', 'cdn-ranges-v1.json'] as $extra) {
    $sib = $here . '/' . $extra;
    if (realpath($sib) !== realpath($path) && file_exists($sib)) {
        $files[] = $sib;
    }
}
$cases = [];
foreach ($files as $f) {
    $doc = json_decode(file_get_contents($f), true);
    $cases = array_merge($cases, $doc['cases']);
}

$fail = 0;
foreach ($cases as $c) {
    $k = $c['config'] ?? [];
    $cdn = $k['cdn'] ?? null;
    if (isset($c['cdn']) && isset($c['text'])) {           // range-parser case
        $got = parse_cdn_ranges($c['cdn'], $c['text']);
    } elseif (!empty($c['detect'])) {
        $d = detect_cdn($c['remoteAddr'], $c['headers'], $cdn);
        $got = $d ? $d['name'] : null;
    } else {
        $opts = [];
        if (isset($k['trusted_proxies'])) { $opts['trusted_proxies'] = $k['trusted_proxies']; }
        if (isset($k['header_order'])) { $opts['header_order'] = $k['header_order']; }
        if (array_key_exists('demap_ipv4', $k)) { $opts['demap_ipv4'] = $k['demap_ipv4']; }
        if ($cdn !== null) { $opts['cdn'] = $cdn; }
        $got = real_ip($c['remoteAddr'], $c['headers'], $opts);
    }
    $want = $c['expect'];
    if ($got !== $want) {
        echo "FAIL {$c['name']}: got " . var_export($got, true) . ' want ' . var_export($want, true) . "\n";
        $fail++;
    }
}

// offline resolver self-check (stubbed fetch — no network)
$vis = "203.0.113.0/24\n2001:db8:cf::/48\n";
$res = create_resolver([
    'auto' => true,
    'fetch' => fn ($url) => str_contains($url, 'cloudflare') ? $vis : '',
]);
foreach ([
    [$res->resolve('203.0.113.10', ['cf-connecting-ip' => '192.0.2.7']), '192.0.2.7'],
    [$res->resolve('192.0.2.55', ['cf-connecting-ip' => '10.0.0.1']), '192.0.2.55'],
] as [$g, $w]) {
    if ($g !== $w) {
        echo 'FAIL resolver: got ' . var_export($g, true) . " want $w\n";
        $fail++;
    }
}

if ($fail) {
    fwrite(STDERR, "PHP: {$fail} failed\n");
    exit(1);
}
echo 'PHP: all ' . count($cases) . " vectors passed\n";
