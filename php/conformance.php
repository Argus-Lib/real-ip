<?php
// Replay the real-ip conformance vectors against argus_realip.
// Loads both realip-v1.json and its sibling cdn-v1.json.
// Usage: php conformance.php [vectors.json]
require __DIR__ . '/argus_realip.php';

$path = $argv[1] ?? __DIR__ . '/../spec/vectors/realip-v1.json';
$here = dirname(realpath($path));
$files = [$path];
$sib = $here . '/cdn-v1.json';
if (realpath($sib) !== realpath($path) && file_exists($sib)) {
    $files[] = $sib;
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
    if (!empty($c['detect'])) {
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
if ($fail) {
    fwrite(STDERR, "PHP: {$fail} failed\n");
    exit(1);
}
echo 'PHP: all ' . count($cases) . " vectors passed\n";
