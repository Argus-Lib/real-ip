<?php
// Replay ../spec/vectors/realip-v1.json. Usage: php conformance.php [vectors.json]
require __DIR__ . '/argus_realip.php';

$path = $argv[1] ?? __DIR__ . '/../spec/vectors/realip-v1.json';
$doc = json_decode(file_get_contents($path), true);
$fail = 0;
foreach ($doc['cases'] as $c) {
    $opts = [];
    if (isset($c['config'])) {
        $k = $c['config'];
        if (isset($k['trusted_proxies'])) { $opts['trusted_proxies'] = $k['trusted_proxies']; }
        if (isset($k['header_order'])) { $opts['header_order'] = $k['header_order']; }
        if (array_key_exists('demap_ipv4', $k)) { $opts['demap_ipv4'] = $k['demap_ipv4']; }
    }
    $got = real_ip($c['remoteAddr'], $c['headers'], $opts);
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
echo 'PHP: all ' . count($doc['cases']) . " vectors passed\n";
