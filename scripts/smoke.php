<?php
/**
 * Spike smoke test for the c2pa PHP extension.
 *
 * Usage (inside ddev):
 *   php -d extension=/var/www/html/c2pa-php/target/release/libc2pa.so scripts/smoke.php
 *   # or after copying to the extension dir:
 *   php -d extension=c2pa scripts/smoke.php
 */

declare(strict_types=1);

$ext = 'c2pa';
if (!extension_loaded($ext) && !extension_loaded('c2pa_php')) {
    fwrite(STDERR, "Extension not loaded. Pass -d extension=... to php.\n");
    exit(1);
}

echo "PHP " . PHP_VERSION . PHP_EOL;
echo "ext version: " . \C2PA\C2PA::phpExtensionVersion() . PHP_EOL;
echo "c2pa-rs:     " . \C2PA\C2PA::rustLibraryVersion() . PHP_EOL;
echo "sdk name:    " . \C2PA\C2PA::rustLibraryName() . PHP_EOL;

$signer = new \C2PA\Signer();
$cert = getenv('C2PA_SMOKE_CERT') ?: '/var/www/html/.ddev/etc/c2pa/es256.pem';
$key = getenv('C2PA_SMOKE_KEY') ?: '/var/www/html/.ddev/etc/c2pa/es256.key';
$fixture = getenv('C2PA_SMOKE_IMAGE');

$signer->setCertificate($cert);
$signer->setKey($key);
$signer->setAlgorithm('es256');

echo "Signer cert: " . $signer->getCertificate() . PHP_EOL;
echo "generateSignature hook callable: " . (method_exists($signer, 'generateSignature') ? 'yes' : 'no') . PHP_EOL;

if ($fixture && is_file($fixture)) {
    $dest = sys_get_temp_dir() . '/c2pa-smoke-' . bin2hex(random_bytes(4)) . '.jpg';
    $manifest = json_encode([
        'title' => 'c2pa-php spike',
        'claim_generator' => 'c2pa-php spike',
        'assertions' => [
            [
                'label' => 'c2pa.actions',
                'data' => [
                    'actions' => [
                        ['action' => 'c2pa.created'],
                    ],
                ],
            ],
        ],
    ], JSON_THROW_ON_ERROR);

    $ok = $signer->sign($fixture, $dest, $manifest, null);
    echo "sign: " . ($ok ? 'ok' : 'fail') . " -> $dest" . PHP_EOL;
    if ($ok && is_file($dest)) {
        $json = \C2PA\Reader::read($dest);
        echo "read json bytes: " . strlen($json) . PHP_EOL;
        echo substr($json, 0, 200) . (strlen($json) > 200 ? '...' : '') . PHP_EOL;
    }
} else {
    echo "Skipping sign/read (set C2PA_SMOKE_IMAGE to a JPEG path to exercise).\n";
}

echo "SMOKE_OK\n";
