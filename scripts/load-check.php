<?php
declare(strict_types=1);

echo 'PHP ' . PHP_VERSION . PHP_EOL;
echo 'loaded=' . (extension_loaded('c2pa') ? 'yes' : 'no') . PHP_EOL;
echo 'ext=' . \C2PA\C2PA::phpExtensionVersion() . PHP_EOL;
echo 'rs=' . \C2PA\C2PA::rustLibraryVersion() . PHP_EOL;
echo 'name=' . \C2PA\C2PA::rustLibraryName() . PHP_EOL;

$signer = new \C2PA\Signer();
echo 'class=' . get_class($signer) . PHP_EOL;
echo 'generateSignature=' . (method_exists($signer, 'generateSignature') ? 'yes' : 'no') . PHP_EOL;
echo 'sign=' . (method_exists($signer, 'sign') ? 'yes' : 'no') . PHP_EOL;
echo 'Reader::read=' . (method_exists(\C2PA\Reader::class, 'read') ? 'yes' : 'no') . PHP_EOL;

$cert = getenv('C2PA_SMOKE_CERT') ?: '/var/www/html/.ddev/etc/c2pa/es256.pem';
$key = getenv('C2PA_SMOKE_KEY') ?: '/var/www/html/.ddev/etc/c2pa/es256.key';
$fixture = getenv('C2PA_SMOKE_IMAGE') ?: '/var/www/html/docroot/core/tests/fixtures/files/image-test.jpg';

if (!is_file($cert) || !is_file($key) || !is_file($fixture)) {
  echo "SKIP_SIGN missing cert/key/fixture\n";
  echo "LOAD_OK\n";
  exit(0);
}

$signer->setCertificate($cert);
$signer->setKey($key);
$signer->setAlgorithm('es256');

$dest = sys_get_temp_dir() . '/c2pa-smoke-' . bin2hex(random_bytes(4)) . '.jpg';
// Intentionally minimal: Create intent is set in Rust when no parent is given.
$manifest = json_encode([
  'title' => 'c2pa-php spike',
  'claim_generator' => 'c2pa-php spike',
], JSON_THROW_ON_ERROR);

try {
  $ok = $signer->sign($fixture, $dest, $manifest, null);
  echo 'sign=' . ($ok ? 'ok' : 'fail') . ' dest=' . $dest . PHP_EOL;
  if ($ok && is_file($dest)) {
    $json = \C2PA\Reader::read($dest);
    echo 'read_bytes=' . strlen($json) . PHP_EOL;
    echo 'read_prefix=' . substr($json, 0, 160) . PHP_EOL;
  }
}
catch (Throwable $e) {
  echo 'SIGN_ERROR ' . $e->getMessage() . PHP_EOL;
  exit(2);
}

echo "LOAD_OK\n";
