<?php
/**
 * Prove PHP subclasses overriding generateSignature are invoked during sign().
 *
 *   php8.5 -d extension=.../libc2pa.so scripts/override-smoke.php
 */

declare(strict_types=1);

if (!extension_loaded('c2pa')) {
  fwrite(STDERR, "extension c2pa not loaded\n");
  exit(1);
}

final class ProbeSigner extends \C2PA\Signer {
  public static int $calls = 0;
  public static int $lastPayloadLen = 0;

  public function generateSignature(string $data): string {
    self::$calls++;
    self::$lastPayloadLen = strlen($data);
    throw new RuntimeException('PROBE_OVERRIDE_HIT');
  }
}

final class CountingLocalSigner extends \C2PA\Signer {
  public static int $calls = 0;

  public function generateSignature(string $data): string {
    self::$calls++;
    return parent::generateSignature($data);
  }
}

$cert = getenv('C2PA_SMOKE_CERT') ?: '/var/www/html/.ddev/etc/c2pa/es256.pem';
$key = getenv('C2PA_SMOKE_KEY') ?: '/var/www/html/.ddev/etc/c2pa/es256.key';
$fixture = getenv('C2PA_SMOKE_IMAGE') ?: '/var/www/html/docroot/core/tests/fixtures/files/image-test.jpg';

foreach ([$cert, $key, $fixture] as $path) {
  if (!is_file($path)) {
    fwrite(STDERR, "missing $path\n");
    exit(1);
  }
}

$manifest = json_encode([
  'title' => 'override-smoke',
], JSON_THROW_ON_ERROR);

// 1) Override must be dispatched (throws before producing a real signature).
$probe = new ProbeSigner();
$probe->setCertificate($cert);
$probe->setKey($key);
$probe->setAlgorithm('es256');
$probe->setTsaUrl(''); // avoid network during probe

$dest = sys_get_temp_dir() . '/c2pa-probe-' . bin2hex(random_bytes(4)) . '.jpg';
$hit = false;
try {
  $probe->sign($fixture, $dest, $manifest, null);
}
catch (Throwable $e) {
  $msg = $e->getMessage();
  if (str_contains($msg, 'PROBE_OVERRIDE_HIT') || ProbeSigner::$calls > 0) {
    $hit = true;
  }
  echo 'probe_exception=' . $msg . PHP_EOL;
}

echo 'probe_calls=' . ProbeSigner::$calls . PHP_EOL;
echo 'probe_payload_len=' . ProbeSigner::$lastPayloadLen . PHP_EOL;
if (!$hit || ProbeSigner::$calls < 1) {
  fwrite(STDERR, "FAIL: generateSignature override was not invoked\n");
  exit(2);
}
echo "PROBE_OK\n";

// 2) Override that delegates to parent should still produce a signed asset.
$counter = new CountingLocalSigner();
$counter->setCertificate($cert);
$counter->setKey($key);
$counter->setAlgorithm('es256');
$counter->setTsaUrl('');

$dest2 = sys_get_temp_dir() . '/c2pa-count-' . bin2hex(random_bytes(4)) . '.jpg';
$ok = $counter->sign($fixture, $dest2, $manifest, null);
echo 'count_calls=' . CountingLocalSigner::$calls . PHP_EOL;
echo 'sign_ok=' . ($ok ? 'yes' : 'no') . PHP_EOL;

if (!$ok || CountingLocalSigner::$calls < 1 || !is_file($dest2)) {
  fwrite(STDERR, "FAIL: counting local sign via parent::generateSignature\n");
  exit(3);
}

$json = \C2PA\Reader::read($dest2);
echo 'read_bytes=' . strlen($json) . PHP_EOL;

// Allowlist helpers (implement-local-sign-read progress).
echo 'mime_jpeg=' . (\C2PA\Signer::mimeTypeAllowed('image/jpeg') ? 'yes' : 'no') . PHP_EOL;
echo 'ext_png=' . (\C2PA\Signer::fileExtensionAllowed('png') ? 'yes' : 'no') . PHP_EOL;
echo 'mime_bad=' . (\C2PA\Signer::mimeTypeAllowed('text/plain') ? 'yes' : 'no') . PHP_EOL;

echo "OVERRIDE_SMOKE_OK\n";
