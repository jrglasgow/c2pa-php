<?php
declare(strict_types=1);
$cert = '/var/www/html/.ddev/etc/c2pa/es256.pem';
$key = '/var/www/html/.ddev/etc/c2pa/es256.key';
$fixture = '/var/www/html/docroot/core/tests/fixtures/files/image-test.jpg';
$signer = new \C2PA\Signer();
$signer->setCertificate($cert);
$signer->setKey($key);
$signer->setAlgorithm('es256');
$signer->setTsaUrl('');
$dest = sys_get_temp_dir() . '/c2pa-base-' . bin2hex(random_bytes(4)) . '.jpg';
try {
  $ok = $signer->sign($fixture, $dest, json_encode(['title' => 'base']), null);
  echo 'base_sign=' . ($ok ? 'ok' : 'fail') . PHP_EOL;
  echo 'file=' . (is_file($dest) ? 'yes' : 'no') . PHP_EOL;
} catch (Throwable $e) {
  echo 'base_error=' . $e->getMessage() . PHP_EOL;
  exit(1);
}
echo "BASE_OK\n";
