#!/usr/bin/env php
<?php
/**
 * Prove CLI fallback when the c2pa extension is NOT loaded.
 *
 * ddev (no -d extension):
 *   ddev exec -- php8.5 /var/www/html/c2pa-php/scripts/parity-cli-fallback.php
 */

declare(strict_types=1);

$autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
require $autoload;

use Jrglasgow\C2paTool\Extension;
use Jrglasgow\C2paTool\Readers;
use Jrglasgow\C2paTool\SignerFactory;
use Jrglasgow\C2paTool\Signers;
use Jrglasgow\C2paTool\Signer;
use Jrglasgow\C2paTool\Tool;
use Psr\Log\NullLogger;

const CERT = '/var/www/html/docroot/sites/default/c2pa_sign/tests/fixtures/certs/test-es256.pem';
const KEY = '/var/www/html/docroot/sites/default/c2pa_sign/tests/fixtures/certs/test-es256.key';
const FIXTURE = '/var/www/html/docroot/core/tests/fixtures/files/image-test.jpg';

if (Extension::isAvailable()) {
  fwrite(STDERR, "FAIL: extension is loaded; run without -d extension=...\n");
  exit(2);
}
echo "extension_available=no\n";

try {
  SignerFactory::createLocal(CERT, KEY);
  fwrite(STDERR, "FAIL: createLocal without Tool should throw\n");
  exit(3);
}
catch (InvalidArgumentException) {
  echo "factory_requires_tool=yes\n";
}

$tool = new Tool(new NullLogger());
$binary = trim((string) shell_exec('command -v c2patool'));
if ($binary === '' || !is_executable($binary)) {
  fwrite(STDERR, "FAIL: c2patool missing\n");
  exit(4);
}
$tool->setBinary($binary);

$signer = SignerFactory::createLocal(CERT, KEY, NULL, $tool);
if (!$signer instanceof Signer) {
  fwrite(STDERR, "FAIL: expected CLI Signer, got " . get_class($signer) . "\n");
  exit(5);
}
echo 'factory_backend=cli class=' . get_class($signer) . "\n";

$work = sys_get_temp_dir() . '/c2pa-fallback-' . bin2hex(random_bytes(4));
mkdir($work, 0700);
$dest = "$work/out.jpg";
copy(FIXTURE, $dest);

$manifest = [
  'title' => 'cli-fallback-title',
  'claim_generator' => 'parity-cli-fallback',
  'assertions' => [
    [
      'label' => 'c2pa.actions.v2',
      'data' => [
        'actions' => [
          [
            'action' => 'c2pa.created',
            'digitalSourceType' => 'http://cv.iptc.org/newscodes/digitalsourcetype/empty',
          ],
        ],
      ],
    ],
  ],
];

if (!Signers::sign($signer, $dest, $dest, $manifest, NULL)) {
  fwrite(STDERR, "FAIL: CLI sign failed\n");
  exit(6);
}

$json = Readers::read($dest, $tool);
$report = json_decode($json, TRUE);
if (empty($report['active_manifest'])) {
  fwrite(STDERR, "FAIL: no active_manifest\n");
  exit(7);
}
$title = $report['manifests'][$report['active_manifest']]['title'] ?? NULL;
if ($title !== 'cli-fallback-title') {
  fwrite(STDERR, "FAIL: title mismatch\n");
  exit(8);
}

echo "CLI_FALLBACK_OK\n";
