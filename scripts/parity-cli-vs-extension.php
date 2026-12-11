#!/usr/bin/env php
<?php
/**
 * Semantic parity: CLI c2patool vs c2pa PHP extension (not byte-identical).
 *
 * Reuses c2pa_sign Kernel fixture certs + core image-test.jpg.
 * Bar: active_manifest present, title retained, no fatal validation
 * (untrusted test cert is OK — same as SignImageTest).
 *
 * ddev (extension loaded):
 *   ddev exec -- php8.5 -d extension=/var/www/html/c2pa-php/target/release/libc2pa.so \
 *     /var/www/html/c2pa-php/scripts/parity-cli-vs-extension.php
 *
 * Also proves factory CLI fallback helpers when this process has the extension
 * (Extension::isAvailable true) and documents the unloaded case separately
 * via factory-smoke.php without -d extension.
 */

declare(strict_types=1);

$autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
if (!is_file($autoload)) {
  fwrite(STDERR, "mediad8 vendor autoload missing\n");
  exit(1);
}
require $autoload;

use Jrglasgow\C2paTool\Extension;
use Jrglasgow\C2paTool\Readers;
use Jrglasgow\C2paTool\SignerFactory;
use Jrglasgow\C2paTool\Signers;
use Jrglasgow\C2paTool\Tool;
use Psr\Log\NullLogger;

const CERT_DIR = '/var/www/html/docroot/sites/default/c2pa_sign/tests/fixtures/certs';
const CERT = CERT_DIR . '/test-es256.pem';
const KEY = CERT_DIR . '/test-es256.key';
const FIXTURE = '/var/www/html/docroot/core/tests/fixtures/files/image-test.jpg';

function fail(string $msg): never {
  fwrite(STDERR, "FAIL: $msg\n");
  exit(2);
}

function copy_fixture(string $dest): void {
  if (!@copy(FIXTURE, $dest)) {
    fail("copy fixture to $dest");
  }
}

/**
 * @return array<string, mixed>
 */
function decode_store(string $json): array {
  $data = json_decode($json, TRUE);
  if (!is_array($data)) {
    fail('manifest JSON did not decode to array');
  }
  return $data;
}

/**
 * Same bar as Drupal SignImageTest::assertNoFatalValidationErrors.
 *
 * @param array<string, mixed> $report
 */
function assert_no_fatal_validation(array $report, string $label): void {
  if (($report['validation_state'] ?? NULL) === 'Invalid') {
    fail("$label validation_state=Invalid");
  }
  $failures = array_filter(
    $report['validation_results']['activeManifest']['failure'] ?? [],
    static fn(array $status): bool => ($status['code'] ?? '') !== 'signingCredential.untrusted',
  );
  if ($failures !== []) {
    fail("$label fatal validation: " . json_encode(array_values($failures)));
  }
}

/**
 * @param array<string, mixed> $report
 */
function assert_semantic(array $report, string $expected_title, string $label): void {
  $active = $report['active_manifest'] ?? NULL;
  if ($active === NULL || $active === '') {
    fail("$label missing active_manifest");
  }
  $manifests = $report['manifests'] ?? [];
  if (!is_array($manifests) || $manifests === []) {
    fail("$label missing manifests");
  }
  if (!isset($manifests[$active])) {
    fail("$label active_manifest not in manifests");
  }
  $title = $manifests[$active]['title'] ?? NULL;
  if ($title !== $expected_title) {
    fail("$label title expected '$expected_title' got " . var_export($title, TRUE));
  }
  assert_no_fatal_validation($report, $label);
}

$work = sys_get_temp_dir() . '/c2pa-parity-' . bin2hex(random_bytes(4));
mkdir($work, 0700);

$ext_ok = Extension::isAvailable();
echo 'extension_available=' . ($ext_ok ? 'yes' : 'no') . PHP_EOL;
if (!$ext_ok) {
  fail('Run with -d extension=.../libc2pa.so so both backends can be compared in one process');
}

foreach ([CERT, KEY, FIXTURE] as $path) {
  if (!is_file($path)) {
    fail("missing $path");
  }
}

$title = 'parity-semantic-title';
$manifest = [
  'title' => $title,
  'claim_generator' => 'c2pa-php parity',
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

// --- Extension sign ---
$ext_dest = "$work/extension.jpg";
copy_fixture($ext_dest);
$ext_signer = SignerFactory::createLocal(
  cert_path: CERT,
  key_path: KEY,
  algorithm: 'es256',
);
$ext_signer->setTsaUrl('');
if (!Signers::sign($ext_signer, $ext_dest, $ext_dest, $manifest, NULL)) {
  fail('extension Signers::sign returned false');
}
$ext_json = Readers::read($ext_dest);
$ext_report = decode_store($ext_json);
assert_semantic($ext_report, $title, 'extension');
echo 'extension_sign=ok active=' . $ext_report['active_manifest'] . PHP_EOL;

// --- CLI sign (c2patool via wrapper Signer) ---
$cli_dest = "$work/cli.jpg";
copy_fixture($cli_dest);
$tool = new Tool(new NullLogger());
$binary = getenv('C2PATOOL_PATH') ?: '';
if ($binary === '' || !is_executable($binary)) {
  $binary = trim((string) shell_exec('command -v c2patool'));
}
if ($binary === '' || !is_executable($binary)) {
  fail('c2patool not found (set C2PATOOL_PATH)');
}
$tool->setBinary($binary);
// Build CLI signer directly — do not use SignerFactory here (would pick extension).
$cli_signer = new \Jrglasgow\C2paTool\Signer($tool, CERT, KEY);
// Prefer no TSA for deterministic offline runs when the library allows empty ta_url
// via env; adjustManifest may still inject a default — tolerate network TSA.
try {
  if (!Signers::sign($cli_signer, $cli_dest, $cli_dest, $manifest, NULL)) {
    fail('CLI Signers::sign returned false');
  }
}
catch (Throwable $e) {
  fail('CLI sign error: ' . $e->getMessage());
}

$cli_json = Readers::read($cli_dest, $tool);
$cli_report = decode_store($cli_json);
assert_semantic($cli_report, $title, 'cli');
echo 'cli_sign=ok active=' . $cli_report['active_manifest'] . PHP_EOL;

// Cross-read: CLI-signed file via extension Reader (same process, extension loaded).
$cross = decode_store(\C2PA\Reader::read($cli_dest));
assert_semantic($cross, $title, 'extension-read-of-cli');
echo 'cross_read_cli_via_extension=ok' . PHP_EOL;

// Cross-read: extension-signed file via CLI Tool.
$cross2 = decode_store(Readers::read($ext_dest, $tool));
assert_semantic($cross2, $title, 'cli-read-of-extension');
echo 'cross_read_extension_via_cli=ok' . PHP_EOL;

// Allowlist parity (constants mirrored).
if (!\C2PA\Signer::mimeTypeAllowed('image/jpeg') || !\Jrglasgow\C2paTool\Signer::mimeTypeAllowed('image/jpeg')) {
  fail('mime allowlist jpeg');
}
if (!\C2PA\Signer::fileExtensionAllowed('jpg') || !\Jrglasgow\C2paTool\Signer::fileExtensionAllowed('jpg')) {
  fail('extension allowlist jpg');
}
echo 'allowlists=ok' . PHP_EOL;

// Byte identity is NOT required.
$bytes_same = hash_file('sha256', $ext_dest) === hash_file('sha256', $cli_dest);
echo 'bytes_identical=' . ($bytes_same ? 'yes' : 'no') . ' (no required)' . PHP_EOL;

echo "PARITY_OK\n";
