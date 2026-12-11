# c2pa (PHP extension)

PHP extension (`ext-php-rs`) bindings to the [C2PA Rust SDK](https://github.com/contentauth/c2pa-rs) (`c2pa` on crates.io).

- **Composer / package intent:** `c2pa`
- **PHP namespace:** `\C2PA\`
- **Module name:** `c2pa` (`extension_loaded('c2pa')`)
- **SDK pin:** crates.io `c2pa` **0.92.7**

Drupal modules must keep working via the [c2patool CLI wrapper](https://github.com/jrglasgow/c2patool) when this extension is not loaded.

Facade design: see Project doc `docs/c2pa-php-facade.md`.

## API

```php
\C2PA\C2PA::phpExtensionVersion();
\C2PA\C2PA::rustLibraryVersion();

$signer = new \C2PA\Signer();
$signer->setCertificate('/path/cert.pem');
$signer->setKey('/path/key.pem');
$signer->setAlgorithm('es256');
$signer->setTsaUrl('http://timestamp.digicert.com'); // or '' to disable
$signer->setReserveSize(20458);

// Raw binary in/out (PHP binary string).
$sig = $signer->generateSignature($claimBytes);

// Final — owns the full pipeline. Crypto goes through generateSignature
// via Zend dispatch so PHP subclasses can override only that method.
$signer->sign($source, $dest, $manifestJson, $parentPathOrNull);

\C2PA\Signer::mimeTypeAllowed('image/jpeg');
\C2PA\Signer::fileExtensionAllowed('png');

\C2PA\Reader::read('/path/asset.jpg'); // manifest store JSON
```

### KMS / subclass hook

```php
class KmsSigner extends \C2PA\Signer {
  public function generateSignature(string $data): string {
    // return raw signature bytes from AWS KMS (PHP SDK)
  }
}
```

Internally, `sign()` uses c2pa-rs `CallbackSigner` that re-enters PHP
`generateSignature` on the live object (implementation detail).

## Build inside ddev (required)

```bash
cd /Users/jamesglasgow/sites/mediad8_gov_build
ddev exec -- sudo bash /var/www/html/c2pa-php/scripts/ddev-build.sh

ddev exec -- php8.5 -d extension=/var/www/html/c2pa-php/target/release/libc2pa.so \
  /var/www/html/c2pa-php/scripts/override-smoke.php
```

`ddev-build.sh` installs rustup / `php8.5-dev` if missing after a container recreate.
Use `-j 1` (script default) to avoid OOM on ~6 GiB ddev RAM.

## Smoke / parity scripts

| Script | Purpose |
| --- | --- |
| `scripts/load-check.php` | versions + local sign/read |
| `scripts/base-sign-smoke.php` | base `\C2PA\Signer::sign` |
| `scripts/override-smoke.php` | PHP subclass override is invoked + parent::generateSignature path |
| `scripts/parity-cli-vs-extension.php` | Semantic CLI vs extension parity (not byte-identical); needs `-d extension=…` |
| `scripts/parity-cli-fallback.php` | Factory returns CLI Signer when extension **unloaded** |

Packaging / gov CLI-only notes: Project doc `docs/c2pa-packaging.md`. Live KMS: `docs/c2pa-kms-live-smoke.md`.

## CLI fallback

Do not remove or break the c2patool path used by `jrglasgow/c2patool` and Drupal `c2pa_sign` 1.x.
