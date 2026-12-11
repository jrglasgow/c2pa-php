# c2pa (PHP extension)

PHP extension (`ext-php-rs`) bindings to the [C2PA Rust SDK](https://github.com/contentauth/c2pa-rs) (`c2pa` on crates.io).

- **Composer / package intent:** `c2pa`
- **PHP namespace:** `\C2PA\`
- **SDK pin:** crates.io `c2pa` **0.92.7** (not the old `^0.28` pin)

Drupal modules must keep working via the [c2patool CLI wrapper](https://github.com/jrglasgow/c2patool) when this extension is not loaded.

## Spike API

```php
\C2PA\C2PA::phpExtensionVersion();
\C2PA\C2PA::rustLibraryVersion();

$signer = new \C2PA\Signer();
$signer->setCertificate('/path/cert.pem');
$signer->setKey('/path/key.pem');
$signer->setAlgorithm('es256');
$signer->generateSignature($claimBytes); // subclass hook (base64 for spike)
$signer->sign($source, $dest, $manifestJson, $parentPathOrNull);

\C2PA\Reader::read('/path/asset.jpg'); // manifest store JSON
```

`generateSignature` is the intentional override point for a future `c2pa_sign_aws_kms` child. This spike’s `sign()` still uses an in-process local `create_signer`; wiring PHP overrides into the Builder callback path is later facade work.

## Build inside ddev (required)

James’s preference: **cargo builds run in the mediad8_gov_build ddev containers**, not on the Mac host.

```bash
cd /Users/jamesglasgow/sites/mediad8_gov_build

# One-time image gaps (until Dockerfile / webimage_extra_packages are fixed):
#   ddev exec sudo apt-get install -y php8.5-dev libclang-19-dev
# Rust currently lives under /root/.cargo while CARGO_HOME points at missing /usr/local/cargo.

ddev exec -- sudo bash -lc '
  export PATH=/root/.cargo/bin:$PATH
  export CARGO_HOME=/root/.cargo
  export RUSTUP_HOME=/root/.rustup
  export PHP_CONFIG=/usr/bin/php-config8.5
  export LIBCLANG_PATH=/usr/lib/llvm-19/lib
  cd /var/www/html/c2pa-php
  cargo build --release
'

# Smoke (extension path may be libc2pa.so):
ddev exec -- bash -lc '
  EXT=/var/www/html/c2pa-php/target/release/libc2pa.so
  php8.5 -d extension="$EXT" /var/www/html/c2pa-php/scripts/smoke.php
'
```

### Known setup blockers

1. `web_environment` sets `CARGO_HOME=/usr/local/cargo` but rustup was installed into `/root/.cargo`.
2. Default `php-dev` / `php-config` track **8.6** while ddev `php_version` is **8.5** — build with `PHP_CONFIG=php-config8.5`.
3. `php8.5-dev` is not in the baked image until packages/Dockerfile are updated.

## CLI fallback

Do not remove or break the c2patool path used by `jrglasgow/c2patool` and Drupal `c2pa_sign` 1.x. Feature-detect this extension in Drupal 2.x work later.
