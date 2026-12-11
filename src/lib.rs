#![cfg_attr(windows, feature(abi_vectorcall))]

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use c2pa_sdk::create_signer;
use c2pa_sdk::{
    Builder, BuilderIntent, Context, DigitalSourceType, Reader, SigningAlg,
};
use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::zend::ModuleEntry;
use ext_php_rs::{info_table_end, info_table_row, info_table_start};

type PhpResult<T> = Result<T, PhpException>;

/// Extension metadata helpers under `\C2PA\C2PA`.
#[php_class]
#[php(name = "C2PA\\C2PA")]
#[derive(Debug, Default)]
pub struct C2paMeta {}

#[php_impl]
impl C2paMeta {
    pub fn __construct() -> Self {
        Self {}
    }

    /// Version of this PHP extension crate.
    pub fn php_extension_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    /// Version of the linked c2pa-rs (crates.io `c2pa`) SDK.
    pub fn rust_library_version() -> String {
        c2pa_sdk::VERSION.to_string()
    }

    /// SDK product name constant from c2pa-rs.
    pub fn rust_library_name() -> String {
        c2pa_sdk::NAME.to_string()
    }
}

/// Read manifests from an asset. Spike surface for `\C2PA\Reader`.
#[php_class]
#[php(name = "C2PA\\Reader")]
#[derive(Debug, Default)]
pub struct C2paReader {}

#[php_impl]
impl C2paReader {
    pub fn __construct() -> Self {
        Self {}
    }

    /// Read and return the manifest store JSON for a file path.
    pub fn read(path: String) -> PhpResult<String> {
        read_manifest_json(&path)
    }
}

/// Full-pipeline Signer under `\C2PA\Signer`.
///
/// Owns embed/sign work for the extension path. `generate_signature` is the
/// intentional subclass hook (KMS child overrides it later). This spike's
/// `sign()` still uses an in-Rust local signer; wiring PHP overrides into the
/// Builder callback path is Phase 2 facade work.
#[php_class]
#[php(name = "C2PA\\Signer")]
#[derive(Debug, Default)]
pub struct C2paSigner {
    cert_path: Option<String>,
    key_path: Option<String>,
    alg: Option<String>,
    tsa_url: Option<String>,
}

#[php_impl]
impl C2paSigner {
    pub fn __construct() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            alg: None,
            tsa_url: Some("http://timestamp.digicert.com".to_string()),
        }
    }

    pub fn set_certificate(&mut self, path: String) {
        self.cert_path = Some(path);
    }

    pub fn set_key(&mut self, path: String) {
        self.key_path = Some(path);
    }

    pub fn set_algorithm(&mut self, alg: String) {
        self.alg = Some(alg);
    }

    pub fn set_tsa_url(&mut self, url: String) {
        self.tsa_url = Some(url);
    }

    pub fn get_certificate(&self) -> Option<String> {
        self.cert_path.clone()
    }

    pub fn get_key(&self) -> Option<String> {
        self.key_path.clone()
    }

    pub fn get_algorithm(&self) -> Option<String> {
        self.alg.clone()
    }

    /// Subclass hook: sign raw claim bytes and return signature bytes.
    ///
    /// Default implementation uses the configured local cert/key via
    /// `c2pa::create_signer`. Drupal `c2pa_sign_aws_kms` will override this in
    /// PHP later; the CLI remote-signer path remains the fallback when the
    /// extension is unavailable.
    pub fn generate_signature(&self, data: String) -> PhpResult<String> {
        let (cert, key, alg, tsa) = self.require_local_signer_inputs()?;
        let signer = create_signer::from_files(
            Path::new(&cert),
            Path::new(&key),
            alg,
            tsa,
        )
        .map_err(|e| PhpException::from_message(format!("create_signer failed: {e}")))?;

        let signature = signer
            .sign(data.as_bytes())
            .map_err(|e| PhpException::from_message(format!("generateSignature failed: {e}")))?;

        // Binary-safe for PHP: return as ISO-8859-1 / latin1 byte string via lossy
        // is wrong; use base64 for the spike so PHP can round-trip safely.
        Ok(base64_encode(&signature))
    }

    /// Sign and embed a manifest into an asset (local-cert path).
    ///
    /// `$manifest_json` is a c2patool-style JSON definition. `private_key` /
    /// `sign_cert` keys are stripped before Builder definition; credentials
    /// come from `setCertificate` / `setKey` instead.
    pub fn sign(
        &self,
        source: String,
        destination: String,
        manifest_json: String,
        parent: Option<String>,
    ) -> PhpResult<bool> {
        let (cert, key, alg, tsa) = self.require_local_signer_inputs()?;
        let definition = strip_signer_fields(&manifest_json)?;

        let signer = create_signer::from_files(Path::new(&cert), Path::new(&key), alg, tsa)
            .map_err(|e| PhpException::from_message(format!("create_signer failed: {e}")))?;

        let context = Context::new().with_signer(signer);
        let mut builder = Builder::from_context(context)
            .with_definition(definition.as_str())
            .map_err(|e| PhpException::from_message(format!("invalid manifest definition: {e}")))?;

        if let Some(parent_path) = parent.filter(|p| !p.is_empty() && Path::new(p).exists()) {
            builder.set_intent(BuilderIntent::Edit);
            let parent_format = format_from_path_guess(&parent_path);
            let mut parent_file = fs::File::open(&parent_path).map_err(|e| {
                PhpException::from_message(format!("open parent {parent_path}: {e}"))
            })?;
            let ingredient_json = serde_json::json!({
                "title": Path::new(&parent_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("parent"),
                "relationship": "parentOf"
            })
            .to_string();
            builder
                .add_ingredient_from_stream(ingredient_json, &parent_format, &mut parent_file)
                .map_err(|e| PhpException::from_message(format!("add parent ingredient: {e}")))?;
        } else {
            // New assets need a Create intent with a digital source type under
            // current c2pa-rs validation (c2pa.created requires digitalSourceType).
            builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        }

        let source_path = PathBuf::from(&source);
        let dest_path = PathBuf::from(&destination);
        let same_path = source_path == dest_path;
        let effective_dest = if same_path {
            let mut tmp = dest_path.clone();
            let stem = dest_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("signed");
            let ext = dest_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("bin");
            tmp.set_file_name(format!("{stem}.c2pa-tmp.{ext}"));
            tmp
        } else {
            dest_path.clone()
        };

        if let Some(parent_dir) = effective_dest.parent() {
            fs::create_dir_all(parent_dir).map_err(|e| {
                PhpException::from_message(format!("create dest dir {}: {e}", parent_dir.display()))
            })?;
        }

        // Prefer Context-backed save_to_file (signer already attached above).
        // sign_file() requires an explicit &dyn Signer as the first argument.
        if effective_dest.exists() {
            fs::remove_file(&effective_dest).map_err(|e| {
                PhpException::from_message(format!(
                    "remove existing dest {}: {e}",
                    effective_dest.display()
                ))
            })?;
        }
        builder
            .save_to_file(&source_path, &effective_dest)
            .map_err(|e| PhpException::from_message(format!("save_to_file failed: {e}")))?;

        if same_path {
            fs::rename(&effective_dest, &dest_path).map_err(|e| {
                PhpException::from_message(format!(
                    "replace original {} <- {}: {e}",
                    dest_path.display(),
                    effective_dest.display()
                ))
            })?;
        }

        Ok(true)
    }
}

fn read_manifest_json(path: &str) -> PhpResult<String> {
    let reader = Reader::default()
        .with_file(path)
        .map_err(|e| PhpException::from_message(format!("read manifest failed for {path}: {e}")))?;
    Ok(reader.json())
}

fn strip_signer_fields(manifest_json: &str) -> PhpResult<String> {
    let mut value: serde_json::Value = serde_json::from_str(manifest_json)
        .map_err(|e| PhpException::from_message(format!("manifest JSON parse error: {e}")))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("private_key");
        obj.remove("sign_cert");
        // Prefer claim_generator_info from the caller; keep claim_generator if present.
        if let Some(alg) = obj.get("alg").cloned() {
            // Builder definition may ignore alg; signing alg comes from create_signer.
            let _ = alg;
        }
    }
    serde_json::to_string(&value)
        .map_err(|e| PhpException::from_message(format!("manifest JSON encode error: {e}")))
}

fn format_from_path_guess(path: &str) -> String {
    c2pa_sdk::format_from_path(Path::new(path)).unwrap_or_else(|| {
        match Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "jpg" | "jpeg" => "image/jpeg".to_string(),
            "png" => "image/png".to_string(),
            "webp" => "image/webp".to_string(),
            "tif" | "tiff" => "image/tiff".to_string(),
            "mp4" => "video/mp4".to_string(),
            _ => "application/octet-stream".to_string(),
        }
    })
}

fn parse_alg(alg: &str) -> PhpResult<SigningAlg> {
    SigningAlg::from_str(&alg.to_ascii_lowercase())
        .map_err(|_| PhpException::from_message(format!("unsupported signing algorithm: {alg}")))
}

impl C2paSigner {
    fn require_local_signer_inputs(
        &self,
    ) -> PhpResult<(String, String, SigningAlg, Option<String>)> {
        let cert = self
            .cert_path
            .clone()
            .ok_or_else(|| PhpException::from_message("certificate path not set".into()))?;
        let key = self
            .key_path
            .clone()
            .ok_or_else(|| PhpException::from_message("key path not set".into()))?;
        if !Path::new(&cert).is_file() {
            return Err(PhpException::from_message(format!(
                "certificate file not found: {cert}"
            )));
        }
        if !Path::new(&key).is_file() {
            return Err(PhpException::from_message(format!("key file not found: {key}")));
        }
        let alg = match &self.alg {
            Some(a) => parse_alg(a)?,
            None => SigningAlg::Es256,
        };
        Ok((cert, key, alg, self.tsa_url.clone()))
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let mut n = (chunk[0] as u32) << 16;
        if chunk.len() > 1 {
            n |= (chunk[1] as u32) << 8;
        }
        if chunk.len() > 2 {
            n |= chunk[2] as u32;
        }
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[no_mangle]
pub extern "C" fn php_module_info(_module: *mut ModuleEntry) {
    info_table_start!();
    info_table_row!("C2PA", "enabled");
    info_table_row!("Extension version", env!("CARGO_PKG_VERSION"));
    info_table_row!("c2pa-rs version", c2pa_sdk::VERSION);
    info_table_end!();
}

#[php_module]
pub fn get_module(module: ModuleBuilder) -> ModuleBuilder {
    // Override default (crate name `c2pa-php` → `c2pa_php`) so
    // extension_loaded('c2pa') / `extension=c2pa` match the package name.
    module
        .name("c2pa")
        .info_function(php_module_info)
        .class::<C2paMeta>()
        .class::<C2paReader>()
        .class::<C2paSigner>()
}
