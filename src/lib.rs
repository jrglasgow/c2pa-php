#![cfg_attr(windows, feature(abi_vectorcall))]

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use c2pa_sdk::create_signer;
use c2pa_sdk::{
    Builder, BuilderIntent, CallbackSigner, DigitalSourceType, Reader, SigningAlg,
};
use ext_php_rs::binary::Binary;
use ext_php_rs::convert::IntoZval;
use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::{ZendClassObject, ZendObject, Zval};
use ext_php_rs::zend::ModuleEntry;
use ext_php_rs::{info_table_end, info_table_row, info_table_start};

type PhpResult<T> = Result<T, PhpException>;

/// MIME types mirrored from `Jrglasgow\C2paTool\Signer::SUPPORT_MIME_TYPES`.
const SUPPORT_MIME_TYPES: &[&str] = &[
    "video/msvideo",
    "video/avi",
    "application-msvideo",
    "image/avif",
    "application/x-c2pa-manifest-store",
    "image/x-adobe-dng",
    "image/heic",
    "image/heif",
    "image/jpeg",
    "image/jpg",
    "audio/mp4",
    "audio/mpeg",
    "video/mp4",
    "application/mp4",
    "video/quicktime",
    "image/png",
    "image/svg+xml",
    "image/tiff",
    "audio/x-wav",
    "image/webp",
];

/// Extensions mirrored from `Jrglasgow\C2paTool\Signer::SUPPORT_FILE_EXTENSIONS`.
const SUPPORT_FILE_EXTENSIONS: &[&str] = &[
    "avi", "avif", "c2pa", "dng", "heic", "heif", "jpg", "jpeg", "m4a", "mp3", "mp4", "mov",
    "png", "svg", "tif", "tiff", "wav", "webp",
];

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

    pub fn php_extension_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    pub fn rust_library_version() -> String {
        c2pa_sdk::VERSION.to_string()
    }

    pub fn rust_library_name() -> String {
        c2pa_sdk::NAME.to_string()
    }
}

/// Read manifests from an asset (`\C2PA\Reader`).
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
/// `sign()` is final and owns the embed pipeline. Crypto goes through PHP
/// method dispatch on `generateSignature` so pure-PHP subclasses (e.g. KMS)
/// can override only that step. Internally, Rust feeds c2pa-rs Builder via
/// `CallbackSigner` that re-enters Zend — an implementation detail, not the
/// Drupal API.
#[php_class]
#[php(name = "C2PA\\Signer")]
#[derive(Debug, Default)]
pub struct C2paSigner {
    cert_path: Option<String>,
    key_path: Option<String>,
    alg: Option<String>,
    tsa_url: Option<String>,
    reserve_size: Option<usize>,
}

#[php_impl]
impl C2paSigner {
    pub fn __construct() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            alg: None,
            tsa_url: Some("http://timestamp.digicert.com".to_string()),
            reserve_size: None,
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

    pub fn set_reserve_size(&mut self, size: i64) {
        if size > 0 {
            self.reserve_size = Some(size as usize);
        }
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

    pub fn get_reserve_size(&self) -> Option<i64> {
        self.reserve_size.map(|s| s as i64)
    }

    /// Whether a MIME type is in the supported allowlist (CLI Signer parity).
    pub fn mime_type_allowed(mime_type: String) -> bool {
        let needle = mime_type.to_ascii_lowercase();
        SUPPORT_MIME_TYPES.iter().any(|m| *m == needle)
    }

    /// Whether a file extension is in the supported allowlist (CLI Signer parity).
    pub fn file_extension_allowed(extension: String) -> bool {
        let needle = extension.trim_start_matches('.').to_ascii_lowercase();
        SUPPORT_FILE_EXTENSIONS.iter().any(|e| *e == needle)
    }

    /// Subclass hook: sign raw claim bytes and return raw signature bytes.
    ///
    /// Default implementation uses the configured local cert/key via
    /// `c2pa::create_signer`. Drupal `c2pa_sign_aws_kms` overrides this in PHP.
    pub fn generate_signature(&self, data: Binary<u8>) -> PhpResult<Binary<u8>> {
        let bytes: Vec<u8> = data.into();
        let (cert, key, alg, tsa) = self.require_local_key_inputs()?;
        let signer = create_signer::from_files(Path::new(&cert), Path::new(&key), alg, tsa)
            .map_err(|e| PhpException::from_message(format!("create_signer failed: {e}")))?;

        let signature = signer
            .sign(&bytes)
            .map_err(|e| PhpException::from_message(format!("generateSignature failed: {e}")))?;

        Ok(Binary::new(signature))
    }

    /// Sign and embed a manifest. Final — subclasses must not replace the pipeline.
    ///
    /// Internally builds a `CallbackSigner` whose callback calls the PHP
    /// `generateSignature` method on this object (Zend dispatch), so overrides win.
    #[php(final)]
    pub fn sign(
        // ext-php-rs requires the name `self_` to bind the Zend object receiver.
        self_: &ZendClassObject<C2paSigner>,
        source: String,
        destination: String,
        manifest_json: String,
        parent: Option<String>,
    ) -> PhpResult<bool> {
        let (cert_path, alg, tsa, reserve_size) = {
            let me = self_.try_borrow().map_err(|e| {
                PhpException::from_message(format!("borrow Signer state: {e}"))
            })?;
            me.require_cert_and_alg()?
        };

        let cert_pem = fs::read(&cert_path).map_err(|e| {
            PhpException::from_message(format!("read certificate {cert_path}: {e}"))
        })?;

        let definition = strip_signer_fields(&manifest_json)?;
        let definition = ensure_claim_generator(definition)?;

        let mut builder = Builder::default()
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
            builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        }

        // Pointer to the live Zend object for CallbackSigner re-entry. Valid for
        // the duration of this sign() call on the PHP request thread.
        let zend_obj: &ZendObject = &self_.std;
        let obj_ptr = std::ptr::from_ref(zend_obj) as *const ();

        let mut callback_signer = CallbackSigner::new(
            |ctx, data| php_generate_signature_callback(ctx, data),
            alg,
            cert_pem,
        )
        .set_context(obj_ptr);

        if let Some(url) = tsa.filter(|u| !u.is_empty()) {
            callback_signer = callback_signer.set_tsa_url(url);
        }
        callback_signer.reserve_size = reserve_size;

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
                PhpException::from_message(format!(
                    "create dest dir {}: {e}",
                    parent_dir.display()
                ))
            })?;
        }

        if effective_dest.exists() {
            fs::remove_file(&effective_dest).map_err(|e| {
                PhpException::from_message(format!(
                    "remove existing dest {}: {e}",
                    effective_dest.display()
                ))
            })?;
        }

        // Explicit signer path — does not use Context-local create_signer.
        builder
            .sign_file(&callback_signer, &source_path, &effective_dest)
            .map_err(|e| PhpException::from_message(format!("sign_file failed: {e}")))?;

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

/// CallbackSigner → Zend: call PHP `generateSignature` on the live object.
fn php_generate_signature_callback(
    ctx: *const (),
    data: &[u8],
) -> std::result::Result<Vec<u8>, c2pa_sdk::Error> {
    if ctx.is_null() {
        return Err(c2pa_sdk::Error::BadParam(
            "generateSignature callback missing Zend object context".into(),
        ));
    }

    // SAFETY: ctx is set to &ZendObject for the Signer instance for the duration
    // of sign() on the PHP request thread.
    let obj = unsafe { &*(ctx as *const ZendObject) };

    // Binary does not implement IntoZvalDyn via &Binary (needs Clone); build a Zval.
    let mut arg = Zval::new();
    Binary::<u8>::new(data.to_vec())
        .set_zval(&mut arg, false)
        .map_err(|e| {
            c2pa_sdk::Error::BadParam(format!("pack claim bytes for generateSignature: {e}"))
        })?;

    let retval = obj
        .try_call_method("generateSignature", vec![&arg])
        .map_err(|e| {
            c2pa_sdk::Error::BadParam(format!("PHP generateSignature dispatch failed: {e}"))
        })?;

    zval_to_bytes(&retval).map_err(c2pa_sdk::Error::BadParam)
}

fn zval_to_bytes(zv: &Zval) -> std::result::Result<Vec<u8>, String> {
    if let Some(zs) = zv.zend_str() {
        return Ok(zs.as_bytes().to_vec());
    }
    if let Some(bytes) = zv.binary::<u8>() {
        return Ok(bytes);
    }
    Err("generateSignature did not return a binary string".into())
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
    }
    serde_json::to_string(&value)
        .map_err(|e| PhpException::from_message(format!("manifest JSON encode error: {e}")))
}

fn ensure_claim_generator(manifest_json: String) -> PhpResult<String> {
    let mut value: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| PhpException::from_message(format!("manifest JSON parse error: {e}")))?;
    if let Some(obj) = value.as_object_mut() {
        let needs_generator = obj
            .get("claim_generator")
            .and_then(|v| v.as_str())
            .map(|s| s.is_empty())
            .unwrap_or(true);
        if needs_generator {
            obj.insert(
                "claim_generator".into(),
                serde_json::Value::String(format!(
                    "c2pa-php/{} ({})",
                    env!("CARGO_PKG_VERSION"),
                    c2pa_sdk::VERSION
                )),
            );
        }

        let needs_info = match obj.get("claim_generator_info") {
            None => true,
            Some(v) => v.as_array().map(|a| a.is_empty()).unwrap_or(true),
        };
        if needs_info {
            obj.insert(
                "claim_generator_info".into(),
                serde_json::json!([{
                    "name": "c2pa-php",
                    "version": env!("CARGO_PKG_VERSION"),
                }]),
            );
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
            "mov" => "video/quicktime".to_string(),
            "svg" => "image/svg+xml".to_string(),
            "wav" => "audio/x-wav".to_string(),
            "heic" => "image/heic".to_string(),
            "heif" => "image/heif".to_string(),
            "avif" => "image/avif".to_string(),
            _ => "application/octet-stream".to_string(),
        }
    })
}

fn parse_alg(alg: &str) -> PhpResult<SigningAlg> {
    SigningAlg::from_str(&alg.to_ascii_lowercase())
        .map_err(|_| PhpException::from_message(format!("unsupported signing algorithm: {alg}")))
}

impl C2paSigner {
    /// Certificate + alg for Builder/CallbackSigner (key may be absent for KMS).
    fn require_cert_and_alg(&self) -> PhpResult<(String, SigningAlg, Option<String>, usize)> {
        let cert = self
            .cert_path
            .clone()
            .ok_or_else(|| PhpException::from_message("certificate path not set".into()))?;
        if !Path::new(&cert).is_file() {
            return Err(PhpException::from_message(format!(
                "certificate file not found: {cert}"
            )));
        }
        let alg = match &self.alg {
            Some(a) => parse_alg(a)?,
            None => SigningAlg::Es256,
        };
        let cert_len = fs::metadata(&cert).map(|m| m.len() as usize).unwrap_or(0);
        let reserve = self.reserve_size.unwrap_or(10_000 + cert_len);
        Ok((cert, alg, self.tsa_url.clone(), reserve))
    }

    fn require_local_key_inputs(
        &self,
    ) -> PhpResult<(String, String, SigningAlg, Option<String>)> {
        let (cert, alg, tsa, _) = self.require_cert_and_alg()?;
        let key = self
            .key_path
            .clone()
            .ok_or_else(|| PhpException::from_message("key path not set".into()))?;
        if !Path::new(&key).is_file() {
            return Err(PhpException::from_message(format!("key file not found: {key}")));
        }
        Ok((cert, key, alg, tsa))
    }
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
    module
        .name("c2pa")
        .info_function(php_module_info)
        .class::<C2paMeta>()
        .class::<C2paReader>()
        .class::<C2paSigner>()
}
