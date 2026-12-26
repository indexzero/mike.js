//! WebAssembly bindings for MIKE. The key exchange itself lives in `kex.rs`.

#[path = "../../mike.rs/src/kex.rs"]
mod kex;

use js_sys::{Object, Reflect, Uint8Array};
use kex::Level;
use wasm_bindgen::prelude::*;

// wasm-bindgen cannot export an object, so build.ts adds the `SecurityLevel` value.
#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = "
/** NIST security level. */
export type SecurityLevel = 'I' | 'III' | 'V'
export const SecurityLevel: { readonly I: 'I'; readonly III: 'III'; readonly V: 'V' }

export interface Keypair {
  publicKey: Uint8Array
  secretKey: Uint8Array
}
";

impl From<kex::Error> for JsValue {
    fn from(error: kex::Error) -> Self {
        let js_error = js_sys::Error::new(&error.to_string());
        set(&js_error, "code", &error.code().into());
        js_error.into()
    }
}

fn set(target: &JsValue, key: &str, value: &JsValue) {
    Reflect::set(target, &key.into(), value).expect("a new object accepts any property");
}

/// `level` is a `JsValue` because the generated glue for `Option<String>` reads out of
/// bounds when an untyped caller passes something other than a string.
fn parse(level: &JsValue) -> Result<Level, kex::Error> {
    if level.is_undefined() || level.is_null() {
        return Ok(Level::default());
    }
    Level::parse(Some(&level.as_string().unwrap_or_default()))
}

/// Generate a keypair for the given security level, or for level I by default.
#[wasm_bindgen(js_name = generateKeypair, unchecked_return_type = "Keypair")]
pub fn generate_keypair(
    #[wasm_bindgen(unchecked_optional_param_type = "SecurityLevel")] level: JsValue,
) -> Result<Object, JsValue> {
    let keypair = parse(&level)?.generate_keypair()?;
    let public_key = Uint8Array::from(&keypair.public_key[..]);
    let secret_key = Uint8Array::from(&keypair.secret_key[..]);
    let object = Object::new();
    set(&object, "publicKey", &public_key);
    set(&object, "secretKey", &secret_key);
    Ok(object)
}

/// Check that `publicKey` is a canonical encoding of a supersingular curve.
#[wasm_bindgen(js_name = validatePublicKey)]
pub fn validate_public_key(
    #[wasm_bindgen(js_name = publicKey, unchecked_param_type = "Uint8Array")] public_key: &[u8],
    #[wasm_bindgen(unchecked_optional_param_type = "SecurityLevel")] level: JsValue,
) -> Result<bool, JsValue> {
    Ok(parse(&level)?.validate_public_key(public_key))
}

/// Derive the 32-byte shared secret. Throws if either key is invalid.
#[wasm_bindgen(js_name = deriveSharedSecret)]
pub fn derive_shared_secret(
    #[wasm_bindgen(js_name = secretKey, unchecked_param_type = "Uint8Array")] secret_key: &[u8],
    #[wasm_bindgen(js_name = peerPublicKey, unchecked_param_type = "Uint8Array")]
    peer_public_key: &[u8],
    #[wasm_bindgen(unchecked_optional_param_type = "SecurityLevel")] level: JsValue,
) -> Result<Uint8Array, JsValue> {
    let secret = parse(&level)?.derive_shared_secret(secret_key, peer_public_key)?;
    Ok(Uint8Array::from(&secret[..]))
}
