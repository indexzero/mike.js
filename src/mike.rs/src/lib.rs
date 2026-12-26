mod kex;

use kex::Level;
use napi::bindgen_prelude::{Buffer, Either, Unknown};
use napi_derive::napi;

/// napi uses the status string as the `code` property of the JavaScript `Error`.
type Result<T> = napi::Result<T, &'static str>;

impl From<kex::Error> for napi::Error<&'static str> {
    fn from(error: kex::Error) -> Self {
        Self::new(error.code(), error)
    }
}

/// `Unknown` accepts anything but a string, so that it fails as an invalid level
/// instead of with a conversion error from napi.
fn parse(level: Option<Either<String, Unknown>>) -> std::result::Result<Level, kex::Error> {
    let level = level.map(|level| match level {
        Either::A(level) => level,
        Either::B(_) => String::new(),
    });
    Level::parse(level.as_deref())
}

#[napi(object, object_from_js = false)]
pub struct Keypair {
    pub public_key: Buffer,
    pub secret_key: Buffer,
}

#[napi]
pub fn generate_keypair(level: Option<Either<String, Unknown>>) -> Result<Keypair> {
    let keypair = parse(level)?.generate_keypair()?;
    Ok(Keypair {
        public_key: keypair.public_key.into(),
        secret_key: keypair.secret_key.into(),
    })
}

#[napi]
pub fn validate_public_key(
    public_key: &[u8],
    level: Option<Either<String, Unknown>>,
) -> Result<bool> {
    Ok(parse(level)?.validate_public_key(public_key))
}

#[napi]
pub fn derive_shared_secret(
    secret_key: &[u8],
    peer_public_key: &[u8],
    level: Option<Either<String, Unknown>>,
) -> Result<Buffer> {
    let level = parse(level)?;
    let secret = level.derive_shared_secret(secret_key, peer_public_key)?;
    Ok(secret.to_vec().into())
}

/// Recompute the public key of a secret key. Internal: `index.ts` does not export it.
#[napi]
pub fn public_key_of(secret_key: &[u8], level: Option<Either<String, Unknown>>) -> Result<Buffer> {
    let level = parse(level)?;
    Ok(level.public_key(secret_key)?.into())
}
