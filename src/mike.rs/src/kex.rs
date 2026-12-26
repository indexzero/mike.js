//! Byte-oriented wrapper around `mike_rs`.
//!
//! Both bindings compile this one file (`src/mike.wasm` includes it by path), so
//! they cannot disagree on encodings, validation or error messages.
//!
//! `mike_rs` keeps `MikePublicKey`, `MikePrivateKey` and `MikeError` in a
//! `pub(crate)` module. They cannot be named here, so `MikePublicKey::decode` and
//! `MikePrivateKey::new` cannot be called. Instead:
//!
//! - a secret key is rebuilt by running `keygen` over an RNG that replays its bytes;
//! - a public key is rebuilt by replacing the public `curve` field of the key that
//!   `keygen` returned, after repeating the checks `MikePublicKey::decode` makes and
//!   one that it lacks (see `decode_curve`).

use core::convert::Infallible;
use core::fmt;

use fp2::traits::Fq as _;
use mike_rs::elliptic::curve::Curve;
use rand_core::{OsRng, TryCryptoRng, TryRngCore};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLevel,
    InvalidPublicKey,
    InvalidSecretKey,
    RngFailure,
}

impl Error {
    /// Value of the `code` property on the JavaScript `Error`.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidLevel => "ERR_MIKE_INVALID_LEVEL",
            Self::InvalidPublicKey => "ERR_MIKE_INVALID_PUBLIC_KEY",
            Self::InvalidSecretKey => "ERR_MIKE_INVALID_SECRET_KEY",
            Self::RngFailure => "ERR_MIKE_RNG_FAILURE",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLevel => "Invalid security level: expected 'I', 'III' or 'V'",
            Self::InvalidPublicKey => "Invalid MIKE public key",
            Self::InvalidSecretKey => "Invalid MIKE secret key",
            Self::RngFailure => "The system random number generator failed",
        })
    }
}

impl core::error::Error for Error {}

pub struct Keypair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

/// An RNG that yields the given bytes once. Used only to rebuild existing keys.
struct Replay<'a>(&'a [u8]);

impl TryRngCore for Replay<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("mike_rs keygen only calls try_fill_bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("mike_rs keygen only calls try_fill_bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.copy_from_slice(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Replay<'_> {}

macro_rules! parameter_set {
    ($name:ident, $mike:path, $fp2:path, $secret_key_length:literal) => {
        mod $name {
            use super::*;

            type Fp2 = $fp2;
            const SECRET_KEY_LENGTH: usize = $secret_key_length;

            pub fn generate_keypair() -> Result<Keypair, Error> {
                let (public_key, secret_key) =
                    $mike.keygen(&mut OsRng).map_err(|_| Error::RngFailure)?;
                Ok(Keypair {
                    public_key: public_key.encode().as_ref().to_vec(),
                    secret_key: secret_key.encode().to_vec(),
                })
            }

            pub fn public_key(secret_key: &[u8]) -> Result<Vec<u8>, Error> {
                let bytes = secret_key_bytes(secret_key)?;
                let (public_key, secret_key) = $mike
                    .keygen(&mut Replay(bytes))
                    .map_err(|_| Error::InvalidSecretKey)?;
                // `keygen` clamps the scalar. A key that changes was never a MIKE key.
                if secret_key.encode() != *bytes {
                    return Err(Error::InvalidSecretKey);
                }
                Ok(public_key.encode().as_ref().to_vec())
            }

            /// `shared_secret` rejects non-supersingular and non-canonical curves
            /// before it computes the gluing isogeny, so no secret is ever derived
            /// from a key that fails validation.
            pub fn derive_shared_secret(
                secret_key: &[u8],
                peer_public_key: &[u8],
            ) -> Result<[u8; 32], Error> {
                let bytes = secret_key_bytes(secret_key)?;
                let curve = decode_curve(peer_public_key)?;
                let (mut public_key, secret_key) = $mike
                    .keygen(&mut Replay(bytes))
                    .map_err(|_| Error::InvalidSecretKey)?;
                if secret_key.encode() != *bytes {
                    return Err(Error::InvalidSecretKey);
                }
                public_key.curve = curve;
                secret_key
                    .shared_secret(&public_key)
                    .map_err(|_| Error::InvalidPublicKey)
            }

            /// Upstream only exposes the supersingularity and canonical-form checks
            /// through `shared_secret`, so run it with a fixed, non-secret scalar.
            /// The scalar is 3 mod 8 in every byte, and `keygen` clamps the top bits.
            pub fn validate_public_key(public_key: &[u8]) -> bool {
                let Ok(curve) = decode_curve(public_key) else {
                    return false;
                };
                let Ok((mut public_key, secret_key)) =
                    $mike.keygen(&mut Replay(&[0x5b; SECRET_KEY_LENGTH]))
                else {
                    return false;
                };
                public_key.curve = curve;
                secret_key.shared_secret(&public_key).is_ok()
            }

            fn secret_key_bytes(bytes: &[u8]) -> Result<&[u8; SECRET_KEY_LENGTH], Error> {
                bytes.try_into().map_err(|_| Error::InvalidSecretKey)
            }

            /// Mirrors `MikePublicKey::decode`: a canonical field encoding of the right
            /// length, not in the base field, describing a non-singular curve.
            ///
            /// It also rejects the keys for which `shared_secret` never returns. When `A`
            /// is a square, `mike_rs` tries integers `h` until `A^2 * ih - (1 + ih)^2` is
            /// not a square. If the real part of `A^2` is 2, that value is in the base field
            /// for every `h`, and every element of the base field is a square in `Fp2`.
            fn decode_curve(bytes: &[u8]) -> Result<Curve<Fp2>, Error> {
                let (a, canonical) = Fp2::decode(bytes);
                if canonical != u32::MAX || a.x1().is_zero() != 0 {
                    return Err(Error::InvalidPublicKey);
                }
                if a.is_square() != 0 && (a.square() - Fp2::TWO).x0().is_zero() != 0 {
                    return Err(Error::InvalidPublicKey);
                }
                let (curve, non_singular) = Curve::new(&a);
                if non_singular != u32::MAX {
                    return Err(Error::InvalidPublicKey);
                }
                Ok(curve)
            }
        }
    };
}

parameter_set!(
    level_i,
    mike_rs::mike::MIKE_I,
    mike_rs::fields::MikeIFp2,
    29
);
parameter_set!(
    level_iii,
    mike_rs::mike::MIKE_III,
    mike_rs::fields::MikeIIIFp2,
    43
);
parameter_set!(
    level_v,
    mike_rs::mike::MIKE_V,
    mike_rs::fields::MikeVFp2,
    57
);

/// NIST security level, chosen at run time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms, reason = "these are Roman numerals")]
pub enum Level {
    #[default]
    I,
    III,
    V,
}

impl Level {
    pub fn parse(level: Option<&str>) -> Result<Self, Error> {
        match level {
            None => Ok(Self::default()),
            Some("I") => Ok(Self::I),
            Some("III") => Ok(Self::III),
            Some("V") => Ok(Self::V),
            Some(_) => Err(Error::InvalidLevel),
        }
    }

    pub fn generate_keypair(self) -> Result<Keypair, Error> {
        match self {
            Self::I => level_i::generate_keypair(),
            Self::III => level_iii::generate_keypair(),
            Self::V => level_v::generate_keypair(),
        }
    }

    /// Recompute the public key that belongs to `secret_key`.
    #[allow(dead_code, reason = "only the native hybrid combiner needs it")]
    pub fn public_key(self, secret_key: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::I => level_i::public_key(secret_key),
            Self::III => level_iii::public_key(secret_key),
            Self::V => level_v::public_key(secret_key),
        }
    }

    pub fn validate_public_key(self, public_key: &[u8]) -> bool {
        match self {
            Self::I => level_i::validate_public_key(public_key),
            Self::III => level_iii::validate_public_key(public_key),
            Self::V => level_v::validate_public_key(public_key),
        }
    }

    pub fn derive_shared_secret(
        self,
        secret_key: &[u8],
        peer_public_key: &[u8],
    ) -> Result<[u8; 32], Error> {
        match self {
            Self::I => level_i::derive_shared_secret(secret_key, peer_public_key),
            Self::III => level_iii::derive_shared_secret(secret_key, peer_public_key),
            Self::V => level_v::derive_shared_secret(secret_key, peer_public_key),
        }
    }
}
