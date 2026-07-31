//! Rivest–Shamir–Adleman (RSA) private keys.

use crate::{public::RsaPublicKey, Error, Mpint, Result};
use core::{fmt, mem::size_of};
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

#[cfg(feature = "rsa")]
use {
    alloc::{vec, vec::Vec},
    crypto_bigint::{NonZero, Word, U4096},
    ring::rsa::{KeyPairComponents, PublicKeyComponents},
    zeroize::Zeroizing,
};

/// RSA private key.
#[derive(Clone)]
pub struct RsaPrivateKey {
    /// RSA private exponent.
    pub d: Mpint,

    /// CRT coefficient: `(inverse of q) mod p`.
    pub iqmp: Mpint,

    /// First prime factor of `n`.
    pub p: Mpint,

    /// Second prime factor of `n`.
    pub q: Mpint,
}

impl ConstantTimeEq for RsaPrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.d.ct_eq(&other.d)
            & self.iqmp.ct_eq(&self.iqmp)
            & self.p.ct_eq(&other.p)
            & self.q.ct_eq(&other.q)
    }
}

impl Eq for RsaPrivateKey {}

impl PartialEq for RsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for RsaPrivateKey {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let d = Mpint::decode(reader)?;
        let iqmp = Mpint::decode(reader)?;
        let p = Mpint::decode(reader)?;
        let q = Mpint::decode(reader)?;
        Ok(Self { d, iqmp, p, q })
    }
}

impl Encode for RsaPrivateKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.d.encoded_len()?,
            self.iqmp.encoded_len()?,
            self.p.encoded_len()?,
            self.q.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.d.encode(writer)?;
        self.iqmp.encode(writer)?;
        self.p.encode(writer)?;
        self.q.encode(writer)?;
        Ok(())
    }
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        self.d.zeroize();
        self.iqmp.zeroize();
        self.p.zeroize();
        self.q.zeroize();
    }
}

/// RSA private/public keypair.
#[derive(Clone)]
pub struct RsaKeypair {
    /// Public key.
    pub public: RsaPublicKey,

    /// Private key.
    pub private: RsaPrivateKey,
}

impl ConstantTimeEq for RsaKeypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from((self.public == other.public) as u8) & self.private.ct_eq(&other.private)
    }
}

impl Eq for RsaKeypair {}

impl PartialEq for RsaKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Decode for RsaKeypair {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let n = Mpint::decode(reader)?;
        let e = Mpint::decode(reader)?;
        let public = RsaPublicKey { n, e };
        let private = RsaPrivateKey::decode(reader)?;
        Ok(RsaKeypair { public, private })
    }
}

impl Encode for RsaKeypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.public.n.encoded_len()?,
            self.public.e.encoded_len()?,
            self.private.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.n.encode(writer)?;
        self.public.e.encode(writer)?;
        self.private.encode(writer)
    }
}

impl From<RsaKeypair> for RsaPublicKey {
    fn from(keypair: RsaKeypair) -> RsaPublicKey {
        keypair.public
    }
}

impl From<&RsaKeypair> for RsaPublicKey {
    fn from(keypair: &RsaKeypair) -> RsaPublicKey {
        keypair.public.clone()
    }
}

impl fmt::Debug for RsaKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "rsa")]
impl TryFrom<&RsaKeypair> for ring::signature::RsaKeyPair {
    type Error = Error;

    fn try_from(key: &RsaKeypair) -> Result<Self> {
        let d = rsa_private_uint(&key.private.d)?;
        let p = rsa_private_uint(&key.private.p)?;
        let q = rsa_private_uint(&key.private.q)?;

        let p_minus_one = Zeroizing::new(
            NonZero::new(p.wrapping_sub(&U4096::ONE))
                .into_option()
                .ok_or(Error::Crypto)?,
        );
        let q_minus_one = Zeroizing::new(
            NonZero::new(q.wrapping_sub(&U4096::ONE))
                .into_option()
                .ok_or(Error::Crypto)?,
        );
        let d_p = Zeroizing::new(d.rem(&p_minus_one));
        let d_q = Zeroizing::new(d.rem(&q_minus_one));
        let d_p_bytes = rsa_private_uint_to_bytes(&d_p);
        let d_q_bytes = rsa_private_uint_to_bytes(&d_q);

        let components = KeyPairComponents {
            public_key: PublicKeyComponents {
                n: positive_bytes(&key.public.n)?,
                e: positive_bytes(&key.public.e)?,
            },
            d: positive_bytes(&key.private.d)?,
            p: positive_bytes(&key.private.p)?,
            q: positive_bytes(&key.private.q)?,
            dP: d_p_bytes.as_slice(),
            dQ: d_q_bytes.as_slice(),
            qInv: positive_bytes(&key.private.iqmp)?,
        };

        ring::signature::RsaKeyPair::from_components(&components).map_err(|_| Error::Crypto)
    }
}

#[cfg(feature = "rsa")]
fn positive_bytes(mpint: &Mpint) -> Result<&[u8]> {
    mpint.as_positive_bytes().ok_or(Error::Crypto)
}

#[cfg(feature = "rsa")]
fn rsa_private_uint(mpint: &Mpint) -> Result<Zeroizing<U4096>> {
    let bytes = positive_bytes(mpint)?;
    if bytes.len() > U4096::BYTES {
        return Err(Error::Crypto);
    }

    let mut padded = Zeroizing::new(vec![0u8; U4096::BYTES]);
    let offset = padded.len() - bytes.len();
    padded[offset..].copy_from_slice(bytes);
    Ok(Zeroizing::new(U4096::from_be_slice(&padded)))
}

#[cfg(feature = "rsa")]
fn rsa_private_uint_to_bytes(uint: &U4096) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; U4096::BYTES]);
    let word_size = size_of::<Word>();

    for (word, chunk) in uint
        .as_words()
        .iter()
        .rev()
        .zip(bytes.chunks_exact_mut(word_size))
    {
        let word_bytes = Zeroizing::new(word.to_be_bytes());
        chunk.copy_from_slice(&word_bytes[..]);
    }

    let offset = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let mut encoded = Zeroizing::new(Vec::with_capacity(bytes.len() - offset));
    encoded.extend_from_slice(&bytes[offset..]);
    encoded
}

#[cfg(all(test, feature = "rsa"))]
mod tests {
    use super::{rsa_private_uint, rsa_private_uint_to_bytes};
    use crate::Mpint;
    use crypto_bigint::U4096;
    use zeroize::Zeroizing;

    #[test]
    fn rsa_private_uint_accepts_4096_bits() {
        let bytes = Zeroizing::new([0xA5; U4096::BYTES]);
        let mpint = Mpint::from_positive_bytes(&bytes[..]).unwrap();
        let uint = rsa_private_uint(&mpint).unwrap();
        let encoded = rsa_private_uint_to_bytes(&uint);

        assert_eq!(encoded.as_slice(), bytes.as_slice());
    }
}
