use crate::TlsError;
use crate::config::PrivateKey;
use crate::extensions::extension_data::signature_algorithms::SignatureScheme;
use crate::parse_buffer::ParseBuffer;

use super::CryptoBuffer;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CertificateVerifyRef<'a> {
    pub signature_scheme: SignatureScheme,
    pub signature: &'a [u8],
}

impl<'a> CertificateVerifyRef<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<CertificateVerifyRef<'a>, TlsError> {
        let signature_scheme =
            SignatureScheme::parse(buf).map_err(|_| TlsError::InvalidSignatureScheme)?;

        let len = buf.read_u16().map_err(|_| TlsError::InvalidSignature)?;
        let signature = buf
            .slice(len as usize)
            .map_err(|_| TlsError::InvalidSignature)?;

        Ok(Self {
            signature_scheme,
            signature: signature.as_slice(),
        })
    }
}

// Calculations for max. signature sizes:
// ecdsaSHA256 -> 6 bytes (ASN.1 structure) + 32-33 bytes (r) + 32-33 bytes (s) = 70..72 bytes
// ecdsaSHA384 -> 6 bytes (ASN.1 structure) + 48-49 bytes (r) + 48-49 bytes (s) = 102..104 bytes
// Ed25519 -> 6 bytes (ASN.1 structure) + 32-33 bytes (r) + 32-33 bytes (s) = 70..72 bytes
// RSA2048 -> 256 bytes
// RSA3072 -> 384 bytee
// RSA4096 -> 512 bytes
// ML-DSA-44 -> 2420 bytes (FIPS 204 Table 2)
// ML-DSA-65 -> 3309 bytes (FIPS 204 Table 2)
#[cfg(feature = "mldsa65-external")]
const SIGNATURE_SIZE: usize = 3309;
#[cfg(all(feature = "mldsa44-external", not(feature = "mldsa65-external")))]
const SIGNATURE_SIZE: usize = 2420;
#[cfg(all(
    feature = "rsa",
    not(any(feature = "mldsa44-external", feature = "mldsa65-external"))
))]
const SIGNATURE_SIZE: usize = 512;
#[cfg(not(any(
    feature = "rsa",
    feature = "mldsa44-external",
    feature = "mldsa65-external"
)))]
const SIGNATURE_SIZE: usize = 104;

/// The client's `CertificateVerify`: `key`'s signature over `message`, made as the message is
/// encoded, straight into the record being written.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CertificateVerify<'a> {
    key: &'a PrivateKey,
    message: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    /// The `CertificateVerify` of `key` over `message`, the content of RFC 8446 section 4.4.3.
    pub(crate) fn new(key: &'a PrivateKey, message: &'a [u8]) -> Self {
        Self { key, message }
    }

    /// Writes the signature scheme, then signs into the space after the length prefix, at most
    /// [`SIGNATURE_SIZE`] bytes. A failed signature leaves an error and no length set.
    pub(crate) fn encode(&self, buf: &mut CryptoBuffer<'_>) -> Result<(), TlsError> {
        buf.push_u16(self.key.signature_scheme().as_u16())?;
        buf.with_u16_length(|buf| {
            let len = self
                .key
                .sign(self.message, buf.unfilled_mut(SIGNATURE_SIZE))?;
            buf.advance(len)
        })
    }
}
