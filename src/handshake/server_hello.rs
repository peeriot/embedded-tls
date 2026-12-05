#[cfg(not(feature = "x25519"))]
use embassy_crypto::p256::{PublicKey, SecretKey};
#[cfg(feature = "x25519")]
use embassy_crypto::x25519::{PublicKey, SecretKey};
use heapless::Vec;
#[cfg(feature = "mlkem")]
use ml_kem::{Decapsulate, DecapsulationKey, MlKem768};
use zeroize::Zeroizing;

#[cfg(feature = "mlkem-external")]
use crate::config::Kem768;

use crate::cipher_suites::CipherSuite;
use crate::extensions::extension_data::key_share::KeyShareEntry;
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::extensions::messages::ServerHelloExtension;
use crate::parse_buffer::ParseBuffer;
use crate::{TlsError, unused};

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ServerHello<'a> {
    extensions: Vec<ServerHelloExtension<'a>, 4>,
}

impl<'a> ServerHello<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<ServerHello<'a>, TlsError> {
        let _version = buf.read_u16().map_err(|_| TlsError::InvalidHandshake)?;

        let mut random = [0; 32];
        buf.fill(&mut random)?;

        let session_id_length = buf
            .read_u8()
            .map_err(|_| TlsError::InvalidSessionIdLength)?;

        let session_id = buf
            .slice(session_id_length as usize)
            .map_err(|_| TlsError::InvalidSessionIdLength)?;

        let cipher_suite = CipherSuite::parse(buf).map_err(|_| TlsError::InvalidCipherSuite)?;

        // skip compression method, it's 0.
        buf.read_u8()?;

        let extensions = ServerHelloExtension::parse_vector(buf)?;

        debug!("server cipher_suite {:?}", cipher_suite);
        debug!("server extensions {:?}", extensions);

        unused(session_id);
        Ok(Self { extensions })
    }

    pub fn key_share(&self) -> Option<&KeyShareEntry<'_>> {
        self.extensions.iter().find_map(|e| {
            if let ServerHelloExtension::KeyShare(entry) = e {
                Some(&entry.0)
            } else {
                None
            }
        })
    }

    /// The index of the pre-shared key identity the server selected, or `None` when it selected
    /// none. A selected pre-shared key authenticates the server in place of a certificate.
    pub fn selected_psk_identity(&self) -> Option<u16> {
        self.extensions.iter().find_map(|e| {
            if let ServerHelloExtension::PreSharedKey(psk) = e {
                Some(psk.selected_identity)
            } else {
                None
            }
        })
    }

    /// The shared secret between our ephemeral keys and the server's key share: the ECDH secret,
    /// and for a hybrid group the ML-KEM-768 secret with it. It is wiped when dropped.
    pub fn calculate_shared_secret(
        &self,
        secret: &SecretKey,
        #[cfg(feature = "mlkem")] kem: &DecapsulationKey<MlKem768>,
        #[cfg(feature = "mlkem-external")] kem: Option<&mut (dyn Kem768 + '_)>,
    ) -> Option<Zeroizing<Vec<u8, 64>>> {
        let server_key_share = self.key_share()?;
        match server_key_share.group {
            #[cfg(not(feature = "x25519"))]
            NamedGroup::Secp256r1 => {
                let server_public_key =
                    PublicKey::from_sec1(server_key_share.opaque.try_into().ok()?).ok()?;
                let shared = secret.diffie_hellman(&server_public_key).ok()?;
                Vec::from_slice(shared.as_bytes()).ok().map(Zeroizing::new)
            }
            #[cfg(all(
                not(feature = "x25519"),
                any(feature = "mlkem", feature = "mlkem-external")
            ))]
            NamedGroup::SecP256r1MLKEM768 => {
                // The uncompressed P-256 share, then the ML-KEM-768 ciphertext. A share of
                // another length is refused instead of panicking.
                let (ecdh_share, kem_ciphertext) = server_key_share.opaque.split_at_checked(65)?;
                let server_public_key = PublicKey::from_sec1(ecdh_share.try_into().ok()?).ok()?;
                let pubkey_secret = secret.diffie_hellman(&server_public_key).ok()?;
                let decap_secret = decapsulate(kem, kem_ciphertext)?;
                let mut hybrid = Zeroizing::new(Vec::new());
                hybrid.extend_from_slice(pubkey_secret.as_bytes()).ok()?; // 32 bytes X coordinate
                hybrid.extend_from_slice(&decap_secret[..]).ok()?;
                Some(hybrid)
            }
            #[cfg(feature = "x25519")]
            NamedGroup::X25519 => {
                let server_public_key =
                    PublicKey::from_bytes(server_key_share.opaque.try_into().ok()?);
                let shared = secret.diffie_hellman(&server_public_key).ok()?;
                Vec::from_slice(shared.as_bytes()).ok().map(Zeroizing::new)
            }
            #[cfg(all(feature = "x25519", any(feature = "mlkem", feature = "mlkem-external")))]
            NamedGroup::X25519MLKEM768 => {
                // The ML-KEM-768 ciphertext, then the X25519 share. A share of another length
                // is refused instead of panicking.
                let (kem_ciphertext, ecdh_share) =
                    server_key_share.opaque.split_at_checked(1088)?;
                let server_public_key = PublicKey::from_bytes(ecdh_share.try_into().ok()?);
                let pubkey_secret = secret.diffie_hellman(&server_public_key).ok()?;
                let decap_secret = decapsulate(kem, kem_ciphertext)?;
                let mut hybrid = Zeroizing::new(Vec::new());
                hybrid.extend_from_slice(&decap_secret[..]).ok()?;
                hybrid.extend_from_slice(pubkey_secret.as_bytes()).ok()?;
                Some(hybrid)
            }
            g => {
                warn!("Unknown group: {:?}", g);
                None
            }
        }
    }
}

/// The ML-KEM-768 shared secret of `ciphertext` under the client's key.
#[cfg(feature = "mlkem")]
fn decapsulate(kem: &DecapsulationKey<MlKem768>, ciphertext: &[u8]) -> Option<ml_kem::SharedKey> {
    kem.decapsulate_slice(ciphertext).ok()
}

/// The ML-KEM-768 shared secret of `ciphertext` under the external key; `None` for a ciphertext
/// of another length or without an external key.
#[cfg(feature = "mlkem-external")]
fn decapsulate(
    kem: Option<&mut (dyn Kem768 + '_)>,
    ciphertext: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    let ciphertext = ciphertext.try_into().ok()?;
    let mut secret = Zeroizing::new([0; 32]);
    kem?.decapsulate(ciphertext, &mut secret).ok()?;
    Some(secret)
}

#[cfg(all(test, any(feature = "mlkem", feature = "mlkem-external")))]
mod tests {
    use super::*;
    #[cfg(feature = "mlkem-external")]
    use crate::config::TestKem;
    #[cfg(feature = "mlkem")]
    use ml_kem::FromSeed;

    /// A `ServerHello` whose `key_share` extension carries `group` and `share`.
    fn server_hello_bytes(group: NamedGroup, share: &[u8]) -> std::vec::Vec<u8> {
        let mut extensions = std::vec![0x00, 0x33];
        extensions.extend_from_slice(&(4 + share.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&group.as_u16().to_be_bytes());
        extensions.extend_from_slice(&(share.len() as u16).to_be_bytes());
        extensions.extend_from_slice(share);
        let mut hello = std::vec![0x03, 0x03];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        hello
    }

    /// The server's hybrid share: a valid ECDH share and a made-up ML-KEM ciphertext of
    /// `ciphertext_len` bytes, in the order of the build's hybrid group.
    #[cfg(not(feature = "x25519"))]
    fn hybrid_share(ciphertext_len: usize) -> (NamedGroup, std::vec::Vec<u8>) {
        let ecdh = SecretKey::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .to_sec1();
        let mut share = ecdh.to_vec();
        share.extend(core::iter::repeat_n(0x5a, ciphertext_len));
        (NamedGroup::SecP256r1MLKEM768, share)
    }

    #[cfg(feature = "x25519")]
    fn hybrid_share(ciphertext_len: usize) -> (NamedGroup, std::vec::Vec<u8>) {
        let ecdh = SecretKey::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .to_bytes();
        let mut share = std::vec![0x5a; ciphertext_len];
        share.extend_from_slice(&ecdh);
        (NamedGroup::X25519MLKEM768, share)
    }

    /// The shared secret of a fresh client key and a fixed ML-KEM key with a server that sends
    /// `share` for `group`.
    #[cfg(feature = "mlkem")]
    fn shared_secret(group: NamedGroup, share: &[u8]) -> Option<Zeroizing<Vec<u8, 64>>> {
        let bytes = server_hello_bytes(group, share);
        let hello = ServerHello::parse(&mut ParseBuffer::new(&bytes)).unwrap();
        let secret = SecretKey::generate().unwrap();
        let kem = MlKem768::from_seed(&[7; 64].into()).0;
        hello.calculate_shared_secret(&secret, &kem)
    }

    #[cfg(feature = "mlkem-external")]
    fn shared_secret(group: NamedGroup, share: &[u8]) -> Option<Zeroizing<Vec<u8, 64>>> {
        let bytes = server_hello_bytes(group, share);
        let hello = ServerHello::parse(&mut ParseBuffer::new(&bytes)).unwrap();
        let secret = SecretKey::generate().unwrap();
        let mut kem = TestKem::default();
        kem.keypair(&[7; 64], &mut [0; 1184]).unwrap();
        hello.calculate_shared_secret(&secret, Some(&mut kem))
    }

    /// Without the external ML-KEM a hybrid share is refused.
    #[test]
    #[cfg(feature = "mlkem-external")]
    fn a_hybrid_share_without_an_external_kem_is_refused() {
        let (group, share) = hybrid_share(1088);
        let bytes = server_hello_bytes(group, &share);
        let hello = ServerHello::parse(&mut ParseBuffer::new(&bytes)).unwrap();
        let secret = SecretKey::generate().unwrap();
        assert!(hello.calculate_shared_secret(&secret, None).is_none());
    }

    /// ML-KEM rejects implicitly, so a made-up ciphertext of the right length yields a secret.
    #[test]
    fn a_hybrid_share_of_the_right_length_yields_a_secret() {
        let (group, share) = hybrid_share(1088);
        assert_eq!(shared_secret(group, &share).map(|s| s.len()), Some(64));
    }

    #[test]
    fn a_hybrid_share_with_a_short_or_long_ciphertext_is_refused() {
        for len in [0, 1, 1087, 1089] {
            let (group, share) = hybrid_share(len);
            assert!(shared_secret(group, &share).is_none(), "{len}");
        }
    }

    /// The secret is the ECDH secret, then the ML-KEM secret (draft-ietf-tls-ecdhe-mlkem).
    #[test]
    #[cfg(all(feature = "mlkem-external", not(feature = "x25519")))]
    fn the_hybrid_secret_ends_with_the_ml_kem_secret() {
        let (group, mut share) = hybrid_share(1088);
        share[65] = 0x0f;
        let secret = shared_secret(group, &share).unwrap();
        assert!(secret[32..].iter().all(|byte| *byte == 7 ^ 0x0f));
    }

    #[test]
    fn a_hybrid_share_shorter_than_its_ecdh_part_is_refused() {
        let (group, _) = hybrid_share(0);
        for len in [0, 1, 31, 64] {
            assert!(shared_secret(group, &std::vec![4; len]).is_none(), "{len}");
        }
    }
}

#[cfg(test)]
mod hello_retry_request_tests {
    use super::*;

    /// A `HelloRetryRequest` (RFC 8446, section 4.1.4): a `ServerHello` with the special random
    /// whose `key_share` extension holds only the selected group. The client sends one
    /// `ClientHello` and does not answer one: it fails to parse, without a panic.
    #[test]
    fn a_hello_retry_request_is_refused() {
        const HRR_RANDOM: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        for group in [0x0017_u16, 0x11eb] {
            let mut hello = std::vec![0x03, 0x03];
            hello.extend_from_slice(&HRR_RANDOM);
            hello.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
            // supported_versions TLS 1.3, then key_share with the selected group alone.
            let mut extensions =
                std::vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02,];
            extensions.extend_from_slice(&group.to_be_bytes());
            hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            hello.extend_from_slice(&extensions);
            assert!(
                ServerHello::parse(&mut ParseBuffer::new(&hello)).is_err(),
                "{group:#06x}"
            );
        }
    }
}
