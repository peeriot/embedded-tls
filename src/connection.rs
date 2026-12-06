use crate::config::{Certificate, PrivateKey, TlsCipherSuite, TlsContext};
use crate::crypto::{TAG_LEN, TlsAead, TlsHash, certificate_verify_message};
use crate::handshake::client_hello::{offers_alpn, sni_host_name};
use crate::handshake::encrypted_extensions::EncryptedExtensions;
use crate::handshake::{ClientHandshake, ServerHandshake};
use crate::key_schedule::{KeySchedule, ReadKeySchedule, WriteKeySchedule};
use crate::record::{ClientRecord, ServerRecord};
use crate::record_reader::RecordReader;
use crate::write_buffer::WriteBuffer;
use crate::{CertificateVerify, TlsError, TlsVerifier};
use crate::{
    alert::{Alert, AlertDescription, AlertLevel},
    handshake::{certificate::CertificateRef, certificate_request::CertificateRequest},
};
use core::fmt::Debug;
use embedded_io::Error as _;
use embedded_io::{Read as BlockingRead, Write as BlockingWrite};
use embedded_io_async::{Read as AsyncRead, Write as AsyncWrite};

use crate::application_data::ApplicationData;
use crate::buffer::CryptoBuffer;
#[cfg(not(feature = "x25519"))]
use embassy_crypto::p256::SecretKey;
#[cfg(feature = "x25519")]
use embassy_crypto::x25519::SecretKey;
#[cfg(feature = "mlkem")]
use ml_kem::{DecapsulationKey, MlKem768};

#[cfg(feature = "mlkem-external")]
use crate::config::Kem768;
use crate::content_types::ContentType;
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::parse_buffer::ParseBuffer;

/// Decrypts a protected record and passes each message in it to `cb`. Every caller runs after
/// the handshake keys are installed, so an unprotected record is refused unless it is a
/// `ChangeCipherSpec`.
pub(crate) fn decrypt_record<CipherSuite>(
    key_schedule: &mut ReadKeySchedule<CipherSuite>,
    record: ServerRecord<'_, CipherSuite>,
    mut cb: impl FnMut(
        &mut ReadKeySchedule<CipherSuite>,
        ServerRecord<'_, CipherSuite>,
    ) -> Result<(), TlsError>,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    if let ServerRecord::ApplicationData(ApplicationData {
        header,
        data: mut app_data,
    }) = record
    {
        let server_key = key_schedule.get_key()?;
        let nonce = key_schedule.get_nonce()?;

        let crypto = <CipherSuite::Cipher as TlsAead>::new(server_key);
        let data = app_data.as_mut_slice();
        let ciphertext_len = data
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(TlsError::CryptoError)?;
        let (ciphertext, tag) = data.split_at_mut(ciphertext_len);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| TlsError::CryptoError)?;
        crypto.decrypt(&nonce, header.data(), ciphertext, tag)?;
        app_data.truncate(ciphertext_len);

        // The content type is the last non-zero octet; the zeros after it are padding. A
        // plaintext with no non-zero octet is refused (RFC 8446 section 5.4).
        let (index, &content_type) = app_data
            .as_slice()
            .iter()
            .enumerate()
            .rfind(|(_, b)| **b != 0)
            .ok_or(TlsError::InvalidRecord)?;
        let content_type = ContentType::of(content_type).ok_or(TlsError::InvalidRecord)?;

        trace!("Decrypting: content type = {:?}", content_type);

        // Remove the content type and the padding
        app_data.truncate(index);

        let mut buf = ParseBuffer::new(app_data.as_slice());
        match content_type {
            ContentType::Handshake => {
                // Decode potentially coalesced handshake messages
                while buf.remaining() > 0 {
                    let inner = ServerHandshake::read(&mut buf, key_schedule.transcript_hash())?;
                    cb(key_schedule, ServerRecord::Handshake(inner))?;
                }
            }
            ContentType::ApplicationData => {
                let inner = ApplicationData::new(app_data, header);
                cb(key_schedule, ServerRecord::ApplicationData(inner))?;
            }
            ContentType::Alert => {
                let alert = Alert::parse(&mut buf)?;
                cb(key_schedule, ServerRecord::Alert(alert))?;
            }
            _ => return Err(TlsError::Unimplemented),
        }
        key_schedule.increment_counter();
    } else if let ServerRecord::ChangeCipherSpec(_) = record {
        // A server in middlebox compatibility mode may send an unprotected change_cipher_spec
        // record before its Finished (RFC 8446, Section 5 and Appendix D.4).
        trace!("Not decrypting: content_type = {:?}", record.content_type());
        cb(key_schedule, record)?;
    } else {
        // Once the handshake keys are installed, every other record is protected (RFC 8446,
        // Section 5). An unprotected Handshake or Alert record can come from anyone on the path,
        // so it is refused, and a forged close_notify cannot end the connection (Section 6.1).
        warn!(
            "Unprotected record after the handshake keys: content_type = {:?}",
            record.content_type()
        );
        return Err(TlsError::InvalidRecord);
    }
    Ok(())
}

pub(crate) fn encrypt<CipherSuite>(
    key_schedule: &WriteKeySchedule<CipherSuite>,
    buf: &mut CryptoBuffer<'_>,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    let client_key = key_schedule.get_key()?;
    let nonce = key_schedule.get_nonce()?;
    let crypto = <CipherSuite::Cipher as TlsAead>::new(client_key);
    let len = buf.len() + TAG_LEN;

    if len > buf.capacity() {
        return Err(TlsError::InsufficientSpace);
    }

    trace!("output size {}", len);
    let len_bytes = (len as u16).to_be_bytes();
    let additional_data = [
        ContentType::ApplicationData as u8,
        0x03,
        0x03,
        len_bytes[0],
        len_bytes[1],
    ];

    let tag = crypto
        .encrypt(&nonce, &additional_data, buf.as_mut_slice())
        .map_err(|_| TlsError::InvalidApplicationData)?;
    buf.extend_from_slice(&tag)
        .map_err(|_| TlsError::InvalidApplicationData)
}

pub struct Handshake<CipherSuite>
where
    CipherSuite: TlsCipherSuite,
{
    traffic_hash: Option<CipherSuite::Hash>,
    secret: Option<SecretKey>,
    certificate_request: Option<CertificateRequest>,
    #[cfg(feature = "mlkem")]
    kem: Option<DecapsulationKey<MlKem768>>,
    /// The number of pre-shared key identities the `ClientHello` offered.
    psk_identities: usize,
    /// The `ClientHello` sent `server_name`.
    offered_server_name: bool,
    /// The `ClientHello` offered ALPN protocols.
    offered_alpn: bool,
    server_auth: ServerAuth,
}

impl<CipherSuite> Handshake<CipherSuite>
where
    CipherSuite: TlsCipherSuite,
{
    pub fn new() -> Handshake<CipherSuite> {
        Handshake {
            traffic_hash: None,
            secret: None,
            certificate_request: None,
            #[cfg(feature = "mlkem")]
            kem: None,
            psk_identities: 0,
            offered_server_name: false,
            offered_alpn: false,
            server_auth: ServerAuth::None,
        }
    }

    /// RFC 8446, section 4.2: "Implementations MUST NOT send extension responses if the remote
    /// endpoint did not send the corresponding extension requests [..]. Upon receiving such an
    /// extension, an endpoint MUST abort the handshake with an `"unsupported_extension"` alert."
    /// This covers `server_name` (RFC 6066, section 3) and ALPN (RFC 7301, section 3.1).
    fn check_encrypted_extensions(
        &self,
        extensions: &EncryptedExtensions<'_>,
    ) -> Result<(), TlsError> {
        let unsolicited = (extensions.server_name && !self.offered_server_name)
            || (extensions.alpn && !self.offered_alpn);
        if unsolicited {
            warn!("EncryptedExtensions refused: an extension response the client did not offer");
            return Err(TlsError::AbortHandshake(
                AlertLevel::Fatal,
                AlertDescription::UnsupportedExtension,
            ));
        }
        Ok(())
    }
}

/// How far the server has proven its identity. A valid `Finished` only proves that the peer
/// knows the handshake secret. A peer that chose its own key share always knows it
/// (RFC 8446, Section 4.4).
#[derive(Debug, Clone, Copy, PartialEq)]
enum ServerAuth {
    /// The server has proven nothing yet.
    None,
    /// The verifier accepted the `Certificate`, and its `CertificateVerify` has not arrived.
    Certificate,
    /// The verifier accepted the `CertificateVerify` signature.
    Signed,
    /// The server selected the pre-shared key the client offered.
    Psk,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum State {
    ClientHello,
    ServerHello,
    ServerVerify,
    ClientCert,
    ClientCertVerify,
    ClientFinished,
    ApplicationData,
}

impl<'a> State {
    pub async fn process<'v, Transport, CipherSuite, Verifier>(
        self,
        transport: &mut Transport,
        handshake: &mut Handshake<CipherSuite>,
        record_reader: &mut RecordReader<'_>,
        tx_buf: &mut WriteBuffer<'_>,
        key_schedule: &mut KeySchedule<CipherSuite>,
        context: &mut TlsContext<'_, Verifier>,
    ) -> Result<State, TlsError>
    where
        Transport: AsyncRead + AsyncWrite + 'a,
        CipherSuite: TlsCipherSuite,
        Verifier: TlsVerifier<CipherSuite>,
    {
        match self {
            State::ClientHello => {
                let (state, tx) = client_hello(
                    key_schedule,
                    context.config,
                    tx_buf,
                    handshake,
                    #[cfg(feature = "mlkem-external")]
                    context.kem(),
                )?;

                respond(tx, transport, key_schedule).await?;

                Ok(state)
            }
            State::ServerHello => {
                let record = record_reader
                    .read(transport, key_schedule.read_state())
                    .await?;

                let result = process_server_hello(
                    handshake,
                    key_schedule,
                    record,
                    &context.config.named_groups,
                    #[cfg(feature = "mlkem-external")]
                    context.kem(),
                );

                handle_processing_error(result, transport, key_schedule, tx_buf).await
            }
            State::ServerVerify => {
                let record = record_reader
                    .read(transport, key_schedule.read_state())
                    .await?;

                let result =
                    process_server_verify(handshake, key_schedule, &mut context.verifier, record);

                handle_processing_error(result, transport, key_schedule, tx_buf).await
            }
            State::ClientCert => {
                let (state, tx) =
                    client_cert(handshake, key_schedule, context.client_cert, tx_buf)?;

                respond(tx, transport, key_schedule).await?;

                Ok(state)
            }
            State::ClientCertVerify => {
                let (result, tx) = client_cert_verify(key_schedule, context.private_key, tx_buf)?;

                respond(tx, transport, key_schedule).await?;

                result
            }
            State::ClientFinished => {
                let tx = client_finished(key_schedule, tx_buf)?;

                respond(tx, transport, key_schedule).await?;

                client_finished_finalize(key_schedule, handshake)
            }
            State::ApplicationData => Ok(State::ApplicationData),
        }
    }

    pub fn process_blocking<'v, Transport, CipherSuite, Verifier>(
        self,
        transport: &mut Transport,
        handshake: &mut Handshake<CipherSuite>,
        record_reader: &mut RecordReader<'_>,
        tx_buf: &mut WriteBuffer,
        key_schedule: &mut KeySchedule<CipherSuite>,
        context: &mut TlsContext<'_, Verifier>,
    ) -> Result<State, TlsError>
    where
        Transport: BlockingRead + BlockingWrite + 'a,
        CipherSuite: TlsCipherSuite,
        Verifier: TlsVerifier<CipherSuite>,
    {
        match self {
            State::ClientHello => {
                let (state, tx) = client_hello(
                    key_schedule,
                    context.config,
                    tx_buf,
                    handshake,
                    #[cfg(feature = "mlkem-external")]
                    context.kem(),
                )?;

                respond_blocking(tx, transport, key_schedule)?;

                Ok(state)
            }
            State::ServerHello => {
                let record = record_reader.read_blocking(transport, key_schedule.read_state())?;

                let result = process_server_hello(
                    handshake,
                    key_schedule,
                    record,
                    &context.config.named_groups,
                    #[cfg(feature = "mlkem-external")]
                    context.kem(),
                );

                handle_processing_error_blocking(result, transport, key_schedule, tx_buf)
            }
            State::ServerVerify => {
                let record = record_reader.read_blocking(transport, key_schedule.read_state())?;

                let result =
                    process_server_verify(handshake, key_schedule, &mut context.verifier, record);

                handle_processing_error_blocking(result, transport, key_schedule, tx_buf)
            }
            State::ClientCert => {
                let (state, tx) =
                    client_cert(handshake, key_schedule, context.client_cert, tx_buf)?;

                respond_blocking(tx, transport, key_schedule)?;

                Ok(state)
            }
            State::ClientCertVerify => {
                let (result, tx) = client_cert_verify(key_schedule, context.private_key, tx_buf)?;

                respond_blocking(tx, transport, key_schedule)?;

                result
            }
            State::ClientFinished => {
                let tx = client_finished(key_schedule, tx_buf)?;

                respond_blocking(tx, transport, key_schedule)?;

                client_finished_finalize(key_schedule, handshake)
            }
            State::ApplicationData => Ok(State::ApplicationData),
        }
    }
}

fn handle_processing_error_blocking<CipherSuite>(
    result: Result<State, TlsError>,
    transport: &mut impl BlockingWrite,
    key_schedule: &mut KeySchedule<CipherSuite>,
    tx_buf: &mut WriteBuffer,
) -> Result<State, TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    if let Err(TlsError::AbortHandshake(level, description)) = result {
        let (write_key_schedule, read_key_schedule) = key_schedule.as_split();
        let tx = tx_buf.write_record(
            &ClientRecord::Alert(Alert { level, description }, false),
            write_key_schedule,
            Some(read_key_schedule),
        )?;

        respond_blocking(tx, transport, key_schedule)?;
    }

    result
}

fn respond_blocking<CipherSuite>(
    tx: &[u8],
    transport: &mut impl BlockingWrite,
    key_schedule: &mut KeySchedule<CipherSuite>,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    transport
        .write_all(tx)
        .map_err(|e| TlsError::Io(e.kind()))?;

    key_schedule.write_state().increment_counter();

    transport.flush().map_err(|e| TlsError::Io(e.kind()))?;

    Ok(())
}

async fn handle_processing_error<CipherSuite>(
    result: Result<State, TlsError>,
    transport: &mut impl AsyncWrite,
    key_schedule: &mut KeySchedule<CipherSuite>,
    tx_buf: &mut WriteBuffer<'_>,
) -> Result<State, TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    if let Err(TlsError::AbortHandshake(level, description)) = result {
        let (write_key_schedule, read_key_schedule) = key_schedule.as_split();
        let tx = tx_buf.write_record(
            &ClientRecord::Alert(Alert { level, description }, false),
            write_key_schedule,
            Some(read_key_schedule),
        )?;

        respond(tx, transport, key_schedule).await?;
    }

    result
}

async fn respond<CipherSuite>(
    tx: &[u8],
    transport: &mut impl AsyncWrite,
    key_schedule: &mut KeySchedule<CipherSuite>,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    transport
        .write_all(tx)
        .await
        .map_err(|e| TlsError::Io(e.kind()))?;

    key_schedule.write_state().increment_counter();

    transport
        .flush()
        .await
        .map_err(|e| TlsError::Io(e.kind()))?;

    Ok(())
}

fn client_hello<'r, CipherSuite>(
    key_schedule: &mut KeySchedule<CipherSuite>,
    config: &crate::config::TlsConfig,
    tx_buf: &'r mut WriteBuffer,
    handshake: &mut Handshake<CipherSuite>,
    #[cfg(feature = "mlkem-external")] kem: Option<&mut (dyn Kem768 + '_)>,
) -> Result<(State, &'r [u8]), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    let psk = config.offered_psk();
    key_schedule.initialize_early_secret(psk.map(|p| p.0))?;
    handshake.psk_identities = psk.map_or(0, |p| p.1);
    handshake.offered_server_name = sni_host_name(config).is_some();
    handshake.offered_alpn = offers_alpn(config);
    let (write_key_schedule, read_key_schedule) = key_schedule.as_split();
    let client_hello = ClientRecord::client_hello(
        config,
        #[cfg(feature = "mlkem-external")]
        kem,
    )?;
    let slice = tx_buf.write_record(&client_hello, write_key_schedule, Some(read_key_schedule))?;

    if let ClientRecord::Handshake(ClientHandshake::ClientHello(client_hello), _) = client_hello {
        handshake.secret.replace(client_hello.secret);
        #[cfg(feature = "mlkem")]
        handshake.kem.replace(client_hello.kem);
        Ok((State::ServerHello, slice))
    } else {
        Err(TlsError::EncodeError)
    }
}

/// Takes the server's key share. A share for a group the client did not offer is refused (RFC
/// 8446, section 4.2.8), and so is a `HelloRetryRequest`, which does not parse as a `ServerHello`.
fn process_server_hello<CipherSuite>(
    handshake: &mut Handshake<CipherSuite>,
    key_schedule: &mut KeySchedule<CipherSuite>,
    record: ServerRecord<'_, CipherSuite>,
    offered_groups: &[NamedGroup],
    #[cfg(feature = "mlkem-external")] kem: Option<&mut (dyn Kem768 + '_)>,
) -> Result<State, TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    match record {
        ServerRecord::Handshake(server_handshake) => match server_handshake {
            ServerHandshake::ServerHello(server_hello) => {
                trace!("********* ServerHello");
                let secret = handshake.secret.take().ok_or(TlsError::InvalidHandshake)?;
                #[cfg(feature = "mlkem")]
                let kem = handshake.kem.take().ok_or(TlsError::InvalidHandshake)?;
                let group = server_hello
                    .key_share()
                    .ok_or(TlsError::InvalidKeyShare)?
                    .group;
                if !offered_groups.contains(&group) {
                    return Err(TlsError::InvalidKeyShare);
                }
                let shared = server_hello
                    .calculate_shared_secret(
                        &secret,
                        #[cfg(feature = "mlkem")]
                        &kem,
                        #[cfg(feature = "mlkem-external")]
                        kem,
                    )
                    .ok_or(TlsError::InvalidKeyShare)?;
                if let Some(selected) = server_hello.selected_psk_identity() {
                    // (RFC 8446, Section 4.2.11)
                    //
                    // The selected identity must be one the client offered.
                    if usize::from(selected) >= handshake.psk_identities {
                        return Err(TlsError::InvalidHandshake);
                    }
                    handshake.server_auth = ServerAuth::Psk;
                }
                key_schedule.initialize_handshake_secret(&shared)?;
                Ok(State::ServerVerify)
            }
            _ => Err(TlsError::InvalidHandshake),
        },
        ServerRecord::Alert(alert) => {
            Err(TlsError::HandshakeAborted(alert.level, alert.description))
        }
        _ => Err(TlsError::InvalidRecord),
    }
}

fn process_server_verify<CipherSuite, Verifier>(
    handshake: &mut Handshake<CipherSuite>,
    key_schedule: &mut KeySchedule<CipherSuite>,
    verifier: &mut Verifier,
    record: ServerRecord<'_, CipherSuite>,
) -> Result<State, TlsError>
where
    CipherSuite: TlsCipherSuite,
    Verifier: TlsVerifier<CipherSuite>,
{
    let mut state = State::ServerVerify;
    decrypt_record(key_schedule.read_state(), record, |key_schedule, record| {
        match record {
            ServerRecord::Handshake(server_handshake) => {
                match server_handshake {
                    ServerHandshake::EncryptedExtensions(extensions) => {
                        handshake.check_encrypted_extensions(&extensions)?;
                    }
                    ServerHandshake::Certificate(certificate) => {
                        if handshake.server_auth != ServerAuth::None {
                            return Err(TlsError::InvalidHandshake);
                        }
                        // (RFC 8446, Section 4.4.2.4)
                        //
                        // A server that authenticates with a certificate must send one. An
                        // empty certificate_list is refused with decode_error before the
                        // verifier sees it, so no verifier can take it as authentication.
                        if certificate.entries.is_empty() {
                            warn!("Certificate refused: the certificate_list is empty");
                            return Err(TlsError::AbortHandshake(
                                AlertLevel::Fatal,
                                AlertDescription::DecodeError,
                            ));
                        }
                        let transcript = key_schedule.transcript_hash();
                        verifier.verify_certificate(transcript, certificate)?;
                        handshake.server_auth = ServerAuth::Certificate;
                        debug!("Certificate verified!");
                    }
                    ServerHandshake::CertificateVerify(verify) => {
                        if handshake.server_auth != ServerAuth::Certificate {
                            return Err(TlsError::InvalidHandshake);
                        }
                        verifier.verify_signature(verify)?;
                        handshake.server_auth = ServerAuth::Signed;
                        debug!("Signature verified!");
                    }
                    ServerHandshake::CertificateRequest(request) => {
                        // (RFC 8446, Section 4.3.2)
                        //
                        // A CertificateRequest comes right after EncryptedExtensions, before
                        // the server's Certificate, and a server that authenticates with a
                        // pre-shared key must not send one. The handshake has room for one
                        // CertificateRequest only, so a second one is refused too.
                        if handshake.server_auth != ServerAuth::None {
                            warn!("CertificateRequest refused: the server already authenticated");
                            return Err(TlsError::InvalidHandshake);
                        }
                        if handshake.certificate_request.is_some() {
                            warn!("CertificateRequest refused: the server already sent one");
                            return Err(TlsError::InvalidHandshake);
                        }
                        handshake.certificate_request.replace(request.try_into()?);
                    }
                    ServerHandshake::Finished(finished) => {
                        if !matches!(handshake.server_auth, ServerAuth::Signed | ServerAuth::Psk) {
                            warn!("Finished before the server authenticated");
                            return Err(TlsError::InvalidHandshake);
                        }
                        if !key_schedule.verify_server_finished(&finished)? {
                            warn!("Server signature verification failed");
                            return Err(TlsError::InvalidSignature);
                        }

                        // trace!("server verified {}", verified);
                        state = if handshake.certificate_request.is_some() {
                            State::ClientCert
                        } else {
                            handshake
                                .traffic_hash
                                .replace(key_schedule.transcript_hash().clone());
                            State::ClientFinished
                        };
                    }
                    _ => return Err(TlsError::InvalidHandshake),
                }
            }
            ServerRecord::ChangeCipherSpec(_) => {}
            _ => return Err(TlsError::InvalidRecord),
        }

        Ok(())
    })?;
    Ok(state)
}

fn client_cert<'r, CipherSuite>(
    handshake: &mut Handshake<CipherSuite>,
    key_schedule: &mut KeySchedule<CipherSuite>,
    client_cert: Option<Certificate<&[u8]>>,
    buffer: &'r mut WriteBuffer,
) -> Result<(State, &'r [u8]), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    handshake
        .traffic_hash
        .replace(key_schedule.transcript_hash().clone());

    let request_context = &handshake
        .certificate_request
        .as_ref()
        .ok_or(TlsError::InvalidHandshake)?
        .request_context;

    let mut certificate = CertificateRef::with_context(request_context);
    let next_state = if let Some(ref cert) = client_cert {
        certificate.add(cert.into())?;
        State::ClientCertVerify
    } else {
        State::ClientFinished
    };
    let (write_key_schedule, read_key_schedule) = key_schedule.as_split();

    buffer
        .write_record(
            &ClientRecord::Handshake(ClientHandshake::ClientCert(certificate), true),
            write_key_schedule,
            Some(read_key_schedule),
        )
        .map(|slice| (next_state, slice))
}

fn client_cert_verify<'r, CipherSuite>(
    key_schedule: &mut KeySchedule<CipherSuite>,
    private_key: Option<&PrivateKey>,
    buffer: &'r mut WriteBuffer,
) -> Result<(Result<State, TlsError>, &'r [u8]), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    let result = match private_key {
        Some(key) => encode_certificate_verify(key_schedule, key, buffer),
        None => Err(TlsError::InvalidPrivateKey),
    };

    let (write_key_schedule, read_key_schedule) = key_schedule.as_split();
    let result = match result {
        Ok(()) => Ok(State::ClientFinished),
        Err(e) => {
            error!("Failed to sign CertificateVerify: {:?}", e);
            buffer.encode_record(
                &ClientRecord::close_notify(true),
                write_key_schedule,
                Some(read_key_schedule),
            )?;
            Err(e)
        }
    };

    buffer
        .close_record(write_key_schedule)
        .map(|slice| (result, slice))
}

/// Encodes the client's `CertificateVerify` into `buffer`, `key` signing the transcript straight
/// into the record. A failed signature leaves `buffer` and the transcript as they were.
fn encode_certificate_verify<CipherSuite>(
    key_schedule: &mut KeySchedule<CipherSuite>,
    key: &PrivateKey,
    buffer: &mut WriteBuffer,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    let message = certificate_verify_message(
        b"TLS 1.3, client CertificateVerify\x00",
        key_schedule.transcript_hash().clone().finalize().as_ref(),
    )?;
    let record = ClientRecord::Handshake(
        ClientHandshake::ClientCertVerify(CertificateVerify::new(key, &message)),
        true,
    );

    let (write_key_schedule, read_key_schedule) = key_schedule.as_split();
    buffer.encode_record(&record, write_key_schedule, Some(read_key_schedule))
}

fn client_finished<'r, CipherSuite>(
    key_schedule: &mut KeySchedule<CipherSuite>,
    buffer: &'r mut WriteBuffer,
) -> Result<&'r [u8], TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    let client_finished = key_schedule
        .create_client_finished()
        .map_err(|_| TlsError::InvalidHandshake)?;

    let (write_key_schedule, read_key_schedule) = key_schedule.as_split();

    buffer.write_record(
        &ClientRecord::Handshake(ClientHandshake::Finished(client_finished), true),
        write_key_schedule,
        Some(read_key_schedule),
    )
}

fn client_finished_finalize<CipherSuite>(
    key_schedule: &mut KeySchedule<CipherSuite>,
    handshake: &mut Handshake<CipherSuite>,
) -> Result<State, TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    key_schedule.replace_transcript_hash(
        handshake
            .traffic_hash
            .take()
            .ok_or(TlsError::InvalidHandshake)?,
    );
    key_schedule.initialize_master_secret()?;

    Ok(State::ApplicationData)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::decrypted_buffer_info::DecryptedBufferInfo;
    use crate::common::decrypted_read_handler::DecryptedReadHandler;
    use crate::config::{Aes128GcmSha256, InsecureNoVerify};
    use crate::handshake::HandshakeType;
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    use crate::handshake::server_hello::ServerHello;

    type Suite = Aes128GcmSha256;
    type Cipher = <Suite as TlsCipherSuite>::Cipher;

    /// The client's state after a `ServerHello` from a peer that chose its own key share, so the
    /// peer knows the handshake secret.
    fn after_server_hello() -> (Handshake<Suite>, KeySchedule<Suite>) {
        let mut key_schedule = KeySchedule::new();
        key_schedule.initialize_early_secret(None).unwrap();
        key_schedule.initialize_handshake_secret(&[7; 32]).unwrap();
        (Handshake::new(), key_schedule)
    }

    /// The bytes of a handshake message: its type, its length, then `body`.
    fn handshake_message(handshake_type: HandshakeType, body: &[u8]) -> std::vec::Vec<u8> {
        let mut message = std::vec![handshake_type as u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(body);
        message
    }

    fn finished(key_schedule: &mut KeySchedule<Suite>) -> std::vec::Vec<u8> {
        let finished = key_schedule.read_state().server_finished().unwrap();
        assert!(
            key_schedule
                .read_state()
                .verify_server_finished(&finished)
                .unwrap()
        );
        handshake_message(HandshakeType::Finished, finished.verify.as_ref())
    }

    /// A `Certificate` with no request context and one made-up certificate entry.
    fn certificate() -> std::vec::Vec<u8> {
        handshake_message(
            HandshakeType::Certificate,
            &[0, 0, 0, 7, 0, 0, 2, 0x30, 0x00, 0, 0],
        )
    }

    /// A `Certificate` with no request context and an empty `certificate_list`.
    fn empty_certificate() -> std::vec::Vec<u8> {
        handshake_message(HandshakeType::Certificate, &[0, 0, 0, 0])
    }

    /// A `CertificateRequest` with no request context and no extensions.
    fn certificate_request() -> std::vec::Vec<u8> {
        handshake_message(HandshakeType::CertificateRequest, &[0, 0, 0])
    }

    /// A `CertificateVerify` with a made-up `ecdsa_secp256r1_sha256` signature.
    fn certificate_verify() -> std::vec::Vec<u8> {
        let mut body = std::vec![0x04, 0x03, 0, 64];
        body.extend_from_slice(&[1; 64]);
        handshake_message(HandshakeType::CertificateVerify, &body)
    }

    /// Seals `message` in a record with the server's handshake traffic key, as the server does,
    /// and passes the record to `process_server_verify` with `verifier`.
    fn verify_with<Verifier: TlsVerifier<Suite>>(
        handshake: &mut Handshake<Suite>,
        key_schedule: &mut KeySchedule<Suite>,
        verifier: &mut Verifier,
        message: &[u8],
    ) -> Result<State, TlsError> {
        let mut plaintext = message.to_vec();
        plaintext.push(ContentType::Handshake as u8);
        let mut bytes = sealed_record_bytes(key_schedule.read_state(), &plaintext)?;
        let record = parse_record(key_schedule.read_state(), &mut bytes)?;
        process_server_verify(handshake, key_schedule, verifier, record)
    }

    /// `verify_with` with `InsecureNoVerify`, which accepts any certificate and any signature,
    /// so the tests that use it check only the order of the messages.
    fn verify(
        handshake: &mut Handshake<Suite>,
        key_schedule: &mut KeySchedule<Suite>,
        message: &[u8],
    ) -> Result<State, TlsError> {
        verify_with(handshake, key_schedule, &mut InsecureNoVerify, message)
    }

    #[test]
    fn finished_without_a_certificate_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    fn certificate_then_certificate_verify_then_finished_is_accepted() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        for message in [certificate(), certificate_verify()] {
            let result = verify(&mut handshake, &mut key_schedule, &message);
            assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        }
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(matches!(result, Ok(State::ClientFinished)), "{result:?}");
    }

    #[test]
    fn a_certificate_after_a_selected_psk_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Psk;
        let result = verify(&mut handshake, &mut key_schedule, &certificate());
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    fn finished_after_a_verified_signature_is_accepted() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Signed;
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(matches!(result, Ok(State::ClientFinished)), "{result:?}");
    }

    #[test]
    fn finished_after_a_selected_psk_is_accepted() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Psk;
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(matches!(result, Ok(State::ClientFinished)), "{result:?}");
    }

    #[test]
    fn finished_after_a_certificate_without_its_signature_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Certificate;
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    fn certificate_verify_after_a_certificate_authenticates_the_server() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Certificate;
        let result = verify(&mut handshake, &mut key_schedule, &certificate_verify());
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        assert_eq!(handshake.server_auth, ServerAuth::Signed);
    }

    /// A `ServerHello` with a P-256 key share from a fresh key, and with a `pre_shared_key`
    /// extension that selects the identity `psk` when it is set.
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn server_hello(psk: Option<u16>) -> std::vec::Vec<u8> {
        let key = SecretKey::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .to_sec1();
        let mut extensions = std::vec::Vec::new();
        extensions.extend_from_slice(&[0x00, 0x33]);
        extensions.extend_from_slice(&(4 + key.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x17]);
        extensions.extend_from_slice(&(key.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&key);
        if let Some(identity) = psk {
            extensions.extend_from_slice(&[0x00, 0x29, 0x00, 0x02]);
            extensions.extend_from_slice(&identity.to_be_bytes());
        }
        let mut hello = std::vec![0x03, 0x03];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        hello
    }

    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn process_hello(handshake: &mut Handshake<Suite>, bytes: &[u8]) -> Result<State, TlsError> {
        process_hello_offering(handshake, bytes, &[NamedGroup::Secp256r1])
    }

    /// Processes the `ServerHello` `bytes` after a `ClientHello` that offered `offered_groups`.
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn process_hello_offering(
        handshake: &mut Handshake<Suite>,
        bytes: &[u8],
        offered_groups: &[NamedGroup],
    ) -> Result<State, TlsError> {
        handshake.secret = Some(SecretKey::generate().unwrap());
        let hello = ServerHello::parse(&mut ParseBuffer::new(bytes)).unwrap();
        let mut key_schedule = KeySchedule::new();
        key_schedule.initialize_early_secret(None).unwrap();
        process_server_hello(
            handshake,
            &mut key_schedule,
            ServerRecord::Handshake(ServerHandshake::ServerHello(hello)),
            offered_groups,
            #[cfg(feature = "mlkem-external")]
            None,
        )
    }

    /// RFC 8446, section 4.2.8: the server's share must be for a group the client offered. A
    /// P-256 share after a `ClientHello` that offered only the hybrid group is refused, although
    /// the client could compute its secret.
    #[test]
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn a_key_share_for_a_group_not_offered_is_refused() {
        let mut handshake = Handshake::new();
        let result = process_hello_offering(
            &mut handshake,
            &server_hello(None),
            &[NamedGroup::SecP256r1MLKEM768],
        );
        assert!(
            matches!(result, Err(TlsError::InvalidKeyShare)),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn a_selected_psk_that_was_not_offered_is_refused() {
        let mut handshake = Handshake::new();
        let result = process_hello(&mut handshake, &server_hello(Some(0)));
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn a_selected_psk_identity_past_the_offered_ones_is_refused() {
        let mut handshake = Handshake::new();
        handshake.psk_identities = 1;
        let result = process_hello(&mut handshake, &server_hello(Some(1)));
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn a_selected_psk_that_was_offered_authenticates_the_server() {
        let mut handshake = Handshake::new();
        handshake.psk_identities = 2;
        let result = process_hello(&mut handshake, &server_hello(Some(1)));
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        assert_eq!(handshake.server_auth, ServerAuth::Psk);
    }

    #[test]
    #[cfg(not(any(feature = "x25519", feature = "mlkem")))]
    fn a_hello_without_a_psk_leaves_the_server_unauthenticated() {
        let mut handshake = Handshake::new();
        handshake.psk_identities = 1;
        let result = process_hello(&mut handshake, &server_hello(None));
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        assert_eq!(handshake.server_auth, ServerAuth::None);
    }

    #[test]
    fn certificate_verify_without_a_certificate_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let result = verify(&mut handshake, &mut key_schedule, &certificate_verify());
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    fn a_certificate_request_before_the_certificate_asks_for_a_client_certificate() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        for message in [certificate_request(), certificate(), certificate_verify()] {
            let result = verify(&mut handshake, &mut key_schedule, &message);
            assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        }
        let message = finished(&mut key_schedule);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(matches!(result, Ok(State::ClientCert)), "{result:?}");
    }

    /// RFC 8446, Section 4.3.2: a server that authenticates with a pre-shared key must not send
    /// a `CertificateRequest`.
    #[test]
    fn a_certificate_request_after_a_selected_psk_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.server_auth = ServerAuth::Psk;
        let result = verify(&mut handshake, &mut key_schedule, &certificate_request());
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
        assert!(handshake.certificate_request.is_none());
    }

    /// RFC 8446, Section 4.3.2: a `CertificateRequest` comes before the server's `Certificate`.
    #[test]
    fn a_certificate_request_after_the_certificate_is_refused() {
        for messages in [
            std::vec![certificate()],
            std::vec![certificate(), certificate_verify()],
        ] {
            let (mut handshake, mut key_schedule) = after_server_hello();
            for message in messages {
                let result = verify(&mut handshake, &mut key_schedule, &message);
                assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
            }
            let result = verify(&mut handshake, &mut key_schedule, &certificate_request());
            assert!(
                matches!(result, Err(TlsError::InvalidHandshake)),
                "{result:?}"
            );
            assert!(handshake.certificate_request.is_none());
        }
    }

    /// RFC 8446, Section 4.3.2: the server sends at most one `CertificateRequest`, right after
    /// `EncryptedExtensions`, so a second one is refused.
    #[test]
    fn a_second_certificate_request_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let result = verify(&mut handshake, &mut key_schedule, &certificate_request());
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        let result = verify(&mut handshake, &mut key_schedule, &certificate_request());
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
        assert!(handshake.certificate_request.is_some());
    }

    /// RFC 8446, Section 4.4.2.4: an empty `certificate_list` is refused with `decode_error`,
    /// even by a verifier that accepts any certificate.
    #[test]
    fn an_empty_certificate_list_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let result = verify(&mut handshake, &mut key_schedule, &empty_certificate());
        assert!(
            matches!(
                result,
                Err(TlsError::AbortHandshake(
                    AlertLevel::Fatal,
                    AlertDescription::DecodeError
                ))
            ),
            "{result:?}"
        );
        assert_eq!(handshake.server_auth, ServerAuth::None);
    }

    /// `EncryptedExtensions` holding `extensions`, each given as type and body.
    fn encrypted_extensions(extensions: &[(u16, &[u8])]) -> std::vec::Vec<u8> {
        let mut list = std::vec::Vec::new();
        for (extension_type, body) in extensions {
            list.extend_from_slice(&extension_type.to_be_bytes());
            list.extend_from_slice(&(body.len() as u16).to_be_bytes());
            list.extend_from_slice(body);
        }
        let mut message = (list.len() as u16).to_be_bytes().to_vec();
        message.extend_from_slice(&list);
        handshake_message(HandshakeType::EncryptedExtensions, &message)
    }

    #[test]
    fn encrypted_extensions_without_extensions_are_accepted() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let result = verify(
            &mut handshake,
            &mut key_schedule,
            &encrypted_extensions(&[]),
        );
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
    }

    /// RFC 8446, Section 4.2: an extension response the client did not ask for aborts the
    /// handshake. Without `alpn` the client offers no ALPN, so one in `EncryptedExtensions`, here
    /// selecting `h2`, is refused with unsupported_extension.
    #[test]
    #[cfg(not(feature = "alpn"))]
    fn an_unsolicited_alpn_aborts_the_handshake() {
        let alpn = crate::extensions::ExtensionType::ApplicationLayerProtocolNegotiation as u16;
        let (mut handshake, mut key_schedule) = after_server_hello();
        let message = encrypted_extensions(&[(alpn, &[0, 3, 2, b'h', b'2'])]);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(
            matches!(
                result,
                Err(TlsError::AbortHandshake(
                    AlertLevel::Fatal,
                    AlertDescription::UnsupportedExtension
                ))
            ),
            "{result:?}"
        );
    }

    /// RFC 8446, Section 4.2, with RFC 6066, Section 3: a `server_name` acknowledgement when the
    /// client sent no `server_name` is unsolicited and aborts with `unsupported_extension`.
    #[test]
    fn an_unsolicited_server_name_aborts_the_handshake() {
        let server_name = crate::extensions::ExtensionType::ServerName as u16;
        let (mut handshake, mut key_schedule) = after_server_hello();
        let message = encrypted_extensions(&[(server_name, &[])]);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(
            matches!(
                result,
                Err(TlsError::AbortHandshake(
                    AlertLevel::Fatal,
                    AlertDescription::UnsupportedExtension
                ))
            ),
            "{result:?}"
        );
    }

    /// The `server_name` acknowledgement is accepted when the client sent `server_name`.
    #[test]
    fn a_requested_server_name_acknowledgement_is_accepted() {
        let server_name = crate::extensions::ExtensionType::ServerName as u16;
        let (mut handshake, mut key_schedule) = after_server_hello();
        handshake.offered_server_name = true;
        let message = encrypted_extensions(&[(server_name, &[])]);
        let result = verify(&mut handshake, &mut key_schedule, &message);
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
    }

    /// A verifier that must not be consulted.
    struct UnreachableVerifier;

    impl TlsVerifier<Suite> for UnreachableVerifier {
        fn set_hostname_verification(&mut self, _hostname: &str) -> Result<(), TlsError> {
            unreachable!("the verifier was consulted")
        }

        fn verify_certificate(
            &mut self,
            _transcript: &<Suite as TlsCipherSuite>::Hash,
            _cert: CertificateRef,
        ) -> Result<(), TlsError> {
            unreachable!("the verifier was consulted")
        }

        fn verify_signature(
            &mut self,
            _verify: crate::config::CertificateVerifyRef,
        ) -> Result<(), TlsError> {
            unreachable!("the verifier was consulted")
        }
    }

    /// The empty `certificate_list` is refused before the verifier sees it.
    #[test]
    fn an_empty_certificate_list_is_refused_before_the_verifier() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let result = verify_with(
            &mut handshake,
            &mut key_schedule,
            &mut UnreachableVerifier,
            &empty_certificate(),
        );
        assert!(
            matches!(
                result,
                Err(TlsError::AbortHandshake(
                    AlertLevel::Fatal,
                    AlertDescription::DecodeError
                ))
            ),
            "{result:?}"
        );
        assert_eq!(handshake.server_auth, ServerAuth::None);
    }

    /// The bytes of a record: its header, then `fragment`.
    fn record_bytes(content_type: ContentType, fragment: &[u8]) -> std::vec::Vec<u8> {
        let mut bytes = std::vec![content_type as u8, 0x03, 0x03];
        bytes.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        bytes.extend_from_slice(fragment);
        bytes
    }

    /// The bytes of a protected record that holds `plaintext` (the content, its content type,
    /// then any zero padding), sealed with the server's handshake traffic key, as a peer that
    /// knows the handshake secret can.
    fn sealed_record_bytes(
        read: &mut ReadKeySchedule<Suite>,
        plaintext: &[u8],
    ) -> Result<std::vec::Vec<u8>, TlsError> {
        let mut bytes = record_bytes(ContentType::ApplicationData, plaintext);
        let len = ((plaintext.len() + TAG_LEN) as u16).to_be_bytes();
        bytes[3..5].copy_from_slice(&len);
        let (header, data) = bytes.split_at_mut(crate::record::RecordHeader::LEN);
        let crypto = <Cipher as TlsAead>::new(read.get_key()?);
        let tag = TlsAead::encrypt(&crypto, &read.get_nonce()?, header, data)?;
        bytes.extend_from_slice(&tag);
        Ok(bytes)
    }

    /// Parses the record in `bytes`, as the record reader does.
    fn parse_record<'a>(
        read: &mut ReadKeySchedule<Suite>,
        bytes: &'a mut [u8],
    ) -> Result<ServerRecord<'a, Suite>, TlsError> {
        let (header, data) = bytes.split_at_mut(crate::record::RecordHeader::LEN);
        let header = crate::record::RecordHeader::decode(
            (&*header).try_into().map_err(|_| TlsError::InvalidRecord)?,
        )?;
        ServerRecord::decode(header, data, read.transcript_hash())
    }

    /// Seals `plaintext` (the content, its content type, then any zero padding) with the server's
    /// handshake traffic key, as a peer that knows the handshake secret can, and decrypts it.
    /// Returns the content type and the content of each record that `decrypt_record` passes on.
    fn open_sealed(
        plaintext: &[u8],
    ) -> Result<std::vec::Vec<(ContentType, std::vec::Vec<u8>)>, TlsError> {
        let (_, mut key_schedule) = after_server_hello();
        let read = key_schedule.read_state();
        let mut bytes = sealed_record_bytes(read, plaintext)?;
        let record = parse_record(read, &mut bytes)?;
        let mut records = std::vec::Vec::new();
        decrypt_record(read, record, |_, record| {
            let content = match &record {
                ServerRecord::ApplicationData(app_data) => app_data.data.as_slice().to_vec(),
                _ => std::vec::Vec::new(),
            };
            records.push((record.content_type(), content));
            Ok(())
        })?;
        Ok(records)
    }

    #[test]
    fn a_padded_record_is_opened() {
        let records = open_sealed(&[b'h', b'i', ContentType::ApplicationData as u8, 0, 0]);
        assert!(
            matches!(
                records.as_deref(),
                Ok([(ContentType::ApplicationData, content)]) if content == b"hi"
            ),
            "{records:?}"
        );
    }

    #[test]
    fn a_record_with_only_a_tag_is_refused() {
        let records = open_sealed(&[]);
        assert!(
            matches!(records, Err(TlsError::InvalidRecord)),
            "{records:?}"
        );
    }

    #[test]
    fn a_record_with_only_padding_is_refused() {
        let records = open_sealed(&[0; 8]);
        assert!(
            matches!(records, Err(TlsError::InvalidRecord)),
            "{records:?}"
        );
    }

    const CLOSE_NOTIFY: [u8; 2] = [
        AlertLevel::Warning as u8,
        AlertDescription::CloseNotify as u8,
    ];

    /// Reads one record with `content_type` and `content` the way a connection reads application
    /// data, and returns the result and whether the connection is still open. The record is
    /// sealed with the read key when `protected` is set, and sent in the clear otherwise. Which
    /// traffic key is installed does not matter to `decrypt_record` or the handler.
    fn read_application_data(
        protected: bool,
        content_type: ContentType,
        content: &[u8],
    ) -> (Result<(), TlsError>, bool) {
        let (_, mut key_schedule) = after_server_hello();
        let read = key_schedule.read_state();
        let mut bytes = if protected {
            let mut plaintext = content.to_vec();
            plaintext.push(content_type as u8);
            sealed_record_bytes(read, &plaintext).unwrap()
        } else {
            record_bytes(content_type, content)
        };
        let source_buffer = bytes.as_ptr_range();
        let record = parse_record(read, &mut bytes).unwrap();
        let mut buffer_info = DecryptedBufferInfo::default();
        let mut is_open = true;
        let mut handler = DecryptedReadHandler {
            source_buffer,
            buffer_info: &mut buffer_info,
            is_open: &mut is_open,
        };
        let result = decrypt_record(read, record, |_, record| handler.handle(record));
        (result, is_open)
    }

    #[test]
    fn a_protected_close_notify_closes_the_connection() {
        let (result, is_open) = read_application_data(true, ContentType::Alert, &CLOSE_NOTIFY);
        assert!(
            matches!(result, Err(TlsError::ConnectionClosed)),
            "{result:?}"
        );
        assert!(!is_open);
    }

    #[test]
    fn a_plaintext_close_notify_is_refused_and_leaves_the_connection_open() {
        let (result, is_open) = read_application_data(false, ContentType::Alert, &CLOSE_NOTIFY);
        assert!(matches!(result, Err(TlsError::InvalidRecord)), "{result:?}");
        assert!(is_open);
    }

    #[test]
    fn a_plaintext_handshake_message_after_the_handshake_is_refused() {
        let (result, is_open) =
            read_application_data(false, ContentType::Handshake, &certificate());
        assert!(matches!(result, Err(TlsError::InvalidRecord)), "{result:?}");
        assert!(is_open);
    }

    #[test]
    fn a_protected_certificate_after_the_handshake_is_refused() {
        let (result, _) = read_application_data(true, ContentType::Handshake, &certificate());
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }

    #[test]
    fn a_plaintext_certificate_during_the_handshake_is_refused() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let mut bytes = record_bytes(ContentType::Handshake, &certificate());
        let record = parse_record(key_schedule.read_state(), &mut bytes).unwrap();
        let result = process_server_verify(
            &mut handshake,
            &mut key_schedule,
            &mut InsecureNoVerify,
            record,
        );
        assert!(matches!(result, Err(TlsError::InvalidRecord)), "{result:?}");
        assert_eq!(handshake.server_auth, ServerAuth::None);
    }

    #[test]
    fn a_plaintext_change_cipher_spec_during_the_handshake_is_dropped() {
        let (mut handshake, mut key_schedule) = after_server_hello();
        let mut bytes = record_bytes(ContentType::ChangeCipherSpec, &[1]);
        let record = parse_record(key_schedule.read_state(), &mut bytes).unwrap();
        let result = process_server_verify(
            &mut handshake,
            &mut key_schedule,
            &mut InsecureNoVerify,
            record,
        );
        assert!(matches!(result, Ok(State::ServerVerify)), "{result:?}");
        assert_eq!(handshake.server_auth, ServerAuth::None);
    }

    /// Runs `client_cert_verify` with `private_key` in the state of `after_server_hello`, so every
    /// call signs the same transcript, and opens the record it writes with the client's
    /// handshake traffic key, as the server does. Returns the result, the transcript hash and
    /// the record's plaintext (the message, then its content type).
    fn certificate_verify_record(
        private_key: Option<&PrivateKey>,
    ) -> (
        Result<State, TlsError>,
        std::vec::Vec<u8>,
        std::vec::Vec<u8>,
    ) {
        let (_, mut key_schedule) = after_server_hello();
        let transcript_hash = key_schedule
            .transcript_hash()
            .clone()
            .finalize()
            .as_ref()
            .to_vec();
        let mut buf = [0; 4096];
        let mut buffer = WriteBuffer::new(&mut buf);
        let (result, record) =
            client_cert_verify(&mut key_schedule, private_key, &mut buffer).unwrap();
        let mut record = record.to_vec();

        // The server's view of the client's handshake traffic key, before any record.
        let (_, mut server) = after_server_hello();
        let write = server.write_state();
        let (header, data) = record.split_at_mut(crate::record::RecordHeader::LEN);
        let (plaintext, tag) = data.split_at_mut(data.len() - TAG_LEN);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().unwrap();
        let crypto = <Cipher as TlsAead>::new(write.get_key().unwrap());
        TlsAead::decrypt(&crypto, &write.get_nonce().unwrap(), header, plaintext, tag).unwrap();
        (result, transcript_hash, plaintext.to_vec())
    }

    /// The SEC1 DER of the P-256 client key of the integration tests.
    #[cfg(feature = "p256-key")]
    fn client_key_der() -> std::vec::Vec<u8> {
        pem_parser::pem_to_der(include_str!("../tests/data/client-key.pem"))
    }

    /// The signature in the plaintext of a client `CertificateVerify` record, after checking its
    /// framing and its `ecdsa_secp256r1_sha256` scheme.
    #[cfg(feature = "p256-key")]
    fn certificate_verify_signature(plaintext: &[u8]) -> &[u8] {
        let (content_type, message) = plaintext.split_last().unwrap();
        assert_eq!(*content_type, ContentType::Handshake as u8);
        assert_eq!(message[0], HandshakeType::CertificateVerify as u8);
        assert_eq!(
            u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize,
            message.len() - 4
        );
        assert_eq!(
            u16::from_be_bytes([message[4], message[5]]),
            crate::SignatureScheme::EcdsaSecp256r1Sha256.as_u16()
        );
        let signature = &message[8..];
        assert_eq!(
            usize::from(u16::from_be_bytes([message[6], message[7]])),
            signature.len()
        );
        signature
    }

    /// Checks `signature` over the `CertificateVerify` content of `transcript_hash` with the
    /// public key of the client key, as the server does (RFC 8446 section 4.4.3).
    #[cfg(feature = "p256-key")]
    fn verify_client_signature(transcript_hash: &[u8], signature: &[u8]) {
        let der = client_key_der();
        let scalar: &[u8; 32] = crate::crypto::sec1_private_key(&der)
            .unwrap()
            .try_into()
            .unwrap();
        let key = embassy_crypto::p256::SigningKey::from_bytes(scalar)
            .unwrap()
            .verifying_key()
            .unwrap();
        let (r, s) = crate::crypto::ecdsa_signature_from_der::<32>(signature).unwrap();
        let signature = embassy_crypto::p256::Signature::from_scalars(&r, &s).unwrap();
        let content =
            certificate_verify_message(b"TLS 1.3, client CertificateVerify\x00", transcript_hash)
                .unwrap();
        let digest = <embassy_crypto::Sha256 as TlsHash>::digest(&content);
        key.verify_prehash(&digest, &signature).unwrap();
    }

    /// The client signs one transcript twice with its P-256 key, and both signatures verify over
    /// the section 4.4.3 content. They differ: the registered `P256Ecdsa` driver draws a fresh
    /// nonce for each signature, so a signer that repeats the nonce derivation for a repeated
    /// transcript would show up here.
    #[test]
    #[cfg(feature = "p256-key")]
    fn the_client_signs_one_transcript_with_fresh_nonces() {
        let key = PrivateKey::from_sec1_der(&client_key_der()).unwrap();
        let (first, first_hash, first_record) = certificate_verify_record(Some(&key));
        let (second, second_hash, second_record) = certificate_verify_record(Some(&key));
        assert!(matches!(first, Ok(State::ClientFinished)), "{first:?}");
        assert!(matches!(second, Ok(State::ClientFinished)), "{second:?}");
        assert_eq!(first_hash, second_hash);

        let first_signature = certificate_verify_signature(&first_record);
        let second_signature = certificate_verify_signature(&second_record);
        assert_ne!(first_signature, second_signature);
        verify_client_signature(&first_hash, first_signature);
        verify_client_signature(&second_hash, second_signature);
    }

    /// An external ML-DSA signer: signatures of the scheme and length it is given, each byte the
    /// length's low byte.
    #[cfg(any(feature = "mldsa44-external", feature = "mldsa65-external"))]
    struct MlDsaSigner(crate::SignatureScheme, usize);

    #[cfg(any(feature = "mldsa44-external", feature = "mldsa65-external"))]
    impl crate::config::SigningKey for MlDsaSigner {
        fn signature_scheme(&self) -> crate::SignatureScheme {
            self.0
        }

        fn sign(
            &self,
            _message: &[u8],
            out: &mut [u8],
        ) -> Result<usize, crate::config::SigningError> {
            let signature = out
                .get_mut(..self.1)
                .ok_or(crate::config::SigningError::BufferTooSmall)?;
            signature.fill(self.1 as u8);
            Ok(signature.len())
        }
    }

    /// The client's `CertificateVerify` carries an external key's ML-DSA-44 signature whole,
    /// under `mldsa44`.
    #[test]
    #[cfg(feature = "mldsa44-external")]
    fn an_ml_dsa_44_signature_goes_out_whole() {
        static SIGNER: MlDsaSigner = MlDsaSigner(crate::SignatureScheme::MlDsa44, 2420);
        assert_ml_dsa_signature_goes_out_whole(&SIGNER);
    }

    /// The client's `CertificateVerify` carries an external key's ML-DSA-65 signature whole,
    /// under `mldsa65`.
    #[test]
    #[cfg(feature = "mldsa65-external")]
    fn an_ml_dsa_65_signature_goes_out_whole() {
        static SIGNER: MlDsaSigner = MlDsaSigner(crate::SignatureScheme::MlDsa65, 3309);
        assert_ml_dsa_signature_goes_out_whole(&SIGNER);
    }

    /// The external signer's signature goes out whole in the client's `CertificateVerify`,
    /// under its scheme.
    #[cfg(any(feature = "mldsa44-external", feature = "mldsa65-external"))]
    fn assert_ml_dsa_signature_goes_out_whole(signer: &'static MlDsaSigner) {
        let MlDsaSigner(scheme, len) = *signer;
        let key = PrivateKey::External(signer);
        let (result, _, plaintext) = certificate_verify_record(Some(&key));
        assert!(matches!(result, Ok(State::ClientFinished)), "{result:?}");
        let (content_type, message) = plaintext.split_last().unwrap();
        assert_eq!(*content_type, ContentType::Handshake as u8);
        assert_eq!(message[0], HandshakeType::CertificateVerify as u8);
        assert_eq!(
            u16::from_be_bytes([message[4], message[5]]),
            scheme.as_u16()
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([message[6], message[7]])),
            len
        );
        assert!(message[8..].iter().all(|&byte| byte == len as u8));
        assert_eq!(message[8..].len(), len);
    }

    /// An external signer that fails, like a secure element that refuses to sign.
    struct FailingSigner;

    impl crate::config::SigningKey for FailingSigner {
        fn signature_scheme(&self) -> crate::SignatureScheme {
            crate::SignatureScheme::EcdsaSecp256r1Sha256
        }

        fn sign(
            &self,
            _message: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, crate::config::SigningError> {
            Err(crate::config::SigningError::Failed { code: 1 })
        }
    }

    /// An external signer whose signature does not fit the `CertificateVerify`.
    struct OversizedSigner;

    impl crate::config::SigningKey for OversizedSigner {
        fn signature_scheme(&self) -> crate::SignatureScheme {
            crate::SignatureScheme::EcdsaSecp256r1Sha256
        }

        fn sign(
            &self,
            _message: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, crate::config::SigningError> {
            Err(crate::config::SigningError::BufferTooSmall)
        }
    }

    /// An external signer that claims more bytes than the space it was given.
    struct OverclaimingSigner;

    impl crate::config::SigningKey for OverclaimingSigner {
        fn signature_scheme(&self) -> crate::SignatureScheme {
            crate::SignatureScheme::EcdsaSecp256r1Sha256
        }

        fn sign(
            &self,
            _message: &[u8],
            out: &mut [u8],
        ) -> Result<usize, crate::config::SigningError> {
            Ok(out.len() + 1)
        }
    }

    #[test]
    fn a_signer_that_claims_more_than_it_was_given_fails_the_handshake() {
        let key = PrivateKey::External(&OverclaimingSigner);
        let (result, _, plaintext) = certificate_verify_record(Some(&key));
        assert!(matches!(result, Err(TlsError::EncodeError)), "{result:?}");
        assert_eq!(plaintext.last(), Some(&(ContentType::Alert as u8)));
    }

    /// A failed signature leaves the transcript as it was: the alert's record is the only one
    /// written, and the transcript hash is the one before the `CertificateVerify`.
    #[test]
    fn a_failed_signature_leaves_the_transcript() {
        let (_, mut key_schedule) = after_server_hello();
        let before = key_schedule.transcript_hash().clone().finalize();
        let key = PrivateKey::External(&FailingSigner);
        let mut buf = [0; 4096];
        let mut buffer = WriteBuffer::new(&mut buf);
        let (result, record) =
            client_cert_verify(&mut key_schedule, Some(&key), &mut buffer).unwrap();
        assert!(result.is_err());
        // Header, alert (2 bytes), content type, tag.
        assert_eq!(
            record.len(),
            crate::record::RecordHeader::LEN + 2 + 1 + TAG_LEN
        );
        assert_eq!(key_schedule.transcript_hash().clone().finalize(), before);
    }

    #[test]
    fn a_failing_signer_fails_the_handshake_without_panicking() {
        let key = PrivateKey::External(&FailingSigner);
        let (result, _, plaintext) = certificate_verify_record(Some(&key));
        assert!(matches!(result, Err(TlsError::CryptoError)), "{result:?}");
        assert_eq!(plaintext.last(), Some(&(ContentType::Alert as u8)));
    }

    #[test]
    fn a_signature_that_does_not_fit_fails_the_handshake_without_panicking() {
        let key = PrivateKey::External(&OversizedSigner);
        let (result, _, plaintext) = certificate_verify_record(Some(&key));
        assert!(matches!(result, Err(TlsError::EncodeError)), "{result:?}");
        assert_eq!(plaintext.last(), Some(&(ContentType::Alert as u8)));
    }

    #[test]
    fn a_missing_private_key_fails_the_handshake_with_an_alert() {
        let (result, _, plaintext) = certificate_verify_record(None);
        assert!(
            matches!(result, Err(TlsError::InvalidPrivateKey)),
            "{result:?}"
        );
        assert_eq!(plaintext.last(), Some(&(ContentType::Alert as u8)));
    }
}
