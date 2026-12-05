use core::marker::PhantomData;

use crate::extensions::messages::EncryptedExtensionsExtension;

use crate::TlsError;
use crate::parse_buffer::ParseBuffer;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EncryptedExtensions<'a> {
    _todo: PhantomData<&'a ()>,
    /// The server acknowledged the client's `server_name` (RFC 6066, section 3).
    pub(crate) server_name: bool,
    /// The server selected an ALPN protocol (RFC 7301, section 3.1).
    pub(crate) alpn: bool,
}

impl<'a> EncryptedExtensions<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<EncryptedExtensions<'a>, TlsError> {
        let mut parsed = EncryptedExtensions {
            _todo: PhantomData,
            server_name: false,
            alpn: false,
        };
        for extension in EncryptedExtensionsExtension::parse_vector::<16>(buf)? {
            match extension {
                EncryptedExtensionsExtension::ServerName(_) => parsed.server_name = true,
                EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(_) => {
                    parsed.alpn = true;
                }
                _ => {}
            }
        }
        Ok(parsed)
    }
}
