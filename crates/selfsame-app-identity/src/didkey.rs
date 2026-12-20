//! did:key with the draft mldsa-87-pub multicodec (0x1212).
use crate::codec::{self, CodecError};

const MULTIBASE_BASE58BTC: char = 'z';
const MULTICODEC_MLDSA87_PUB: [u8; 2] = [0x92, 0x24];

/// Why a `did:key` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DidKeyError {
    /// The identifier does not begin `did:key:z`.
    #[error("not a base58btc did:key")]
    NotDidKey,
    /// The base58 body is not canonical or uses characters outside the alphabet.
    #[error("did:key body is not canonical base58btc")]
    BadEncoding,
    /// Another multicodec.
    #[error("expected mldsa-87-pub")]
    WrongCodec,
    /// Incorrect key length.
    #[error("invalid ML-DSA-87 public key length")]
    BadKeyLength,
    /// Key does not match the device DID.
    #[error("device key mismatch")]
    KeyMismatch,
}

/// Encode an ML-DSA-87 public key as a `did:key` identifier.
pub fn encode(public_key: &[u8; 2592]) -> String {
    let mut body = Vec::with_capacity(2594);
    body.extend_from_slice(&MULTICODEC_MLDSA87_PUB);
    body.extend_from_slice(public_key);
    format!("did:key:{MULTIBASE_BASE58BTC}{}", codec::base58btc(&body))
}

/// Recover the ML-DSA-87 public key a `did:key` encodes.
pub fn decode(did: &str) -> Result<[u8; 2592], DidKeyError> {
    let body = did
        .strip_prefix("did:key:")
        .and_then(|rest| rest.strip_prefix(MULTIBASE_BASE58BTC))
        .ok_or(DidKeyError::NotDidKey)?;
    if body.len() > 3543 {
        return Err(DidKeyError::BadKeyLength);
    }
    let octets = codec::decode_base58btc(body).map_err(|e| match e {
        CodecError::BadAlphabet => DidKeyError::BadEncoding,
        _ => DidKeyError::BadEncoding,
    })?;
    if octets.len() < 2 || octets[..2] != MULTICODEC_MLDSA87_PUB {
        return Err(DidKeyError::WrongCodec);
    }
    if octets.len() != 2594 {
        return Err(DidKeyError::BadKeyLength);
    }
    let mut key = [0u8; 2592];
    key.copy_from_slice(&octets[2..]);
    Ok(key)
}

/// `CON-205`'s cross-field equality: the `cnf.jwk` key equals the key the device
/// DID encodes.
pub fn matches_jwk(device_did: &str, jwk_public_key: &[u8; 2592]) -> Result<(), DidKeyError> {
    let encoded = decode(device_did)?;
    if &encoded == jwk_public_key {
        Ok(())
    } else {
        Err(DidKeyError::KeyMismatch)
    }
}

#[test]
fn exact_device_identifier() {
    let key = selfsame_core::mldsa::public(&selfsame_core::mldsa::from_seed(&[9; 32]));
    let did = encode(&key);
    assert_eq!(decode(&did).unwrap(), key);
    assert!(matches_jwk(&did, &[0; 2592]).is_err());
    assert!(decode("did:key:z6Mk").is_err());
    assert!(decode(&did[..did.len() - 1]).is_err());
}
