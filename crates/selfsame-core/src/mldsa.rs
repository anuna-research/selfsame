//! FIPS 204 ML-DSA-87 with the empty context. Protocols supply their
//! existing canonical signing bytes. No additional framing or prehash.
use ml_dsa::{Keypair, MlDsa87, Signer, Verifier};

/// RustCrypto signing key.
pub type SigningKey = ml_dsa::SigningKey<MlDsa87>;
/// Raw FIPS 204 public key.
pub type PublicKey = [u8; 2592];
/// Detached FIPS 204 signature.
pub type Signature = [u8; 4627];

/// Expand an independently generated ML-DSA seed.
pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_seed(seed.into())
}
/// Encode a verification key for the wire.
pub fn public(key: &SigningKey) -> PublicKey {
    key.verifying_key().encode().into()
}
/// Sign the caller's original bytes.
pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
    key.sign(message).encode().into()
}
/// Reject invalid encodings or signatures.
pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(sig) = ml_dsa::Signature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa87>::decode(public.into())
        .verify(message, &sig)
        .is_ok()
}
