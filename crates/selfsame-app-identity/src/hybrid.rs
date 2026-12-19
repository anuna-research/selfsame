//! Device proofs for the hybrid transport. The caller authenticates both
//! public keys at registration and persists the PQ key digest per device.
use ml_dsa::{Keypair, MlDsa87, Signer, Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const DOMAIN: &[u8] = b"selfsame/hybrid/v1\0";
const PK: usize = 2592;
const END: usize = PK + 4627;

/// Sign the exact application envelope using the installation seed.
pub fn sign(root: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut seed = ml_dsa::Seed::default();
    hkdf::Hkdf::<Sha256>::new(None, root)
        .expand(b"selfsame/device-ml-dsa-87/v1", &mut seed)
        .expect("32-byte HKDF output");
    let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed);
    seed.zeroize();
    let ed = ed25519_dalek::SigningKey::from_bytes(root);
    let mut proof = key.verifying_key().encode().to_vec();
    let input = [DOMAIN, ed.verifying_key().as_bytes(), &proof, message].concat();
    proof.extend_from_slice(&key.sign(&input).encode());
    proof.extend_from_slice(&ed25519_dalek::Signer::sign(&ed, &input).to_bytes());
    proof
}

/// Verify both signatures and the SHA-256 digest registered for this device.
pub fn verify(device: &[u8; 32], pin: &[u8; 32], message: &[u8], proof: &[u8]) -> bool {
    if proof.len() != END + 64 || Sha256::digest(&proof[..PK])[..] != pin[..] {
        return false;
    }
    let input = [DOMAIN, device, &proof[..PK], message].concat();
    let Ok(ed) = ed25519_dalek::VerifyingKey::from_bytes(device) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&proof[END..]) else {
        return false;
    };
    if ed.verify_strict(&input, &sig).is_err() {
        return false;
    }
    let Ok(key) = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&proof[..PK]) else {
        return false;
    };
    let Ok(sig) = ml_dsa::Signature::<MlDsa87>::try_from(&proof[PK..END]) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa87>::decode(&key)
        .verify(&input, &sig)
        .is_ok()
}

#[test]
fn requires_both_and_pin() {
    let device = ed25519_dalek::SigningKey::from_bytes(&[7; 32])
        .verifying_key()
        .to_bytes();
    let mut proof = sign(&[7; 32], b"test");
    let pin = Sha256::digest(&proof[..PK]).into();
    assert!(verify(&device, &pin, b"test", &proof));
    assert!(!verify(&device, &[0; 32], b"test", &proof));
    assert!(!verify(&device, &pin, b"test", &proof[END..]));
    for i in [PK, END] {
        proof[i] ^= 1;
        assert!(!verify(&device, &pin, b"test", &proof));
        proof[i] ^= 1;
    }
}

#[test]
fn verifies_sdk_proof() {
    // SDK signHybrid with root [7; 32], prefixed by its Ed25519 selector.
    let (device, proof) = include_bytes!("../tests/fixtures/sdk-hybrid.bin").split_at(32);
    let local = sign(&[7; 32], b"test");
    let pin = Sha256::digest(&local[..PK]).into();
    assert!(verify(device.try_into().unwrap(), &pin, b"test", proof));
    assert!(!verify(device.try_into().unwrap(), &pin, b"other", proof));
}
