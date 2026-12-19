//! Share DID-CRDT’s ML-DSA-87 provider and key type across identity boundaries.
pub use did_crdt::mldsa::{from_seed, public, sign, verify, PublicKey, Signature, SigningKey};
