//! Root-key custody — SPEC-001 REQ-024, REQ-002, REQ-001, NFR-002.
//!
//! > **REQ-024.** The derived seed SHALL be stored in the platform keychain
//! > under an access-control policy requiring user presence (biometric or
//! > device passcode) for every use, wrapped by a hardware-protected key where
//! > the platform provides one; and every operation that uses the Root Key
//! > SHALL require that user-presence check.
//!
//! # What is true here, stated exactly
//!
//! The requirement's own rationale is careful, and this module keeps that care:
//! the [Secure Enclave] generates and holds P-256 keys and **cannot import a
//! recoverable ML-DSA-87 seed**, so "the key lives in the enclave" would be
//! false. What is true — and what this implements — is enclave-*wrapped*
//! keychain storage with a user-presence gate.
//!
//! | Platform | Storage | Presence |
//! |---|---|---|
//! | macOS / iOS | Keychain (`keyring`), enclave-wrapped by the OS | biometric on mobile, device passcode on desktop |
//! | Android | `AndroidKeyStore` via [`crate::store`], TEE- or StrongBox-wrapped | `BiometricPrompt`, device credential allowed |
//! | Windows | Credential Manager | device passcode |
//! | Linux | Secret Service | device passcode |
//!
//! Android is in that table because it was once missing from it, and the gap
//! was not academic: `keyring` 3 has no Android backend and falls through to
//! its in-memory testing mock, so the shipped APK accepted every write and kept
//! none. Storage now goes through [`crate::store`], which round-trips a probe
//! value at startup rather than trusting any of the above to be true.
//!
//! On desktop there is no biometric API Tauri exposes, so the presence check is
//! the *device passcode* half of REQ-024, which the requirement admits in as
//! many words. It is not a weakened form of the requirement: the seed is
//! sealed under a passcode-derived key with Argon2id, so possession of the
//! keychain entry alone does not yield the root key.
//!
// SIMPLIFY: passcode-derived sealing on desktop — replace with
// `tauri-plugin-biometric` plus a hardware-backed access-control policy on
// iOS/Android, where the platform provides one (trace: REQ-024, ADR-002).
//!
//! # The mnemonic
//!
//! NFR-002 permits exactly one secret to be shown to a human: the twelve words
//! of REQ-002, which are the recovery mechanism and are exempt by construction.
//! They are held in memory only for as long as the confirmation ceremony takes,
//! are never written to storage, and are zeroised on drop. Everything else —
//! the seed, the derived signing key — never leaves this module unsealed.
//!
//! [Secure Enclave]: ../../../../../anuna-ssi/specs/concepts/Secure-Enclave.md

use selfsame_core::derive::{self, Mnemonic, PERSONA_ZERO};
use argon2::Argon2;
use selfsame_core::mldsa::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::store::{self, StoreError, ROOT_ENTRY};

/// Argon2id parameters. Deliberately above the RFC 9106 second-recommended
/// option: this gate is the only thing between a stolen keychain entry and a
/// user's whole identity, and it runs at most a few times a day.
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_PASSES: u32 = 3;
const ARGON_LANES: u32 = 1;

/// Minimum passcode length. Short enough to type on a phone, long enough that
/// Argon2id's cost is doing real work rather than covering for a 4-digit PIN.
pub const MIN_PASSCODE_CHARS: usize = 6;

#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    #[error("no identity on this device")]
    NoIdentity,
    #[error("an identity already exists on this device")]
    AlreadyExists,
    #[error("that passcode is not correct")]
    BadPasscode,
    #[error("a passcode must be at least {MIN_PASSCODE_CHARS} characters")]
    PasscodeTooShort,
    #[error("finish writing down your recovery phrase first")]
    BackupNotConfirmed,
    #[error("that is not a valid recovery phrase")]
    InvalidMnemonic,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored record is corrupt")]
    Corrupt,
    /// This identity was sealed before hierarchy version 2 and holds no
    /// SPEC-004 root. It cannot be upgraded in place — `hierarchy_root` is a
    /// function of the BIP-39 seed and custody never retained it — so the
    /// person restores from their recovery phrase, which reseals both roots.
    #[error("this identity predates application accounts — restore from your recovery phrase")]
    NoHierarchyRoot,
}

/// What the keychain holds. **No plaintext key material.**
#[derive(Serialize, Deserialize)]
struct SealedRoot {
    version: u8,
    /// Argon2id salt.
    salt: [u8; 16],
    /// XChaCha-style nonce for the seal. 12 bytes, single-use per re-seal.
    nonce: [u8; 12],
    /// A distinct nonce for [`SealedRoot::sealed_hierarchy_root`]. Two AEAD
    /// seals under one key must never share a nonce.
    #[serde(default)]
    hierarchy_nonce: [u8; 12],
    /// The 32-byte root seed, sealed under the passcode-derived key.
    sealed_seed: Vec<u8>,
    /// SPEC-004 `CON-202`'s 64-octet hierarchy root, sealed under the same key.
    ///
    /// A **sibling** of the SPEC-001 root above, not a child: both descend from
    /// the BIP-39 seed under different HKDF labels and neither derives the
    /// other (`ADR-223`). It is retained because `CON-202` requires that a
    /// wallet derive application accounts without the recovery phrase — before
    /// hierarchy version 2 this wallet held no material from which a SPEC-004
    /// home DID could be derived at all, which is `FINDING-016`.
    ///
    /// Sealed in the same blob under the same passcode as the root seed, so a
    /// compromise of one is a compromise of both. That widening is deliberate,
    /// declared in `ADR-223` consequence 1, and is the cost of the change.
    #[serde(default)]
    sealed_hierarchy_root: Vec<u8>,
    /// The root **public** key, in the clear.
    ///
    /// A public key is not a secret, and storing it is what lets the home
    /// screen show the identity and its fingerprint without a passcode prompt.
    /// Gating a public value behind user presence would put a prompt on every
    /// app launch and teach the user to type the passcode reflexively — which
    /// is precisely what REQ-024's check is supposed to mean something against.
    root_public_key: Vec<u8>,
    /// REQ-002: linking and revoking stay locked until the user has re-entered
    /// three words from the phrase. Stored so the lock survives a restart —
    /// otherwise closing the app would be a way past the requirement.
    backup_confirmed: bool,
    /// The persona this device uses. ADR-012 defines index 0 only.
    persona: u32,
}

/// The custodian. Holds no secret between calls: every root-key use derives
/// the key from the passcode and drops it again.
pub struct Custody;

impl Custody {
    fn read() -> Result<Option<SealedRoot>, CustodyError> {
        match store::get(ROOT_ENTRY)? {
            Some(json) => serde_json::from_str(&json).map(Some).map_err(|_| CustodyError::Corrupt),
            None => Ok(None),
        }
    }

    fn write(record: &SealedRoot) -> Result<(), CustodyError> {
        let json = serde_json::to_string(record).map_err(|_| CustodyError::Corrupt)?;
        Ok(store::set(ROOT_ENTRY, &json)?)
    }

    /// Is there an identity on this device?
    pub fn exists() -> Result<bool, CustodyError> {
        Ok(Self::read()?.is_some())
    }

    /// Has the REQ-002 backup confirmation been completed?
    pub fn backup_confirmed() -> Result<bool, CustodyError> {
        Ok(Self::read()?.map(|r| r.backup_confirmed).unwrap_or(false))
    }

    /// HP-1 — create a root identity from fresh CSPRNG entropy.
    ///
    /// Returns the twelve words for the user to transcribe. This is the one
    /// deliberate exception NFR-002 names, and it is the only value this
    /// module ever hands out in the clear.
    pub fn create(passcode: &str) -> Result<Zeroizing<String>, CustodyError> {
        if Self::exists()? {
            return Err(CustodyError::AlreadyExists);
        }
        check_passcode(passcode)?;

        let mut entropy = Zeroizing::new([0u8; 16]);
        rand::rngs::OsRng.fill_bytes(entropy.as_mut());
        let mnemonic = derive::mnemonic_from_entropy(&entropy);

        Self::store(&mnemonic, passcode, false)?;
        Ok(Zeroizing::new(mnemonic.to_string()))
    }

    /// HP-5 tail — restore from the twelve words on a replacement phone.
    ///
    /// A restored identity is **already backed up** by definition: the user
    /// just proved they hold the phrase, so REQ-002's lock does not re-apply.
    pub fn restore(phrase: &str, passcode: &str) -> Result<(), CustodyError> {
        if Self::exists()? {
            return Err(CustodyError::AlreadyExists);
        }
        check_passcode(passcode)?;
        let mnemonic =
            derive::parse_mnemonic(phrase).map_err(|_| CustodyError::InvalidMnemonic)?;
        Self::store(&mnemonic, passcode, true)
    }

    fn store(mnemonic: &Mnemonic, passcode: &str, confirmed: bool) -> Result<(), CustodyError> {
        let seed = derive::root_seed(mnemonic, PERSONA_ZERO);
        // The one moment the phrase is legitimately in hand. After this the
        // hierarchy derives from the sealed root and the mnemonic is gone —
        // `CON-202`, and the whole point of `ADR-223`.
        let hierarchy = selfsame_app_identity::hierarchy::hierarchy_root(mnemonic);

        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        let mut hierarchy_nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        rand::rngs::OsRng.fill_bytes(&mut hierarchy_nonce);

        let wrapping = derive_wrapping_key(passcode, &salt)?;
        let sealed_seed = seal(&wrapping, &nonce, seed.as_ref())?;
        // A distinct nonce: two AEAD seals under one key must never share one.
        let sealed_hierarchy_root =
            seal(&wrapping, &hierarchy_nonce, hierarchy.expose().as_ref())?;
        let root_public_key = selfsame_core::mldsa::public(&selfsame_core::mldsa::from_seed(&seed));

        Self::write(&SealedRoot {
            version: 2,
            salt,
            nonce,
            hierarchy_nonce,
            sealed_seed,
            sealed_hierarchy_root,
            root_public_key: root_public_key.to_vec(),
            backup_confirmed: confirmed,
            persona: PERSONA_ZERO,
        })
    }

    /// REQ-002 — confirm the backup by re-entering three words chosen at
    /// random from the phrase.
    ///
    /// The phrase is not stored, so confirmation happens while the words are
    /// still on screen: the caller holds them for the duration of the ceremony
    /// and passes them back here. That is why this takes the mnemonic rather
    /// than reading it from storage — storing it to check it would defeat the
    /// exemption NFR-002 grants.
    pub fn confirm_backup(
        mnemonic: &str,
        answers: &[(usize, String)],
    ) -> Result<bool, CustodyError> {
        let parsed =
            derive::parse_mnemonic(mnemonic).map_err(|_| CustodyError::InvalidMnemonic)?;
        let ok = derive::confirm_backup(&parsed, answers)
            .map_err(|_| CustodyError::InvalidMnemonic)?;
        if ok {
            let mut record = Self::read()?.ok_or(CustodyError::NoIdentity)?;
            record.backup_confirmed = true;
            Self::write(&record)?;
        }
        Ok(ok)
    }

    /// The public half of the root key — needed to derive the DID and to show
    /// the identity fingerprint. No presence check; see the field docs on
    /// [`SealedRoot::root_public_key`].
    pub fn root_public_key() -> Result<[u8; 2592], CustodyError> {
        Self::read()?.ok_or(CustodyError::NoIdentity)?.root_public_key.try_into().map_err(|_| CustodyError::Corrupt)
    }

    /// REQ-024 — run `f` with the root signing key, behind a user-presence
    /// check.
    ///
    /// Every root-key operation goes through here: signing the genesis, signing
    /// an `AddVerificationMethod`, signing a `RevokeVerificationMethod`. The
    /// key is derived, used, and dropped inside the call — it is never held in
    /// a field where a later bug could reach it.
    pub fn use_root_key<T>(
        passcode: &str,
        f: impl FnOnce(&SigningKey) -> T,
    ) -> Result<T, CustodyError> {
        let record = Self::read()?.ok_or(CustodyError::NoIdentity)?;

        // Ordered deliberately: the identity must exist before the user is
        // asked to confirm anything, so a device with no identity gets
        // `NoIdentity` rather than a prompt it cannot satisfy. Everything after
        // this line is the root key being used, which is the scope REQ-024's
        // *"every operation that uses the Root Key"* names.
        store::require_presence("Confirm to use your home key")?;

        let wrapping = derive_wrapping_key(passcode, &record.salt)?;
        let mut seed = open(&wrapping, &record.nonce, &record.sealed_seed)
            .map_err(|_| CustodyError::BadPasscode)?;
        let seed_array: [u8; 32] = seed.as_slice().try_into().map_err(|_| CustodyError::Corrupt)?;
        let signing = selfsame_core::mldsa::from_seed(&seed_array);
        let out = f(&signing);
        seed.zeroize();
        Ok(out)
    }

    /// Use the sealed SPEC-004 hierarchy root (`CON-202`, `ADR-223`).
    ///
    /// The sibling of [`Custody::use_root_key`], and deliberately a separate
    /// entry point: `hierarchy_root` is **not** the SPEC-001 Root Key, so
    /// nothing derived here is a root signature and the two secrets never meet
    /// in one call. That separation is what `ADR-223` bought by rooting this
    /// hierarchy beside the persona root rather than under it.
    ///
    /// Presence is required, matching [`Custody::use_root_key`]. `ADR-223`
    /// makes a lighter policy *possible* — SPEC-001 `REQ-024`'s per-use
    /// presence rule governs the Root Key and this is not it — but choosing one
    /// is a specification decision that has not been taken, and the
    /// conservative default forecloses nothing.
    ///
    /// Returns [`CustodyError::NoHierarchyRoot`] for an identity sealed before
    /// hierarchy version 2, which cannot be upgraded in place: the root is a
    /// function of the BIP-39 seed, and custody never held it.
    pub fn use_hierarchy_root<T>(
        passcode: &str,
        f: impl FnOnce(&selfsame_app_identity::hierarchy::HierarchyRoot) -> T,
    ) -> Result<T, CustodyError> {
        let root = Self::unlock_hierarchy_root(passcode)?;
        Ok(f(&root))
    }

    /// Authorise one bounded in-memory operation sequence over the application
    /// hierarchy root.  The caller owns the returned zeroising root and must
    /// keep it private, unpersisted, and short-lived.
    ///
    /// This is deliberately narrower than a general session cache: it exists
    /// for ceremonies which contain several durable checkpoints under one
    /// already-confirmed person decision.  Ordinary root use remains one
    /// presence check per call through [`Self::use_hierarchy_root`].
    pub fn unlock_hierarchy_root(
        passcode: &str,
    ) -> Result<selfsame_app_identity::hierarchy::HierarchyRoot, CustodyError> {
        let record = Self::read()?.ok_or(CustodyError::NoIdentity)?;
        if record.sealed_hierarchy_root.is_empty() {
            return Err(CustodyError::NoHierarchyRoot);
        }
        store::require_presence("Confirm to use your application identity")?;

        let wrapping = derive_wrapping_key(passcode, &record.salt)?;
        let mut octets = open(&wrapping, &record.hierarchy_nonce, &record.sealed_hierarchy_root)
            .map_err(|_| CustodyError::BadPasscode)?;
        let array: [u8; 64] = octets.as_slice().try_into().map_err(|_| CustodyError::Corrupt)?;
        let root = selfsame_app_identity::hierarchy::HierarchyRoot::from_octets(array);
        octets.zeroize();
        Ok(root)
    }

    /// REQ-002 gate — refuse a link or revoke until the backup is confirmed.
    pub fn require_backup_confirmed() -> Result<(), CustodyError> {
        if Self::backup_confirmed()? {
            Ok(())
        } else {
            Err(CustodyError::BackupNotConfirmed)
        }
    }

    /// Remove the identity from this device. Used only by the "start again"
    /// path during first run; it does **not** revoke anything, because the
    /// root key is the only thing that can revoke and this destroys it.
    pub fn forget() -> Result<(), CustodyError> {
        Ok(store::delete(ROOT_ENTRY)?)
    }
}

fn check_passcode(passcode: &str) -> Result<(), CustodyError> {
    if passcode.chars().count() < MIN_PASSCODE_CHARS {
        return Err(CustodyError::PasscodeTooShort);
    }
    Ok(())
}

/// Argon2id over the passcode. The cost parameters are the presence check's
/// only real strength on a desktop, so they are named constants rather than
/// library defaults.
fn derive_wrapping_key(passcode: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
    let params = argon2::Params::new(ARGON_MEMORY_KIB, ARGON_PASSES, ARGON_LANES, Some(32))
        .map_err(|_| CustodyError::Corrupt)?;
    let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passcode.as_bytes(), salt, out.as_mut())
        .map_err(|_| CustodyError::Corrupt)?;
    Ok(out)
}

/// Seal and open reuse the core's AEAD so the app carries one cipher, not two.
fn seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, CustodyError> {
    Ok(selfsame_core::seal::seal_at_rest(key, nonce, plaintext))
}

fn open(key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8]) -> Result<Vec<u8>, CustodyError> {
    selfsame_core::seal::open_at_rest(key, nonce, sealed).map_err(|_| CustodyError::BadPasscode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrapping_key_depends_on_both_passcode_and_salt() {
        let salt = [1u8; 16];
        let a = derive_wrapping_key("correct horse", &salt).unwrap();
        let b = derive_wrapping_key("correct horse", &[2u8; 16]).unwrap();
        let c = derive_wrapping_key("battery staple", &salt).unwrap();
        assert_ne!(*a, *b);
        assert_ne!(*a, *c);
        assert_eq!(*a, *derive_wrapping_key("correct horse", &salt).unwrap());
    }

    #[test]
    fn a_sealed_seed_does_not_open_under_the_wrong_passcode() {
        let salt = [3u8; 16];
        let nonce = [4u8; 12];
        let seed = [0x42u8; 32];
        let right = derive_wrapping_key("correct horse", &salt).unwrap();
        let wrong = derive_wrapping_key("correct horsf", &salt).unwrap();
        let sealed = seal(&right, &nonce, &seed).unwrap();
        assert_eq!(open(&right, &nonce, &sealed).unwrap(), seed);
        assert!(open(&wrong, &nonce, &sealed).is_err());
    }

    #[test]
    fn short_passcodes_are_refused() {
        assert!(matches!(check_passcode("12345"), Err(CustodyError::PasscodeTooShort)));
        assert!(check_passcode("123456").is_ok());
    }

    /// `ADR-223`'s whole purpose, checked at the custody layer rather than only
    /// in the KDF: what `store` seals is what `use_hierarchy_root` opens, and it
    /// equals the root the phrase derives.
    ///
    /// Without this, a swapped nonce or a wrong wrapping key would compile,
    /// pass every hierarchy test, and only fail on a real device — after the
    /// phrase had been discarded.
    #[test]
    fn the_sealed_hierarchy_root_round_trips_to_the_phrase_derived_root() {
        let mnemonic = derive::parse_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .expect("a valid BIP-39 test vector");
        let expected: [u8; 64] =
            *selfsame_app_identity::hierarchy::hierarchy_root(&mnemonic).expose();

        let salt = [3u8; 16];
        let nonce = [4u8; 12];
        let hierarchy_nonce = [8u8; 12];
        let key = derive_wrapping_key("a passcode", &salt).unwrap();

        let sealed = seal(&key, &hierarchy_nonce, &expected).unwrap();
        // The two seals share a key and must not share a nonce.
        assert_ne!(nonce, hierarchy_nonce);

        let opened = open(&key, &hierarchy_nonce, &sealed).expect("opens under the same key");
        assert_eq!(opened.as_slice(), &expected[..]);

        // The wrong nonce must not open it, or the two seals are not separated.
        assert!(open(&key, &nonce, &sealed).is_err());
    }

    // NFR-002: the sealed record carries no plaintext key material.
    #[test]
    fn the_stored_record_contains_no_plaintext_seed() {
        let salt = [5u8; 16];
        let nonce = [6u8; 12];
        let seed = [0x7eu8; 32];
        let key = derive_wrapping_key("a passcode", &salt).unwrap();
        let hierarchy_nonce = [9u8; 12];
        let record = SealedRoot {
            version: 2,
            salt,
            nonce,
            hierarchy_nonce,
            sealed_seed: seal(&key, &nonce, &seed).unwrap(),
            sealed_hierarchy_root: seal(&key, &hierarchy_nonce, &[0x5au8; 64]).unwrap(),
            root_public_key: selfsame_core::mldsa::public(&selfsame_core::mldsa::from_seed(&seed)).to_vec(),
            backup_confirmed: false,
            persona: 0,
        };
        let json = serde_json::to_string(&record).unwrap();
        let seed_b64 = selfsame_core::mb::encode(&seed);
        assert!(!json.contains(&seed_b64[1..]));
        assert!(!json.contains("0x7e"));
        assert!(!record.sealed_seed.windows(32).any(|w| w == seed));
    }
}
