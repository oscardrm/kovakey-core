//! Per-member wrapping of a shared vault's data key (no shared password).
//!
//! Each person has an [`IdentityKey`]. Hosts keep the private key inside the person's own
//! (password-protected) vault and publish the [`MemberPublicKey`] wherever the shared vault
//! syncs. A member vault (see [`VaultHeader::create_member`]) has no password slots: its random
//! data key is sealed separately for every member public key.
//!
//! **Wrap v2 (classical).** HPKE **Auth** mode (RFC 9180, DHKEM(X25519, HKDF-SHA256) /
//! HKDF-SHA256 / AES-256-GCM), so every wrap is also authenticated by the identity key of the
//! member who made it. Layout (97 bytes): `version u8 = 2 | sender key id[16] | encapsulated
//! key[32] | ciphertext[32] | tag[16]`. The HPKE `info` binds a domain label, the vault id and the
//! key epoch; the AEAD `aad` binds the recipient's and the sender's key ids. A wrap only opens for
//! its own recipient, vault and epoch, and only when its sender is one of the member keys the host
//! trusts: someone who can write to the sync store but holds no trusted identity key cannot forge
//! a wrap (or a re-keyed vault) that members would adopt. After [`VaultHeader::rekey_members`]
//! every old wrap stops working.
//!
//! **Wrap v3 (post-quantum hybrid, ADR 0053).** Identity keys made since ADR 0053 also hold an
//! X-Wing key (X25519 + ML-KEM-768). A wrap for such a member is the v2 wrap above, sealed again
//! with HPKE **Base** mode, KEM X-Wing / HKDF-SHA256 / AES-256-GCM, to the member's X-Wing key.
//! X-Wing has no Auth mode, so the inner v2 wrap keeps the sender authentication while the outer
//! seal keeps the data key confidential against a future quantum attacker who records wraps
//! today. Layout (1250 bytes): `version u8 = 3 | sender key id[16] | X-Wing encapsulated
//! key[1120] | ciphertext(v2 wrap)[97] | tag[16]`. The outer `info` binds its own label, the vault
//! id and the epoch; the outer `aad` binds the version, the recipient's and the sender's key ids.
//! No downgrade: a post-quantum member key always gets v3, and a post-quantum identity refuses v2.
//!
//! Every failure to open a wrap (wrong key, untrusted sender, other vault, old epoch, tampering,
//! bad length, wrong version) is the same [`Error::Decryption`].
//!
//! Limits: like any static-key Auth mode, it is open to key-compromise impersonation: whoever
//! steals a member's private key can make wraps *to that member* that look as if a trusted sender
//! made them (the key is in that member's password-protected vault, so this needs the vault
//! already). Sender authentication is still classical (X25519): forging needs a quantum computer
//! at the time of the attack, not recorded data. Wrap v1 (base mode) was never published by a
//! release, so v1 wraps are not read.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, SecretKey, KEY_LEN};
use crate::error::{Error, Result};
use crate::keys::{VaultHeader, VaultKeys};
use crate::models::Snapshot;
use crate::vault_file::{self, SealedVault};

type Suite = X25519HkdfSha256;
type PrivateKey = <Suite as Kem>::PrivateKey;
type PublicKey = <Suite as Kem>::PublicKey;
type EncappedKey = <Suite as Kem>::EncappedKey;
type PqPrivateKey = <XWing as Kem>::PrivateKey;
type PqPublicKey = <XWing as Kem>::PublicKey;
type PqEncappedKey = <XWing as Kem>::EncappedKey;

/// Length of a serialized classical (X25519-only) identity private key or member public key.
pub const MEMBER_KEY_LEN: usize = 32;
/// Length of the X-Wing private key (its seed) inside a post-quantum identity key.
const PQ_SEED_LEN: usize = 32;
/// Length of an X-Wing public key.
const PQ_PUBLIC_LEN: usize = 1216;
/// Length of a serialized post-quantum identity private key: X25519 key, then X-Wing seed.
pub const PQ_IDENTITY_KEY_LEN: usize = MEMBER_KEY_LEN + PQ_SEED_LEN;
/// Length of a serialized post-quantum member public key: X25519 key, then X-Wing key.
pub const PQ_MEMBER_KEY_LEN: usize = MEMBER_KEY_LEN + PQ_PUBLIC_LEN;
const ENC_LEN: usize = 32;
const PQ_ENC_LEN: usize = 1120;
const TAG_LEN: usize = 16;
const WRAP_VERSION: u8 = 2;
const PQ_WRAP_VERSION: u8 = 3;
const KEY_ID_LEN: usize = 16;
/// Length of a classical (v2) member wrap.
pub const WRAP_LEN: usize = 1 + KEY_ID_LEN + ENC_LEN + KEY_LEN + TAG_LEN;
/// Length of a post-quantum (v3) member wrap.
pub const PQ_WRAP_LEN: usize = 1 + KEY_ID_LEN + PQ_ENC_LEN + WRAP_LEN + TAG_LEN;
const INFO_LABEL: &[u8] = b"kovakey/member-wrap/v2";
const PQ_INFO_LABEL: &[u8] = b"kovakey/member-wrap/v3";
const KEY_ID_LABEL: &[u8] = b"kovakey/member-key/v1";
const PQ_KEY_ID_LABEL: &[u8] = b"kovakey/member-key/v2";

/// A person's private identity key: X25519, plus an X-Wing key for keys made since ADR 0053.
/// Zeroized on drop (both key types wipe themselves: the `zeroize` features of `x25519-dalek` and
/// `x-wing`); `Debug` is redacted; not `Clone`.
pub struct IdentityKey {
    sk: PrivateKey,
    pk: PublicKey,
    pq: Option<(PqPrivateKey, PqPublicKey)>,
}

impl IdentityKey {
    /// Generate a fresh post-quantum identity key (X25519 + X-Wing) from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut ikm = Zeroizing::new([0u8; KEY_LEN]);
        crypto::fill_random(ikm.as_mut())?;
        let (sk, pk) = Suite::derive_keypair(ikm.as_ref());
        let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
        crypto::fill_random(seed.as_mut())?;
        let pq_sk = PqPrivateKey::from_bytes(seed.as_ref()).map_err(|_| Error::Corrupted)?;
        let pq_pk = XWing::sk_to_pk(&pq_sk);
        Ok(Self {
            sk,
            pk,
            pq: Some((pq_sk, pq_pk)),
        })
    }

    /// A classical (X25519-only) identity key, as made before ADR 0053. Tests only.
    #[cfg(test)]
    pub(crate) fn generate_classical() -> Result<Self> {
        let mut ikm = Zeroizing::new([0u8; KEY_LEN]);
        crypto::fill_random(ikm.as_mut())?;
        let (sk, pk) = Suite::derive_keypair(ikm.as_ref());
        Ok(Self { sk, pk, pq: None })
    }

    /// Rebuild from the bytes returned by [`IdentityKey::to_bytes`]: [`MEMBER_KEY_LEN`] bytes
    /// (classical) or [`PQ_IDENTITY_KEY_LEN`] bytes (post-quantum). Any other length or an invalid
    /// key is [`Error::Corrupted`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (x, seed) = match bytes.len() {
            MEMBER_KEY_LEN => (bytes, None),
            PQ_IDENTITY_KEY_LEN => {
                let (x, seed) = bytes.split_at(MEMBER_KEY_LEN);
                (x, Some(seed))
            }
            _ => return Err(Error::Corrupted),
        };
        let sk = PrivateKey::from_bytes(x).map_err(|_| Error::Corrupted)?;
        let pk = Suite::sk_to_pk(&sk);
        let pq = match seed {
            Some(seed) => {
                let pq_sk = PqPrivateKey::from_bytes(seed).map_err(|_| Error::Corrupted)?;
                let pq_pk = XWing::sk_to_pk(&pq_sk);
                Some((pq_sk, pq_pk))
            }
            None => None,
        };
        Ok(Self { sk, pk, pq })
    }

    /// The private key bytes, for storing inside the owner's own encrypted vault only.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PQ_IDENTITY_KEY_LEN));
        let mut raw = self.sk.to_bytes();
        out.extend_from_slice(raw.as_slice());
        raw.as_mut_slice().zeroize();
        if let Some((pq_sk, _)) = &self.pq {
            let mut seed = pq_sk.to_bytes();
            out.extend_from_slice(seed.as_slice());
            seed.as_mut_slice().zeroize();
        }
        out
    }

    /// Whether this key also holds an X-Wing (post-quantum) key.
    pub fn is_post_quantum(&self) -> bool {
        self.pq.is_some()
    }

    /// The matching public key, safe to publish.
    pub fn public_key(&self) -> MemberPublicKey {
        MemberPublicKey {
            x: self.pk.clone(),
            pq: self.pq.as_ref().map(|(_, pk)| pk.clone()),
        }
    }
}

impl core::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentityKey(<redacted>)")
    }
}

/// A member's public key (not secret): X25519, plus X-Wing for post-quantum keys.
#[derive(Clone)]
pub struct MemberPublicKey {
    x: PublicKey,
    pq: Option<PqPublicKey>,
}

impl MemberPublicKey {
    /// Parse a published public key: [`MEMBER_KEY_LEN`] bytes (classical) or
    /// [`PQ_MEMBER_KEY_LEN`] bytes (post-quantum). Any other length or an invalid key is
    /// [`Error::Corrupted`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (x, pq) = match bytes.len() {
            MEMBER_KEY_LEN => (bytes, None),
            PQ_MEMBER_KEY_LEN => {
                let (x, pq) = bytes.split_at(MEMBER_KEY_LEN);
                (x, Some(pq))
            }
            _ => return Err(Error::Corrupted),
        };
        let x = PublicKey::from_bytes(x).map_err(|_| Error::Corrupted)?;
        let pq = match pq {
            Some(b) => Some(PqPublicKey::from_bytes(b).map_err(|_| Error::Corrupted)?),
            None => None,
        };
        Ok(Self { x, pq })
    }

    /// Serialized public key ([`MEMBER_KEY_LEN`] or [`PQ_MEMBER_KEY_LEN`] bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.x.to_bytes().to_vec();
        if let Some(pq) = &self.pq {
            out.extend_from_slice(pq.to_bytes().as_slice());
        }
        out
    }

    /// Whether wraps for this key are post-quantum (v3).
    pub fn is_post_quantum(&self) -> bool {
        self.pq.is_some()
    }

    /// Stable, non-secret id of this key: the first 16 bytes of SHA-256(label || public key),
    /// lowercase hex (32 chars). The label is `kovakey/member-key/v1` for classical keys and
    /// `kovakey/member-key/v2` for post-quantum ones, whose id covers both parts.
    pub fn key_id(&self) -> String {
        data_encoding::HEXLOWER.encode(&self.key_id_bytes())
    }

    fn key_id_bytes(&self) -> [u8; KEY_ID_LEN] {
        let label = if self.pq.is_some() {
            PQ_KEY_ID_LABEL
        } else {
            KEY_ID_LABEL
        };
        let digest = Sha256::new()
            .chain_update(label)
            .chain_update(self.to_bytes())
            .finalize();
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(digest.get(..KEY_ID_LEN).unwrap_or(&[0u8; KEY_ID_LEN]));
        id
    }
}

impl core::fmt::Debug for MemberPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MemberPublicKey({})", self.key_id())
    }
}

impl PartialEq for MemberPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for MemberPublicKey {}

fn info(label: &[u8], header: &VaultHeader) -> Result<Vec<u8>> {
    let epoch = header.member_epoch()?;
    Ok([label, header.vault_id(), &epoch.to_be_bytes()].concat())
}

fn wrap_aad(recipient: &MemberPublicKey, sender_id: &[u8; KEY_ID_LEN]) -> Vec<u8> {
    [recipient.key_id_bytes().as_slice(), sender_id].concat()
}

fn pq_wrap_aad(recipient: &MemberPublicKey, sender_id: &[u8; KEY_ID_LEN]) -> Vec<u8> {
    [
        &[PQ_WRAP_VERSION][..],
        recipient.key_id_bytes().as_slice(),
        sender_id,
    ]
    .concat()
}

/// The OS CSPRNG behind the `rand_core` traits HPKE needs. The trait is infallible, so a failure
/// zeroes the output and is reported through [`SealRng::failed`]; the caller then discards
/// everything that was produced.
struct SealRng {
    failed: bool,
    fill: fn(&mut [u8]) -> Result<()>,
}

impl SealRng {
    fn os() -> Self {
        Self {
            failed: false,
            fill: crypto::fill_random,
        }
    }
}

impl TryRng for SealRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        if (self.fill)(dst).is_err() {
            dst.zeroize();
            self.failed = true;
        }
        Ok(())
    }
}

impl TryCryptoRng for SealRng {}

/// Seal `keys` (the data key of the member vault `header`) for `member`, authenticated by the
/// `sender`'s identity key. Returns a wrap to publish next to the vault: [`PQ_WRAP_LEN`] bytes
/// (v3) for a post-quantum member key, [`WRAP_LEN`] bytes (v2) for a classical one. A password
/// vault is [`Error::InvalidInput`]; an invalid (e.g. low-order) public key is
/// [`Error::Corrupted`].
pub fn wrap_data_key(
    header: &VaultHeader,
    keys: &VaultKeys,
    sender: &IdentityKey,
    member: &MemberPublicKey,
) -> Result<Vec<u8>> {
    wrap_with(header, keys, sender, member, &mut SealRng::os())
}

fn wrap_with(
    header: &VaultHeader,
    keys: &VaultKeys,
    sender: &IdentityKey,
    member: &MemberPublicKey,
    rng: &mut SealRng,
) -> Result<Vec<u8>> {
    let inner = Zeroizing::new(wrap_classical(header, keys, sender, member, rng)?);
    let Some(pq) = &member.pq else {
        return Ok(inner.to_vec());
    };
    let sender_id = sender.public_key().key_id_bytes();
    let info = info(PQ_INFO_LABEL, header)?;
    let sealed = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        pq,
        &info,
        &inner,
        &pq_wrap_aad(member, &sender_id),
        rng,
    );
    if rng.failed {
        return Err(Error::Rng);
    }
    let (enc, ct) = sealed.map_err(|_| Error::Corrupted)?;
    let wrap = [
        &[PQ_WRAP_VERSION][..],
        &sender_id,
        enc.to_bytes().as_slice(),
        &ct,
    ]
    .concat();
    if wrap.len() == PQ_WRAP_LEN {
        Ok(wrap)
    } else {
        Err(Error::Corrupted)
    }
}

/// The v2 wrap: HPKE Auth (X25519) from `sender` to `member`'s X25519 key.
fn wrap_classical(
    header: &VaultHeader,
    keys: &VaultKeys,
    sender: &IdentityKey,
    member: &MemberPublicKey,
    rng: &mut SealRng,
) -> Result<Vec<u8>> {
    let info = info(INFO_LABEL, header)?;
    let sender_id = sender.public_key().key_id_bytes();
    let sealed = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, Suite>(
        &OpModeS::Auth((sender.sk.clone(), sender.pk.clone())),
        &member.x,
        &info,
        keys.data_key().expose(),
        &wrap_aad(member, &sender_id),
        rng,
    );
    if rng.failed {
        return Err(Error::Rng);
    }
    let (enc, ct) = sealed.map_err(|_| Error::Corrupted)?;
    let wrap = [
        &[WRAP_VERSION][..],
        &sender_id,
        enc.to_bytes().as_slice(),
        &ct,
    ]
    .concat();
    if wrap.len() == WRAP_LEN {
        Ok(wrap)
    } else {
        Err(Error::Corrupted)
    }
}

fn well_formed_wrap(wrap: &[u8]) -> bool {
    matches!(
        (wrap.first(), wrap.len()),
        (Some(&WRAP_VERSION), WRAP_LEN) | (Some(&PQ_WRAP_VERSION), PQ_WRAP_LEN)
    )
}

fn sender_id_of(wrap: &[u8]) -> Result<[u8; KEY_ID_LEN]> {
    wrap.get(1..1 + KEY_ID_LEN)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Decryption)
}

/// Key id of the member who made `wrap` (lowercase hex), so a host can tell whom it came from
/// before trusting it. A malformed wrap is [`Error::Decryption`].
pub fn wrap_sender_key_id(wrap: &[u8]) -> Result<String> {
    if !well_formed_wrap(wrap) {
        return Err(Error::Decryption);
    }
    Ok(data_encoding::HEXLOWER.encode(&sender_id_of(wrap)?))
}

/// Open a wrap made by [`wrap_data_key`] with the member's own identity key. The wrap's sender
/// must be one of `trusted_senders` (the member keys the host accepts for this vault, which
/// should include this member's own key). A post-quantum identity only opens v3 wraps and a
/// classical one only v2. Every failure is [`Error::Decryption`].
pub fn unwrap_data_key(
    header: &VaultHeader,
    identity: &IdentityKey,
    wrap: &[u8],
    trusted_senders: &[MemberPublicKey],
) -> Result<VaultKeys> {
    if !well_formed_wrap(wrap) {
        return Err(Error::Decryption);
    }
    match (&identity.pq, wrap.first()) {
        (None, Some(&WRAP_VERSION)) => unwrap_classical(header, identity, wrap, trusted_senders),
        (Some((pq_sk, _)), Some(&PQ_WRAP_VERSION)) => {
            let info = info(PQ_INFO_LABEL, header).map_err(|_| Error::Decryption)?;
            let sender_id = sender_id_of(wrap)?;
            let enc_start = 1 + KEY_ID_LEN;
            let enc_bytes = wrap
                .get(enc_start..enc_start + PQ_ENC_LEN)
                .ok_or(Error::Decryption)?;
            let ct = wrap
                .get(enc_start + PQ_ENC_LEN..)
                .ok_or(Error::Decryption)?;
            let enc = PqEncappedKey::from_bytes(enc_bytes).map_err(|_| Error::Decryption)?;
            let inner = Zeroizing::new(
                hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
                    &OpModeR::Base,
                    pq_sk,
                    &enc,
                    &info,
                    ct,
                    &pq_wrap_aad(&identity.public_key(), &sender_id),
                )
                .map_err(|_| Error::Decryption)?,
            );
            // The inner wrap must be a v2 wrap from the same sender the outer one names.
            if inner.len() != WRAP_LEN
                || inner.first() != Some(&WRAP_VERSION)
                || sender_id_of(&inner)? != sender_id
            {
                return Err(Error::Decryption);
            }
            unwrap_classical(header, identity, &inner, trusted_senders)
        }
        _ => Err(Error::Decryption),
    }
}

/// Open a v2 wrap (HPKE Auth, X25519). The caller has checked the version and length.
fn unwrap_classical(
    header: &VaultHeader,
    identity: &IdentityKey,
    wrap: &[u8],
    trusted_senders: &[MemberPublicKey],
) -> Result<VaultKeys> {
    let info = info(INFO_LABEL, header).map_err(|_| Error::Decryption)?;
    if wrap.len() != WRAP_LEN || wrap.first() != Some(&WRAP_VERSION) {
        return Err(Error::Decryption);
    }
    let sender_id = sender_id_of(wrap)?;
    let sender = trusted_senders
        .iter()
        .find(|k| k.key_id_bytes() == sender_id)
        .ok_or(Error::Decryption)?;
    let enc_start = 1 + KEY_ID_LEN;
    let enc_bytes = wrap
        .get(enc_start..enc_start + ENC_LEN)
        .ok_or(Error::Decryption)?;
    let ct = wrap.get(enc_start + ENC_LEN..).ok_or(Error::Decryption)?;
    let enc = EncappedKey::from_bytes(enc_bytes).map_err(|_| Error::Decryption)?;
    let pt = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, Suite>(
            &OpModeR::Auth(sender.x.clone()),
            &identity.sk,
            &enc,
            &info,
            ct,
            &wrap_aad(&identity.public_key(), &sender_id),
        )
        .map_err(|_| Error::Decryption)?,
    );
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    if pt.len() != KEY_LEN {
        return Err(Error::Decryption);
    }
    bytes.copy_from_slice(&pt);
    Ok(VaultKeys::from_data_key(SecretKey::from_bytes(*bytes)))
}

/// A re-keyed member vault: the new file (and side blobs) under the next epoch, plus a fresh wrap
/// for every member key that keeps access, in the order given.
#[derive(Debug)]
pub struct Rekeyed {
    /// The new header (next epoch). Old wraps no longer open it.
    pub header: VaultHeader,
    /// The `.vault` file sealed under the new data key.
    pub sealed: SealedVault,
    /// One wrap per member key passed in, same order.
    pub wraps: Vec<Vec<u8>>,
}

/// Re-key a member vault holding `snapshot` (after removing a member, or once every member has a
/// post-quantum key, ADR 0053): a fresh data key, the next epoch, the snapshot sealed under it and
/// new wraps (made by `sender`) for `members` only.
pub fn rekey(
    header: &VaultHeader,
    snapshot: &Snapshot,
    sender: &IdentityKey,
    members: &[MemberPublicKey],
) -> Result<Rekeyed> {
    let (header, keys) = header.rekey_members()?;
    let sealed = vault_file::seal_vault(&header, &keys, snapshot)?;
    let wraps = members
        .iter()
        .map(|m| wrap_data_key(&header, &keys, sender, m))
        .collect::<Result<_>>()?;
    Ok(Rekeyed {
        header,
        sealed,
        wraps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::fixtures::sample;
    use crate::kdf::KdfParams;
    use std::collections::HashMap;

    fn hex(s: &str) -> Vec<u8> {
        data_encoding::HEXLOWER.decode(s.as_bytes()).unwrap()
    }

    /// RFC 9180 test vector for mode Base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    /// AES-256-GCM (kem 0x20, kdf 1, aead 2), first encryption.
    #[test]
    fn hpke_base_suite_matches_rfc9180_known_answer() {
        let (sk, pk) = Suite::derive_keypair(&hex(
            "dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee",
        ));
        // x25519-dalek 3 serializes the clamped scalar: the RFC's skRm with the low 3 bits of the
        // first byte cleared and the top bit of the last byte cleared / next bit set. The key is
        // the same X25519 key (clamping is applied before every scalar multiplication anyway).
        assert_eq!(
            sk.to_bytes().to_vec(),
            hex("487b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320337d")
        );
        assert_eq!(
            pk.to_bytes().to_vec(),
            hex("430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c")
        );
        let enc = EncappedKey::from_bytes(&hex(
            "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        ))
        .unwrap();
        let pt = hpke::single_shot_open::<AesGcm256, HkdfSha256, Suite>(
            &OpModeR::Base,
            &sk,
            &enc,
            &hex("4f6465206f6e2061204772656369616e2055726e"),
            &hex("e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a"),
            &hex("436f756e742d30"),
        )
        .unwrap();
        assert_eq!(
            pt,
            hex("4265617574792069732074727574682c20747275746820626561757479")
        );
    }

    /// RFC 9180 test vector for mode Auth (mode 2) of the same suite: the mode the wraps use.
    #[test]
    fn hpke_auth_suite_matches_rfc9180_known_answer() {
        let (sk_r, _) = Suite::derive_keypair(&hex(
            "f59761a1e479c2a291b91a5af2b35dd2cace1b2042b570f88a16b226f6f30774",
        ));
        // Clamped form of the RFC's skRm (see the Base test above).
        assert_eq!(
            sk_r.to_bytes().to_vec(),
            hex("40f1eee3670dfaaf27c30a83d06ee9f257af174727c17b35328ef730dfc1cd41")
        );
        let (_, pk_s) = Suite::derive_keypair(&hex(
            "87137373fe6b28a72534f38048b9467a614d3566fb3a16a50fcaf11c76051392",
        ));
        assert_eq!(
            pk_s.to_bytes().to_vec(),
            hex("4a91c3d0893433f5e31a79fc520f885527a1bc60bf2b0c72693dd7f0b2e41a5a")
        );
        let enc = EncappedKey::from_bytes(&hex(
            "9e59f4b1fa5c876f684765290c34e51145894cc4f244342b9fb1a4bdfd8bb426",
        ))
        .unwrap();
        let pt = hpke::single_shot_open::<AesGcm256, HkdfSha256, Suite>(
            &OpModeR::Auth(pk_s),
            &sk_r,
            &enc,
            &hex("4f6465206f6e2061204772656369616e2055726e"),
            &hex("10b964283ac2cc0bdc4c85ab617291b446bf3832e9359b2c3a0facc50ea75a3c1afd08aeaacd6041d02eb560ec"),
            &hex("436f756e742d30"),
        )
        .unwrap();
        assert_eq!(
            pt,
            hex("4265617574792069732074727574682c20747275746820626561757479")
        );
    }

    fn member_vault() -> (VaultHeader, VaultKeys) {
        VaultHeader::create_member().unwrap()
    }

    /// A classical (v2) identity: the tests below pin the v2 wrap. Post-quantum (v3) wraps have
    /// their own tests.
    fn id() -> IdentityKey {
        IdentityKey::generate_classical().unwrap()
    }

    fn blobs(s: &SealedVault) -> HashMap<String, Vec<u8>> {
        s.side_blobs
            .iter()
            .map(|b| (b.name.clone(), b.sealed.clone()))
            .collect()
    }

    #[test]
    fn wrap_round_trips_to_the_same_data_key() {
        let (h, k) = member_vault();
        let (owner, bob) = (id(), id());
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_eq!(w.len(), WRAP_LEN);
        assert_eq!(wrap_sender_key_id(&w).unwrap(), owner.public_key().key_id());
        let got = unwrap_data_key(&h, &bob, &w, &[owner.public_key()]).unwrap();
        assert_eq!(got.data_key().expose(), k.data_key().expose());
        // A self-wrap: the member is also the sender.
        let mine = wrap_data_key(&h, &k, &owner, &owner.public_key()).unwrap();
        assert!(unwrap_data_key(&h, &owner, &mine, &[owner.public_key()]).is_ok());
    }

    #[test]
    fn wrap_does_not_contain_the_data_key_and_is_fresh_each_time() {
        let (h, k) = member_vault();
        let (owner, bob) = (id(), id());
        let a = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        let b = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_ne!(a, b);
        let dk = k.data_key().expose();
        assert!(!a.windows(dk.len()).any(|w| w == dk));
    }

    #[test]
    fn a_wrap_only_opens_for_its_own_member() {
        let (h, k) = member_vault();
        let (owner, alice, bob) = (id(), id(), id());
        let w = wrap_data_key(&h, &k, &owner, &alice.public_key()).unwrap();
        assert_eq!(
            unwrap_data_key(&h, &bob, &w, &[owner.public_key()]).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn a_wrap_from_an_untrusted_sender_does_not_open() {
        // Someone who can write to the sync store but holds no trusted identity key forges a
        // vault key for a member: the member refuses it.
        let (h, k) = member_vault();
        let (owner, mallory, bob) = (id(), id(), id());
        let forged = wrap_data_key(&h, &k, &mallory, &bob.public_key()).unwrap();
        assert_eq!(
            unwrap_data_key(&h, &bob, &forged, &[owner.public_key(), bob.public_key()])
                .unwrap_err(),
            Error::Decryption
        );
        // Relabelling the forged wrap with a trusted sender's id does not help: the HPKE
        // authentication (and the AAD) still bind Mallory's key.
        let mut relabelled = forged.clone();
        relabelled[1..1 + KEY_ID_LEN].copy_from_slice(&owner.public_key().key_id_bytes());
        assert_eq!(
            unwrap_data_key(&h, &bob, &relabelled, &[owner.public_key()]).unwrap_err(),
            Error::Decryption
        );
        // An empty trust list opens nothing.
        let real = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_eq!(
            unwrap_data_key(&h, &bob, &real, &[]).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn a_wrap_does_not_open_for_another_vault_or_epoch() {
        let (h, k) = member_vault();
        let (other, _) = member_vault();
        let (owner, bob) = (id(), id());
        let trust = [owner.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_eq!(
            unwrap_data_key(&other, &bob, &w, &trust).unwrap_err(),
            Error::Decryption
        );
        let (next, _) = h.rekey_members().unwrap();
        assert_eq!(
            unwrap_data_key(&next, &bob, &w, &trust).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn tampering_with_any_wrap_byte_or_length_fails() {
        let (h, k) = member_vault();
        let (owner, bob) = (id(), id());
        let trust = [owner.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        for i in 0..w.len() {
            let mut t = w.clone();
            t[i] ^= 0x01;
            assert_eq!(
                unwrap_data_key(&h, &bob, &t, &trust).unwrap_err(),
                Error::Decryption,
                "byte {i}"
            );
        }
        for len in [0, 1, WRAP_LEN - 1] {
            assert_eq!(
                unwrap_data_key(&h, &bob, &w[..len], &trust).unwrap_err(),
                Error::Decryption
            );
        }
        let mut longer = w.clone();
        longer.push(0);
        assert_eq!(
            unwrap_data_key(&h, &bob, &longer, &trust).unwrap_err(),
            Error::Decryption
        );
        assert_eq!(wrap_sender_key_id(&longer).unwrap_err(), Error::Decryption);
    }

    #[test]
    fn rng_failure_discards_the_wrap() {
        let (h, k) = member_vault();
        let (owner, bob) = (id(), id());
        let mut broken = SealRng {
            failed: false,
            fill: |_| Err(Error::Rng),
        };
        assert_eq!(
            wrap_with(&h, &k, &owner, &bob.public_key(), &mut broken).unwrap_err(),
            Error::Rng
        );
    }

    #[test]
    fn password_vaults_have_no_member_wraps() {
        let (h, k, _) =
            VaultHeader::create_with(b"fake-pass-for-tests", KdfParams::for_tests()).unwrap();
        let (owner, bob) = (id(), id());
        assert_eq!(
            wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            unwrap_data_key(&h, &bob, &[0u8; WRAP_LEN], &[owner.public_key()]).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn identity_key_round_trips_and_is_redacted() {
        let k = id();
        let again = IdentityKey::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(again.public_key(), k.public_key());
        assert_eq!(format!("{k:?}"), "IdentityKey(<redacted>)");
        assert!(IdentityKey::from_bytes(&[1u8; 31]).is_err());
        assert!(IdentityKey::from_bytes(&[1u8; 33]).is_err());
    }

    #[test]
    fn public_key_parses_and_has_a_stable_key_id() {
        let pk = id().public_key();
        let parsed = MemberPublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(parsed, pk);
        assert_eq!(parsed.key_id(), pk.key_id());
        assert_eq!(pk.key_id().len(), 32);
        assert_ne!(pk.key_id(), id().public_key().key_id());
        assert!(MemberPublicKey::from_bytes(&[1u8; 31]).is_err());
    }

    #[test]
    fn low_order_public_key_cannot_receive_a_wrap() {
        let (h, k) = member_vault();
        // The all-zero point is low order: the DH output is zero and HPKE must refuse it.
        let zero = MemberPublicKey::from_bytes(&[0u8; MEMBER_KEY_LEN]).unwrap();
        assert!(wrap_data_key(&h, &k, &id(), &zero).is_err());
    }

    #[test]
    fn member_vault_file_opens_through_a_wrap() {
        let (h, k) = member_vault();
        let (owner, bob) = (id(), id());
        let snap = sample(true);
        let sealed = vault_file::seal_vault(&h, &k, &snap).unwrap();
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        let header = vault_file::read_header(&sealed.file).unwrap();
        assert!(header.is_member());
        let keys = unwrap_data_key(&header, &bob, &w, &[owner.public_key()]).unwrap();
        let b = blobs(&sealed);
        let opened = vault_file::open_vault(&sealed.file, &keys, &|n| b.get(n).cloned()).unwrap();
        assert_eq!(opened, snap);
    }

    #[test]
    fn rekey_locks_out_removed_members_and_old_keys() {
        let (h, k) = member_vault();
        let (alice, bob) = (id(), id());
        let trust = [alice.public_key(), bob.public_key()];
        let snap = sample(true);
        let old_bob_wrap = wrap_data_key(&h, &k, &alice, &bob.public_key()).unwrap();

        let r = rekey(&h, &snap, &alice, &[alice.public_key()]).unwrap();
        assert_eq!(r.header.vault_id(), h.vault_id());
        assert_eq!(r.header.member_epoch().unwrap(), 1);
        assert_eq!(r.wraps.len(), 1);

        let header = vault_file::read_header(&r.sealed.file).unwrap();
        let keys = unwrap_data_key(&header, &alice, &r.wraps[0], &trust).unwrap();
        assert_ne!(keys.data_key().expose(), k.data_key().expose());
        let b = blobs(&r.sealed);
        assert_eq!(
            vault_file::open_vault(&r.sealed.file, &keys, &|n| b.get(n).cloned()).unwrap(),
            snap
        );
        // Bob's old wrap and the old data key no longer open the new file.
        assert_eq!(
            unwrap_data_key(&header, &bob, &old_bob_wrap, &trust).unwrap_err(),
            Error::Decryption
        );
        assert!(vault_file::open_vault(&r.sealed.file, &k, &|n| b.get(n).cloned()).is_err());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
        /// Any data key wrapped for any member opens to the same key, and only for that member.
        #[test]
        fn wrap_unwrap_is_identity_for_any_key(dk in proptest::array::uniform32(proptest::num::u8::ANY)) {
            let (h, _) = member_vault();
            let keys = VaultKeys::from_data_key(SecretKey::from_bytes(dk));
            let (owner, member, other) = (id(), id(), id());
            let trust = [owner.public_key()];
            let w = wrap_data_key(&h, &keys, &owner, &member.public_key()).unwrap();
            let opened = unwrap_data_key(&h, &member, &w, &trust).unwrap();
            proptest::prop_assert_eq!(opened.data_key().expose(), &dk);
            proptest::prop_assert!(unwrap_data_key(&h, &other, &w, &trust).is_err());
        }
    }

    // ---- Wrap v3 (post-quantum hybrid, ADR 0053) ----

    /// A post-quantum identity (X25519 + X-Wing).
    fn pq() -> IdentityKey {
        IdentityKey::generate().unwrap()
    }

    #[test]
    fn v3_wrap_round_trips_from_pq_sender_to_pq_member() {
        let (h, k) = member_vault();
        let (owner, bob) = (pq(), pq());
        assert!(owner.is_post_quantum() && owner.public_key().is_post_quantum());
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_eq!(w.len(), PQ_WRAP_LEN);
        assert_eq!(w[0], 3);
        assert_eq!(wrap_sender_key_id(&w).unwrap(), owner.public_key().key_id());
        let got = unwrap_data_key(&h, &bob, &w, &[owner.public_key()]).unwrap();
        assert_eq!(got.data_key().expose(), k.data_key().expose());
        // A self-wrap works too, and wraps are fresh each time.
        let mine = wrap_data_key(&h, &k, &owner, &owner.public_key()).unwrap();
        assert!(unwrap_data_key(&h, &owner, &mine, &[owner.public_key()]).is_ok());
        let again = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert_ne!(w, again);
        let dk = k.data_key().expose();
        assert!(!w.windows(dk.len()).any(|x| x == dk));
    }

    #[test]
    fn classical_sender_wraps_v3_for_a_pq_member_and_pq_sender_wraps_v2_for_a_classical_one() {
        let (h, k) = member_vault();
        let (old, new_member) = (id(), pq());
        let w = wrap_data_key(&h, &k, &old, &new_member.public_key()).unwrap();
        assert_eq!(w.len(), PQ_WRAP_LEN);
        let got = unwrap_data_key(&h, &new_member, &w, &[old.public_key()]).unwrap();
        assert_eq!(got.data_key().expose(), k.data_key().expose());

        let (new_sender, old_member) = (pq(), id());
        let w = wrap_data_key(&h, &k, &new_sender, &old_member.public_key()).unwrap();
        assert_eq!(w.len(), WRAP_LEN);
        assert_eq!(w[0], 2);
        assert_eq!(
            wrap_sender_key_id(&w).unwrap(),
            new_sender.public_key().key_id()
        );
        let got = unwrap_data_key(&h, &old_member, &w, &[new_sender.public_key()]).unwrap();
        assert_eq!(got.data_key().expose(), k.data_key().expose());
    }

    #[test]
    fn there_is_no_downgrade_between_v2_and_v3() {
        let (h, k) = member_vault();
        let (owner, bob) = (pq(), pq());
        let trust = [owner.public_key()];
        // A v2 wrap made for the X25519 part of a PQ identity is refused by that identity.
        let x_only =
            MemberPublicKey::from_bytes(&bob.public_key().to_bytes()[..MEMBER_KEY_LEN]).unwrap();
        assert!(!x_only.is_post_quantum());
        let v2 = wrap_data_key(&h, &k, &owner, &x_only).unwrap();
        assert_eq!(v2.len(), WRAP_LEN);
        assert_eq!(
            unwrap_data_key(&h, &bob, &v2, &trust).unwrap_err(),
            Error::Decryption
        );
        // A classical identity refuses a v3 wrap, even the one for its own post-quantum twin.
        let v3 = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        let classical_part = IdentityKey::from_bytes(&bob.to_bytes()[..MEMBER_KEY_LEN]).unwrap();
        assert!(!classical_part.is_post_quantum());
        assert_eq!(
            unwrap_data_key(&h, &classical_part, &v3, &trust).unwrap_err(),
            Error::Decryption
        );
        // The x-only view of the key and the full key have different ids.
        assert_ne!(x_only.key_id(), bob.public_key().key_id());
    }

    #[test]
    fn v3_tampering_with_any_byte_fails() {
        let (h, k) = member_vault();
        let (owner, bob) = (pq(), pq());
        let trust = [owner.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        for i in 0..w.len() {
            let mut t = w.clone();
            t[i] ^= 0x01;
            assert_eq!(
                unwrap_data_key(&h, &bob, &t, &trust).unwrap_err(),
                Error::Decryption,
                "byte {i}"
            );
        }
    }

    #[test]
    fn v3_truncation_extension_and_bad_headers_fail() {
        let (h, k) = member_vault();
        let (owner, bob) = (pq(), pq());
        let trust = [owner.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        for len in [0, 1, 17, WRAP_LEN, PQ_WRAP_LEN - 1] {
            assert_eq!(
                unwrap_data_key(&h, &bob, &w[..len], &trust).unwrap_err(),
                Error::Decryption,
                "len {len}"
            );
            assert_eq!(
                wrap_sender_key_id(&w[..len]).unwrap_err(),
                Error::Decryption
            );
        }
        let mut longer = w.clone();
        longer.push(0);
        assert_eq!(
            unwrap_data_key(&h, &bob, &longer, &trust).unwrap_err(),
            Error::Decryption
        );
        assert_eq!(wrap_sender_key_id(&longer).unwrap_err(), Error::Decryption);
        for version in [0u8, 1, 2, 4, 255] {
            let mut bad = w.clone();
            bad[0] = version;
            assert_eq!(wrap_sender_key_id(&bad).unwrap_err(), Error::Decryption);
            assert_eq!(
                unwrap_data_key(&h, &bob, &bad, &trust).unwrap_err(),
                Error::Decryption
            );
        }
        // A v3 version byte on a v2-length wrap (and the reverse) is malformed.
        let mut v2_len = vec![3u8; WRAP_LEN];
        assert_eq!(wrap_sender_key_id(&v2_len).unwrap_err(), Error::Decryption);
        v2_len[0] = 2;
        assert!(wrap_sender_key_id(&v2_len).is_ok());
        let mut v3_len = vec![0u8; PQ_WRAP_LEN];
        v3_len[0] = 2;
        assert_eq!(wrap_sender_key_id(&v3_len).unwrap_err(), Error::Decryption);
    }

    #[test]
    fn v3_outer_sender_id_cannot_be_relabelled_and_untrusted_senders_are_refused() {
        let (h, k) = member_vault();
        let (owner, other, mallory, bob) = (pq(), pq(), pq(), pq());
        let trust = [owner.public_key(), other.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &bob.public_key()).unwrap();
        assert!(unwrap_data_key(&h, &bob, &w, &trust).is_ok());
        // Relabel the outer sender id to another trusted key.
        let mut relabelled = w.clone();
        relabelled[1..1 + KEY_ID_LEN].copy_from_slice(&other.public_key().key_id_bytes());
        assert_eq!(
            unwrap_data_key(&h, &bob, &relabelled, &trust).unwrap_err(),
            Error::Decryption
        );
        // A sender nobody trusts, and an empty trust list.
        let forged = wrap_data_key(&h, &k, &mallory, &bob.public_key()).unwrap();
        assert_eq!(
            unwrap_data_key(&h, &bob, &forged, &trust).unwrap_err(),
            Error::Decryption
        );
        assert_eq!(
            unwrap_data_key(&h, &bob, &w, &[]).unwrap_err(),
            Error::Decryption
        );
        // Relabelling the forged wrap as a trusted sender does not help either.
        let mut relabelled = forged.clone();
        relabelled[1..1 + KEY_ID_LEN].copy_from_slice(&owner.public_key().key_id_bytes());
        assert_eq!(
            unwrap_data_key(&h, &bob, &relabelled, &trust).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn v3_wrap_is_bound_to_vault_epoch_and_member() {
        let (h, k) = member_vault();
        let (other_vault, _) = member_vault();
        let (owner, alice, bob) = (pq(), pq(), pq());
        let trust = [owner.public_key()];
        let w = wrap_data_key(&h, &k, &owner, &alice.public_key()).unwrap();
        assert!(unwrap_data_key(&h, &alice, &w, &trust).is_ok());
        assert_eq!(
            unwrap_data_key(&other_vault, &alice, &w, &trust).unwrap_err(),
            Error::Decryption
        );
        let (next, _) = h.rekey_members().unwrap();
        assert_eq!(
            unwrap_data_key(&next, &alice, &w, &trust).unwrap_err(),
            Error::Decryption
        );
        assert_eq!(
            unwrap_data_key(&h, &bob, &w, &trust).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn inner_wrap_from_another_sender_than_the_outer_one_is_refused() {
        // Build a v3 wrap by hand whose outer seal names `owner` but whose inner v2 wrap was made
        // by `other` (both trusted): the sender ids must agree.
        let (h, k) = member_vault();
        let (owner, other, bob) = (pq(), pq(), pq());
        let trust = [owner.public_key(), other.public_key()];
        let member = bob.public_key();
        let inner = wrap_classical(&h, &k, &other, &member, &mut SealRng::os()).unwrap();
        let owner_id = owner.public_key().key_id_bytes();
        let (enc, ct) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
            &OpModeS::Base,
            member.pq.as_ref().unwrap(),
            &info(PQ_INFO_LABEL, &h).unwrap(),
            &inner,
            &pq_wrap_aad(&member, &owner_id),
            &mut SealRng::os(),
        )
        .unwrap();
        let forged = [
            &[PQ_WRAP_VERSION][..],
            &owner_id,
            enc.to_bytes().as_slice(),
            &ct,
        ]
        .concat();
        assert_eq!(forged.len(), PQ_WRAP_LEN);
        assert_eq!(
            unwrap_data_key(&h, &bob, &forged, &trust).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn pq_key_id_covers_both_parts_and_public_key_lengths_are_checked() {
        let k = pq();
        let pk = k.public_key();
        let bytes = pk.to_bytes();
        assert_eq!(bytes.len(), PQ_MEMBER_KEY_LEN);
        let x_only = MemberPublicKey::from_bytes(&bytes[..MEMBER_KEY_LEN]).unwrap();
        assert_ne!(pk.key_id(), x_only.key_id());
        assert_eq!(pk.key_id().len(), 32);
        let parsed = MemberPublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pk);
        assert_eq!(parsed.key_id(), pk.key_id());
        assert!(MemberPublicKey::from_bytes(&id().public_key().to_bytes()).is_ok());
        for len in [31usize, 33, PQ_MEMBER_KEY_LEN - 1, PQ_MEMBER_KEY_LEN + 1, 0] {
            let mut b = bytes.clone();
            b.resize(len, 1);
            assert_eq!(
                MemberPublicKey::from_bytes(&b).unwrap_err(),
                Error::Corrupted,
                "len {len}"
            );
        }
        // The same X25519 key with a different X-Wing key is a different member.
        let other = pq();
        let mut mixed = bytes.clone();
        mixed[MEMBER_KEY_LEN..].copy_from_slice(&other.public_key().to_bytes()[MEMBER_KEY_LEN..]);
        let mixed = MemberPublicKey::from_bytes(&mixed).unwrap();
        assert_ne!(mixed.key_id(), pk.key_id());
    }

    #[test]
    fn identity_key_bytes_round_trip_for_pq_and_classical() {
        let k = pq();
        let bytes = k.to_bytes();
        assert_eq!(bytes.len(), PQ_IDENTITY_KEY_LEN);
        let again = IdentityKey::from_bytes(&bytes).unwrap();
        assert!(again.is_post_quantum());
        assert_eq!(again.public_key(), k.public_key());
        assert_eq!(format!("{k:?}"), "IdentityKey(<redacted>)");

        let c = id();
        assert!(!c.is_post_quantum() && !c.public_key().is_post_quantum());
        let cb = c.to_bytes();
        assert_eq!(cb.len(), MEMBER_KEY_LEN);
        let again = IdentityKey::from_bytes(&cb).unwrap();
        assert!(!again.is_post_quantum());
        assert_eq!(again.public_key(), c.public_key());

        for len in [0usize, 31, 33, 63, 65, 100] {
            assert_eq!(
                IdentityKey::from_bytes(&vec![1u8; len]).err(),
                Some(Error::Corrupted),
                "len {len}"
            );
        }
        // The restored PQ key still opens wraps made for the original one.
        let (h, key) = member_vault();
        let owner = pq();
        let w = wrap_data_key(&h, &key, &owner, &k.public_key()).unwrap();
        assert!(unwrap_data_key(&h, &again_pq(&k), &w, &[owner.public_key()]).is_ok());
    }

    fn again_pq(k: &IdentityKey) -> IdentityKey {
        IdentityKey::from_bytes(&k.to_bytes()).unwrap()
    }

    #[test]
    fn rekey_with_mixed_members_wraps_v3_and_v2_accordingly() {
        let (h, _) = member_vault();
        let (owner, new_member, old_member) = (pq(), pq(), id());
        let members = [
            owner.public_key(),
            new_member.public_key(),
            old_member.public_key(),
        ];
        let r = rekey(&h, &sample(true), &owner, &members).unwrap();
        assert_eq!(r.wraps.len(), 3);
        assert_eq!(
            [r.wraps[0].len(), r.wraps[1].len(), r.wraps[2].len()],
            [PQ_WRAP_LEN, PQ_WRAP_LEN, WRAP_LEN]
        );
        let header = vault_file::read_header(&r.sealed.file).unwrap();
        let trust = [owner.public_key()];
        let mut keys = Vec::new();
        for (who, wrap) in [&owner, &new_member, &old_member].into_iter().zip(&r.wraps) {
            keys.push(unwrap_data_key(&header, who, wrap, &trust).unwrap());
        }
        assert_eq!(keys[0].data_key().expose(), keys[1].data_key().expose());
        assert_eq!(keys[1].data_key().expose(), keys[2].data_key().expose());
        // A PQ member never opens the classical member's wrap, and vice versa.
        assert!(unwrap_data_key(&header, &new_member, &r.wraps[2], &trust).is_err());
        assert!(unwrap_data_key(&header, &old_member, &r.wraps[1], &trust).is_err());
    }

    /// Fixed bytes instead of the OS CSPRNG, so a wrap is reproducible.
    fn pattern_fill(dst: &mut [u8]) -> Result<()> {
        for (i, b) in dst.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(0x5a);
        }
        Ok(())
    }

    fn fixed_classical(seed: u8) -> IdentityKey {
        let (sk, pk) = Suite::derive_keypair(&[seed; 32]);
        IdentityKey { sk, pk, pq: None }
    }

    fn fixed_header() -> VaultHeader {
        let (h, _) = member_vault();
        let mut b = h.to_bytes();
        b[5..21].copy_from_slice(&[0x11; 16]);
        VaultHeader::from_bytes(&b).unwrap()
    }

    /// Pins the v2 wire bytes: a deterministic wrap must keep producing exactly these bytes (and
    /// keep opening) across HPKE crate upgrades. The constant was computed with hpke 0.13 and is
    /// identical on 0.15.
    #[test]
    fn v2_wrap_matches_a_fixed_vector() {
        const EXPECTED: &str = "026ac8378c3c87145996cbe1473776957e98445476ce5770d31ab311df6e92a06fce2a0e6307ca8dab404a43b876ea9a7b1baa0af23335a0d2ab2365b2afea6d11c197ca7a3fe3b43e380c8eee638399be22912676bfa31b54a8ec74f9432e627b";
        let h = fixed_header();
        let keys = VaultKeys::from_data_key(SecretKey::from_bytes([0x42; KEY_LEN]));
        let (sender, member) = (fixed_classical(1), fixed_classical(2));
        let mut rng = SealRng {
            failed: false,
            fill: pattern_fill,
        };
        let w = wrap_with(&h, &keys, &sender, &member.public_key(), &mut rng).unwrap();
        assert_eq!(
            data_encoding::HEXLOWER.encode(&w),
            EXPECTED,
            "v2 wrap bytes changed"
        );
        let got = unwrap_data_key(&h, &member, &hex(EXPECTED), &[sender.public_key()]).unwrap();
        assert_eq!(got.data_key().expose(), &[0x42; KEY_LEN]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4))]
        /// Any data key round-trips through v3 for its PQ member and fails for another one.
        #[test]
        fn v3_wrap_unwrap_is_identity_for_any_key(dk in proptest::array::uniform32(proptest::num::u8::ANY)) {
            let (h, _) = member_vault();
            let keys = VaultKeys::from_data_key(SecretKey::from_bytes(dk));
            let (owner, member, other) = (pq(), pq(), pq());
            let trust = [owner.public_key()];
            let w = wrap_data_key(&h, &keys, &owner, &member.public_key()).unwrap();
            proptest::prop_assert_eq!(w.len(), PQ_WRAP_LEN);
            let opened = unwrap_data_key(&h, &member, &w, &trust).unwrap();
            proptest::prop_assert_eq!(opened.data_key().expose(), &dk);
            proptest::prop_assert!(unwrap_data_key(&h, &other, &w, &trust).is_err());
        }
    }

    #[test]
    fn member_header_round_trips_and_rejects_tampering() {
        let (h, _) = member_vault();
        let b = h.to_bytes();
        assert_eq!(b.len(), crate::keys::MEMBER_HEADER_LEN);
        assert_eq!(VaultHeader::from_bytes(&b).unwrap(), h);
        assert!(VaultHeader::from_bytes(&b[..b.len() - 1]).is_err());
        let mut v = b.clone();
        v[4] = 9;
        assert_eq!(
            VaultHeader::from_bytes(&v).unwrap_err(),
            Error::UnsupportedVersion
        );
        // A member header has no password, Recovery Key or device unlock.
        assert_eq!(h.unlock(b"anything").unwrap_err(), Error::InvalidInput);
        let (_, k) = member_vault();
        assert_eq!(h.enroll_device(&k).unwrap_err(), Error::InvalidInput);
    }

    #[test]
    fn payload_cannot_move_to_another_epoch_header() {
        let (h, k) = member_vault();
        let sealed = vault_file::seal_vault(&h, &k, &sample(true)).unwrap();
        let (next, _) = h.rekey_members().unwrap();
        // Same data key, but the stored header differs: the payload AAD must not match.
        let mut forged = next.to_bytes();
        forged.extend_from_slice(&sealed.file[crate::keys::MEMBER_HEADER_LEN..]);
        assert_eq!(
            vault_file::open_vault(&forged, &k, &|_| None).unwrap_err(),
            Error::Decryption
        );
    }
}
