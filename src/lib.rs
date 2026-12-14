//! KovaKey core: all business logic (crypto, key hierarchy, recovery, storage).
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

pub mod autofill;
pub mod breach;
pub mod codec;
pub mod crypto;
#[cfg(feature = "sqlcipher")]
pub mod db;
pub mod domain;
pub mod error;
pub mod export;
pub mod generator;
pub mod import;
pub mod kdf;
pub mod keys;
pub mod mem_store;
pub mod member_keys;
pub mod merge;
pub mod models;
pub mod notes;
pub mod ops;
pub mod passkey;
pub mod premium;
pub mod presets;
pub mod quota;
pub mod recovery;
pub mod rich_notes;
pub mod score;
pub mod search;
pub mod session;
pub mod shared_bundle;
pub mod side_blob;
pub mod site_icon;
pub mod storage;
pub mod strength;
pub mod tagger;
pub mod totp;
pub mod vault_file;
pub mod wifi;

pub use error::{Error, Result};
