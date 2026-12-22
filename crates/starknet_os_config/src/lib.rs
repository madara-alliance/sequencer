//! Configuration shared by the API, OS and settlement tooling.
//! Consuming the release manifest does not require compiling the Cairo programs.
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use starknet_types_core::felt::Felt;
use starknet_types_core::hash::{Blake2Felt252, Pedersen, StarkHash};

/// Hex of 'StarknetOsConfig3' (Pedersen-based OS config hash, used before the V4 cutover).
pub const STARKNET_OS_CONFIG_HASH_VERSION_V3: Felt =
    Felt::from_hex_unchecked("0x537461726b6e65744f73436f6e66696733");

/// Hex of 'StarknetOsConfig4' (Blake-based OS config hash, used from the V4 cutover).
pub const STARKNET_OS_CONFIG_HASH_VERSION_V4: Felt =
    Felt::from_hex_unchecked("0x537461726b6e65744f73436f6e66696734");

/// Selects the hash function and version short-string used to compute the OS config hash.
/// Gated by the block's Starknet version so that blocks produced before the cutover remain
/// re-executable / re-provable with their original (Pedersen) hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsConfigHashVersion {
    /// Pedersen hash, prefixed with 'StarknetOsConfig3'.
    V3,
    /// Blake hash, prefixed with 'StarknetOsConfig4'.
    V4,
}

impl From<OsConfigHashVersion> for Felt {
    fn from(hash_version: OsConfigHashVersion) -> Self {
        match hash_version {
            OsConfigHashVersion::V3 => STARKNET_OS_CONFIG_HASH_VERSION_V3,
            OsConfigHashVersion::V4 => STARKNET_OS_CONFIG_HASH_VERSION_V4,
        }
    }
}

impl OsConfigHashVersion {
    /// Hash the same chain parameters used in the Cairo OS, including ordered DA keys.
    pub fn compute_hash(self, chain_id: Felt, fee_token: Felt, public_keys: &[Felt]) -> Felt {
        let mut data = vec![Felt::from(self), chain_id, fee_token];
        if !public_keys.is_empty() {
            let public_keys_hash = self.hash(public_keys);
            if public_keys_hash != Felt::ZERO {
                data.push(public_keys_hash);
            }
        }
        self.hash(&data)
    }

    /// The optional public-key digest and the outer configuration use the same algorithm.
    fn hash(self, data: &[Felt]) -> Felt {
        match self {
            Self::V3 => Pedersen::hash_array(data),
            Self::V4 => Blake2Felt252::encode_felt252_data_and_calc_blake_hash(data),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct ProgramHashes {
    pub os: Felt,
    pub os_legacy_storage: Felt,
    pub virtual_os: Felt,
    pub aggregator: Felt,
    pub aggregator_with_prefix: Felt,
}

/// Generated from the compiled release programs. The OS suite checks all five values.
pub static PROGRAM_HASHES: LazyLock<ProgramHashes> = LazyLock::new(|| {
    serde_json::from_str(include_str!("program_hash.json"))
        .expect("Failed to deserialize program_hash.json.")
});
