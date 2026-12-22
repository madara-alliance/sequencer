use std::path::PathBuf;
use std::sync::LazyLock;

use apollo_infra_utils::compile_time_cargo_manifest_dir;
use expect_test::expect_file;
use tokio::task::spawn_blocking;

use crate::program_hash::{
    AggregatorHash,
    ProgramHashes,
    compute_aggregator_program_hash,
    compute_os_program_hash,
    compute_virtual_os_program_hash,
};

static PROGRAM_HASH_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    PathBuf::from(compile_time_cargo_manifest_dir!())
        .join("../starknet_os_config/src/program_hash.json")
});

/// Asserts the program hash of the compiled Starknet OS program matches the program hash in the
/// JSON.
/// To fix this test, run the following command:
/// ```bash
/// UPDATE_EXPECT=1 cargo test -p apollo_starknet_os_program test_program_hashes
/// ```
#[tokio::test]
async fn test_program_hashes() {
    let (os, virtual_os, aggregator) = tokio::join!(
        spawn_blocking(compute_os_program_hash),
        spawn_blocking(compute_virtual_os_program_hash),
        spawn_blocking(compute_aggregator_program_hash),
    );

    let AggregatorHash { with_prefix, without_prefix } = aggregator.unwrap().unwrap();
    let computed_hashes = ProgramHashes {
        os: os.unwrap().unwrap(),
        os_legacy_storage: crate::program_hash::compute_program_hash_blake(
            &crate::LEGACY_STORAGE_OS_PROGRAM,
        )
        .unwrap(),
        virtual_os: virtual_os.unwrap().unwrap(),
        aggregator: without_prefix,
        aggregator_with_prefix: with_prefix,
    };
    assert_ne!(computed_hashes.os, computed_hashes.os_legacy_storage);
    expect_file![PROGRAM_HASH_PATH.as_path()]
        .assert_eq(&serde_json::to_string_pretty(&computed_hashes).unwrap());
}
