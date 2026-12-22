use std::collections::HashMap;
use std::sync::LazyLock;

use cairo_vm::types::program::Program;
pub use starknet_os_config::PROGRAM_HASHES;

#[cfg(test)]
mod cairo_formatting_test;
#[cfg(test)]
mod constants_test;
pub mod os_code_snippets;
pub mod program_hash;
#[cfg(feature = "test_programs")]
pub mod test_programs;
#[cfg(test)]
mod virtual_os_test;

/// Path to `constants.cairo` relative to the `src/cairo` directory (i.e., a key in
/// [`CAIRO_FILES_MAP`]).
#[cfg(test)]
const CONSTANTS_CAIRO_PATH: &str = "starkware/starknet/core/os/constants.cairo";

pub static CAIRO_FILES_MAP: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/cairo_files_map.json")))
        .unwrap_or_else(|error| panic!("Failed to deserialize cairo_files_map.json: {error:?}."))
});

pub static VIRTUAL_OS_SWAPPED_FILES: LazyLock<Vec<String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/virtual_os_swapped_files.json")))
        .expect("Failed to deserialize virtual_os_swapped_files.json")
});

pub const OS_PROGRAM_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/starknet_os_bytes"));
pub const AGGREGATOR_PROGRAM_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/starknet_aggregator_bytes"));
pub const VIRTUAL_OS_PROGRAM_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/virtual_os_bytes"));

pub static OS_PROGRAM: LazyLock<Program> = LazyLock::new(|| {
    Program::from_bytes(OS_PROGRAM_BYTES, Some("main")).expect("Failed to load the OS bytes.")
});
/// The 0.14.3 OS with the 0.14.2 storage syscall costs. All other constants remain current.
pub static LEGACY_STORAGE_OS_PROGRAM: LazyLock<Program> = LazyLock::new(|| {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/starknet_os_legacy_storage_bytes"));
    Program::from_bytes(bytes, Some("main")).expect("Failed to load the legacy storage OS bytes.")
});
pub static AGGREGATOR_PROGRAM: LazyLock<Program> = LazyLock::new(|| {
    Program::from_bytes(AGGREGATOR_PROGRAM_BYTES, Some("main"))
        .expect("Failed to load the aggregator bytes.")
});
pub static VIRTUAL_OS_PROGRAM: LazyLock<Program> = LazyLock::new(|| {
    Program::from_bytes(VIRTUAL_OS_PROGRAM_BYTES, Some("main"))
        .expect("Failed to load the virtual OS bytes.")
});
