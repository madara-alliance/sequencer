use cairo_vm::program_hash::ProgramHashError as VmProgramHashError;
use cairo_vm::types::errors::program_errors::ProgramError;
use cairo_vm::types::program::Program;
use cairo_vm::vm::runners::cairo_pie::StrippedProgram;
pub use starknet_os_config::ProgramHashes;
use starknet_types_core::felt::Felt;
use starknet_types_core::hash::Blake2Felt252;

use crate::{AGGREGATOR_PROGRAM, OS_PROGRAM, VIRTUAL_OS_PROGRAM};

#[cfg(test)]
#[path = "program_hash_test.rs"]
pub mod test;

#[derive(thiserror::Error, Debug)]
pub enum ProgramHashError {
    #[error(transparent)]
    Program(#[from] ProgramError),
    #[error(transparent)]
    VmProgramHash(#[from] VmProgramHashError),
}

pub struct AggregatorHash {
    pub with_prefix: Felt,
    pub without_prefix: Felt,
}

const BOOTLOADER_VERSION: usize = 0;

fn pad_to_32_bytes(data: &[u8]) -> [u8; 32] {
    let mut padded = [0; 32];
    let len = data.len();
    if len > 32 {
        panic!("Data length exceeds 32 bytes.");
    }
    padded[32 - len..].copy_from_slice(data);
    padded
}

/// Computes the program hash using Blake2s.
/// Hashes the full program header (bootloader_version, main, n_builtins, builtins) followed by
/// program data, matching the bootloader's Cairo implementation.
// TODO(Avi): Move this function to cairo_vm and share logic with compute_program_hash_chain.
pub fn compute_program_hash_blake(program: &Program) -> Result<Felt, ProgramHashError> {
    compute_stripped_program_hash_blake(&program.get_stripped_program()?)
}

/// Hash a PIE's actual program header and data. Reject relocatable data in external PIEs.
pub fn compute_stripped_program_hash_blake(
    program: &StrippedProgram,
) -> Result<Felt, ProgramHashError> {
    let mut data = Vec::with_capacity(3 + program.builtins.len() + program.data.len());
    data.extend([
        Felt::from(BOOTLOADER_VERSION),
        Felt::from(program.main),
        Felt::from(program.builtins.len()),
    ]);
    data.extend(program.builtins.iter().map(|b| Felt::from_bytes_be_slice(b.to_str().as_bytes())));
    for entry in &program.data {
        data.push(*entry.get_int_ref().ok_or(VmProgramHashError::InvalidProgramData)?);
    }
    Ok(Blake2Felt252::encode_felt252_data_and_calc_blake_hash(&data))
}

pub fn compute_os_program_hash() -> Result<Felt, ProgramHashError> {
    compute_program_hash_blake(&OS_PROGRAM)
}

pub fn compute_virtual_os_program_hash() -> Result<Felt, ProgramHashError> {
    compute_program_hash_blake(&VIRTUAL_OS_PROGRAM)
}

pub fn compute_aggregator_program_hash() -> Result<AggregatorHash, ProgramHashError> {
    let hash = compute_program_hash_blake(&AGGREGATOR_PROGRAM)?;
    Ok(AggregatorHash {
        with_prefix: Blake2Felt252::encode_felt252_data_and_calc_blake_hash(&[
            Felt::from_bytes_be(&pad_to_32_bytes(b"AGGREGATOR")),
            hash,
        ]),
        without_prefix: hash,
    })
}
