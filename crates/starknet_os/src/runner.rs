use apollo_starknet_os_program::{
    AGGREGATOR_PROGRAM,
    LEGACY_STORAGE_OS_PROGRAM,
    OS_PROGRAM,
    PROGRAM_HASHES,
    VIRTUAL_OS_PROGRAM,
};
use blockifier::blockifier_versioned_constants::{
    VERSIONED_CONSTANTS_V0_14_3,
    VERSIONED_CONSTANTS_V0_14_3_LEGACY_STORAGE,
    VersionedConstants,
};
use blockifier::execution::contract_class::TrackedResource;
use blockifier::state::state_api::StateReader;
use cairo_vm::cairo_run::CairoRunConfig;
use cairo_vm::hint_processor::hint_processor_definition::HintProcessor;
use cairo_vm::types::builtin_name::BuiltinName;
use cairo_vm::types::layout_name::LayoutName;
use cairo_vm::types::program::Program;
use cairo_vm::vm::runners::cairo_pie::{
    BuiltinAdditionalData,
    CairoPie,
    OutputBuiltinAdditionalData,
};
use cairo_vm::vm::runners::cairo_runner::CairoRunner;
use starknet_types_core::felt::Felt;

use crate::errors::StarknetOsError;
use crate::hint_processor::aggregator_hint_processor::{AggregatorHintProcessor, AggregatorInput};
use crate::hint_processor::common_hint_processor::CommonHintProcessor;
use crate::hint_processor::panicking_state_reader::PanickingStateReader;
use crate::hint_processor::snos_hint_processor::SnosHintProcessor;
use crate::hints::hint_implementation::output::OUTPUT_ATTRIBUTE_FACT_TOPOLOGY;
use crate::io::os_input::{OsBlockInput, OsHints, OsInputError, StarknetOsInput};
use crate::io::os_output::{StarknetAggregatorRunnerOutput, StarknetOsRunnerOutput};
use crate::io::virtual_os_output::VirtualOsRunnerOutput;
use crate::metrics::{AggregatorMetrics, OsMetrics};
use crate::vm_utils::vm_error_with_code_snippet;

pub const DEFAULT_OS_LAYOUT: LayoutName = LayoutName::all_cairo;

pub struct RunnerReturnObject {
    pub raw_output: Vec<Felt>,
    pub cairo_pie: CairoPie,
    pub cairo_runner: CairoRunner,
}

// TODO(Aner): replace the return type with Result<StarknetRunnerOutput,...>
// TODO(Aner): Make generic (CommonHintProcessor trait) depend on testing flag.
pub(crate) fn run_program<HP: HintProcessor + CommonHintProcessor>(
    layout: LayoutName,
    program: &Program,
    hint_processor: &mut HP,
) -> Result<RunnerReturnObject, StarknetOsError> {
    // Init CairoRunConfig.
    // Cairo PIE construction reads the VM's segmented memory directly. Building dense relocated
    // memory here only duplicates the completed VM state and causes a large end-of-run RSS spike.
    let cairo_run_config = CairoRunConfig { layout, relocate_mem: false, ..Default::default() };
    let allow_missing_builtins = cairo_run_config.allow_missing_builtins.unwrap_or(false);

    // Init cairo runner.
    let mut cairo_runner = CairoRunner::new(
        program,
        cairo_run_config.layout,
        cairo_run_config.dynamic_layout_params,
        cairo_run_config.proof_mode,
        cairo_run_config.trace_enabled,
        cairo_run_config.disable_trace_padding,
    )?;

    // Init the Cairo VM.
    let end = cairo_runner.initialize(allow_missing_builtins)?;

    // Run the Cairo VM.
    cairo_runner
        .run_until_pc(end, hint_processor)
        .map_err(|err| Box::new(vm_error_with_code_snippet(&cairo_runner, err)))?;

    // End the Cairo VM run.
    let disable_finalize_all = false;
    cairo_runner.end_run(
        cairo_run_config.disable_trace_padding,
        disable_finalize_all,
        hint_processor,
        cairo_run_config.fill_holes,
    )?;

    if cairo_run_config.proof_mode {
        cairo_runner.finalize_segments()?;
    }

    let raw_output = crate::io::os_output::get_run_output(&cairo_runner.vm)?;

    cairo_runner.vm.verify_auto_deductions().map_err(StarknetOsError::VirtualMachineError)?;
    cairo_runner
        .read_return_values(allow_missing_builtins)
        .map_err(StarknetOsError::RunnerError)?;
    cairo_runner
        .relocate(cairo_run_config.relocate_mem, cairo_run_config.relocate_trace)
        .map_err(|e| StarknetOsError::VirtualMachineError(e.into()))?;

    #[cfg(any(test, feature = "testing"))]
    crate::test_utils::validations::validate_builtins(&mut cairo_runner);

    // Parse the Cairo VM output.
    let cairo_pie = cairo_runner.get_cairo_pie().map_err(StarknetOsError::RunnerError)?;
    Ok(RunnerReturnObject { raw_output, cairo_pie, cairo_runner })
}

/// A proof worker must use the same storage prices for replay and Cairo execution.
/// Select a compiled program, never a caller-supplied program hash.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StoragePricing {
    #[default]
    Standard,
    Legacy,
}

impl StoragePricing {
    pub fn for_constants(constants: Option<&VersionedConstants>) -> Result<Self, OsInputError> {
        let Some(constants) = constants else { return Ok(Self::Standard) };
        if constants.os_constants == VERSIONED_CONSTANTS_V0_14_3.os_constants {
            Ok(Self::Standard)
        } else if constants.os_constants == VERSIONED_CONSTANTS_V0_14_3_LEGACY_STORAGE.os_constants
        {
            Ok(Self::Legacy)
        } else {
            Err(OsInputError::UnsupportedOsConstants)
        }
    }

    pub(crate) fn constants(self) -> &'static VersionedConstants {
        match self {
            Self::Standard => &VERSIONED_CONSTANTS_V0_14_3,
            Self::Legacy => &VERSIONED_CONSTANTS_V0_14_3_LEGACY_STORAGE,
        }
    }

    pub fn program_hash(self) -> Felt {
        match self {
            Self::Standard => PROGRAM_HASHES.os,
            Self::Legacy => PROGRAM_HASHES.os_legacy_storage,
        }
    }

    pub fn program(self) -> &'static Program {
        match self {
            Self::Standard => &OS_PROGRAM,
            Self::Legacy => &LEGACY_STORAGE_OS_PROGRAM,
        }
    }
}

pub fn run_os<S: StateReader>(
    layout: LayoutName,
    os_hints: OsHints,
    state_readers: Vec<S>,
) -> Result<StarknetOsRunnerOutput, StarknetOsError> {
    run_os_with_pricing(layout, os_hints, state_readers, StoragePricing::Standard)
}

fn run_os_with_pricing<S: StateReader>(
    layout: LayoutName,
    OsHints {
        os_hints_config,
        os_input: StarknetOsInput { os_block_inputs, deprecated_compiled_classes, compiled_classes },
    }: OsHints,
    state_readers: Vec<S>,
    pricing: StoragePricing,
) -> Result<StarknetOsRunnerOutput, StarknetOsError> {
    let program = pricing.program();
    let mut snos_hint_processor = SnosHintProcessor::new(
        program,
        os_hints_config,
        os_block_inputs.iter().collect(),
        deprecated_compiled_classes,
        compiled_classes,
        state_readers,
    )?;

    // The syscall hint writes the remaining gas before Cairo validates the same amount.
    snos_hint_processor.storage_pricing = pricing;

    // Run the OS program.
    let runner_output = run_program(layout, program, &mut snos_hint_processor)?;
    generate_os_output(runner_output, snos_hint_processor)
}

fn generate_os_output(
    mut runner_output: RunnerReturnObject,
    mut snos_hint_processor: SnosHintProcessor<'_, impl StateReader>,
) -> Result<StarknetOsRunnerOutput, StarknetOsError> {
    let BuiltinAdditionalData::Output(OutputBuiltinAdditionalData {
        attributes: output_attributes,
        ..
    }) = runner_output
        .cairo_pie
        .additional_data
        .0
        .get(&BuiltinName::output)
        .expect("Output builtin should be present in the CairoPie.")
    else {
        panic!("Output builtin additional data should be of type OutputBuiltinAdditionalData.")
    };

    let is_onchain_kzg_da = !snos_hint_processor.os_hints_config.full_output
        && snos_hint_processor.os_hints_config.use_kzg_da;
    if is_onchain_kzg_da {
        assert!(output_attributes.is_empty(), "No attributes should be added in KZG mode.");
    } else {
        assert!(
            output_attributes.contains_key(OUTPUT_ATTRIBUTE_FACT_TOPOLOGY),
            "{OUTPUT_ATTRIBUTE_FACT_TOPOLOGY:?} is missing.",
        );
    }

    Ok(StarknetOsRunnerOutput {
        raw_os_output: runner_output.raw_output,
        cairo_pie: runner_output.cairo_pie,
        da_segment: snos_hint_processor.get_da_segment().take(),
        metrics: OsMetrics::new(&mut runner_output.cairo_runner, &snos_hint_processor)?,
        #[cfg(any(test, feature = "testing"))]
        committed_data_finalizations: snos_hint_processor.committed_finalizations.clone(),
        #[cfg(any(test, feature = "testing"))]
        txs_trace: snos_hint_processor
            .get_current_execution_helper()
            .unwrap()
            .os_logger
            .get_txs()
            .clone(),
        #[cfg(any(test, feature = "testing"))]
        unused_hints: snos_hint_processor.get_unused_hints(),
    })
}

/// Run the OS with a "stateless" state reader - panics if the state is accessed for data that was
/// not pre-loaded as part of the input.
pub fn run_os_stateless(
    layout: LayoutName,
    os_hints: OsHints,
) -> Result<StarknetOsRunnerOutput, StarknetOsError> {
    run_os_stateless_with_pricing(layout, os_hints, StoragePricing::Standard)
}

pub fn run_os_stateless_with_pricing(
    layout: LayoutName,
    os_hints: OsHints,
    pricing: StoragePricing,
) -> Result<StarknetOsRunnerOutput, StarknetOsError> {
    let n_blocks = os_hints.os_input.os_block_inputs.len();
    run_os_with_pricing(layout, os_hints, vec![PanickingStateReader; n_blocks], pricing)
}

/// Run the Aggregator.
pub fn run_aggregator(
    layout: LayoutName,
    aggregator_input: AggregatorInput,
) -> Result<StarknetAggregatorRunnerOutput, StarknetOsError> {
    // Create the aggregator hint processor.
    let mut aggregator_hint_processor =
        AggregatorHintProcessor::new(&AGGREGATOR_PROGRAM, aggregator_input);

    let mut runner_output =
        run_program(layout, &AGGREGATOR_PROGRAM, &mut aggregator_hint_processor)?;

    Ok(StarknetAggregatorRunnerOutput {
        aggregator_output: runner_output.raw_output,
        cairo_pie: runner_output.cairo_pie,
        metrics: AggregatorMetrics::new(&mut runner_output.cairo_runner)?,
        #[cfg(any(test, feature = "testing"))]
        unused_hints: aggregator_hint_processor.get_unused_hints(),
    })
}

/// Validates that all tracked resources in all execution infos are SierraGas.
/// Called before execution to provide informative error message.
fn validate_tracked_resources(os_block_inputs: &[OsBlockInput]) -> Result<(), StarknetOsError> {
    for block_input in os_block_inputs {
        for tx_execution_info in block_input.tx_execution_infos.iter() {
            for call_info in tx_execution_info.call_info_iter() {
                if call_info.tracked_resource != TrackedResource::SierraGas {
                    return Err(StarknetOsError::InvalidTrackedResource {
                        expected: TrackedResource::SierraGas,
                        actual: call_info.tracked_resource,
                    });
                }
            }
        }
    }
    Ok(())
}

/// Runs the virtual OS.
pub fn run_virtual_os(
    OsHints {
        os_hints_config,
        os_input: StarknetOsInput { os_block_inputs, deprecated_compiled_classes, compiled_classes },
    }: OsHints,
) -> Result<VirtualOsRunnerOutput, StarknetOsError> {
    // Validate that all tracked resources are SierraGas.
    validate_tracked_resources(&os_block_inputs)?;

    // Create the hint processor - reuse the SNOS hint processor with the virtual OS program.
    let mut snos_hint_processor = SnosHintProcessor::new(
        &VIRTUAL_OS_PROGRAM,
        os_hints_config,
        os_block_inputs.iter().collect(),
        deprecated_compiled_classes,
        compiled_classes,
        vec![PanickingStateReader; os_block_inputs.len()],
    )?;

    // Run the virtual OS program.
    let runner_output =
        run_program(DEFAULT_OS_LAYOUT, &VIRTUAL_OS_PROGRAM, &mut snos_hint_processor)?;

    Ok(VirtualOsRunnerOutput {
        raw_output: runner_output.raw_output,
        cairo_pie: runner_output.cairo_pie,
    })
}

#[cfg(test)]
mod storage_pricing_tests {
    use apollo_starknet_os_program::program_hash::compute_program_hash_blake;
    use blockifier::blockifier_versioned_constants::VERSIONED_CONSTANTS_V0_14_2;

    use super::*;

    #[test]
    fn matches_storage_pricing_to_compiled_programs() {
        assert!(StoragePricing::for_constants(Some(&VERSIONED_CONSTANTS_V0_14_2)).is_err());
        assert_eq!(StoragePricing::for_constants(None).unwrap(), StoragePricing::Standard);
        for (constants, expected, read, write) in [
            (&*VERSIONED_CONSTANTS_V0_14_3, StoragePricing::Standard, 24070, 59970),
            (&*VERSIONED_CONSTANTS_V0_14_3_LEGACY_STORAGE, StoragePricing::Legacy, 18070, 44970),
        ] {
            let pricing = StoragePricing::for_constants(Some(constants)).unwrap();
            assert_eq!(pricing, expected);
            assert_eq!(
                pricing.program_hash(),
                compute_program_hash_blake(pricing.program()).unwrap()
            );
            let costs = &constants.os_constants.gas_costs.syscalls;
            assert_eq!(costs.storage_read.base_syscall_cost(), read);
            assert_eq!(costs.storage_write.base_syscall_cost(), write);
            assert_eq!(constants.os_constants.execute_max_sierra_gas.0, 1_110_000_000);
        }
    }
}
