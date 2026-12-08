use std::sync::Arc;

use blockifier::execution::syscalls::committed_data::{
    CommittedDataReadSet,
    CommittedDataWitness,
    CommittedDataWitnesses,
    read_values_shared,
    resources_gas,
};
use blockifier::execution::syscalls::vm_syscall_utils::SyscallSelector;
use blockifier::test_utils::dict_state_reader::DictStateReader;
use blockifier::test_utils::get_const_syscall_resources;
use blockifier_test_utils::cairo_versions::{CairoVersion, RunnableCairo1};
use blockifier_test_utils::calldata::create_calldata;
use blockifier_test_utils::contracts::FeatureContract;
use starknet_api::{calldata, invoke_tx_args};
use starknet_types_core::felt::Felt;

use crate::test_manager::{TestBuilder, TestRunner};

fn witness(value: Felt, index: u32, height: usize) -> CommittedDataWitness {
    witness_for_key(value, Felt::from(index), height)
}

fn witness_for_key(value: Felt, key: Felt, height: usize) -> CommittedDataWitness {
    use blockifier::execution::syscalls::committed_data::CommittedDataSet;
    let mut entries = vec![(key, value)];
    for bit in 0..height {
        let mut bytes = key.to_bytes_be();
        bytes[31 - bit / 8] ^= 1 << (bit % 8);
        entries.push((Felt::from_bytes_be(&bytes), Felt::from(bit + 100)));
    }
    CommittedDataSet::new(entries).unwrap().lookup_witness(key)
}

async fn prepare() -> TestRunner<DictStateReader> {
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, readers) = TestBuilder::create_standard([
        (contract, calldata![Felt::ZERO, Felt::ZERO]),
        (contract, calldata![Felt::ZERO, Felt::ZERO]),
    ])
    .await;
    assert_ne!(readers[0], readers[1]);
    builder.os_hints_config.full_output = true;
    let mut witnesses = vec![
        witness(Felt::MAX, 499_999, 19),
        witness(Felt::from(54_321_u32), 17_777, 15),
        witness(Felt::from(42_u32), 0, 0),
        witness(Felt::from(150_u32), 0, 15),
        witness(Felt::from(190_u32), 0, 19),
    ];
    witnesses.extend(
        (1..=19).map(|height| witness(Felt::from(1000 + height), (1_u32 << height) - 1, height)),
    );
    witnesses.extend(
        [31, 64, 127, 128, 250, 251].map(|height| witness(Felt::from(2000 + height), 0, height)),
    );
    witnesses.push(witness_for_key(Felt::ONE, Felt::TWO.pow(251_u32) - Felt::ONE, 251));
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(witnesses.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = witnesses.clone();
    // Both contracts consume the same roots and witnesses without reader configuration.
    // Each stores its trusted root and result; private value/path data does not become storage/DA.
    for w in &witnesses {
        for reader in readers {
            let calldata = create_calldata(reader, "test_storage_write", &[Felt::from(45), w.root]);
            builder.add_funded_account_invoke(invoke_tx_args! { calldata });
            let calldata = create_calldata(reader, "test_committed_data_read", &[w.key, w.value]);
            builder.add_funded_account_invoke(invoke_tx_args! { calldata });
        }
    }
    builder.build().await
}

fn collect_profiled_committed_data_calls<'a>(
    trace: &'a serde_json::Value,
    calls: &mut Vec<&'a serde_json::Value>,
) {
    match trace {
        serde_json::Value::Array(values) => {
            for value in values {
                collect_profiled_committed_data_calls(value, calls);
            }
        }
        serde_json::Value::Object(object) => {
            if object.get("committed_request").is_some_and(|request| !request.is_null()) {
                calls.push(trace);
            }
            for value in object.values() {
                collect_profiled_committed_data_calls(value, calls);
            }
        }
        _ => {}
    }
}

/// Compare the executed OS syscall, including its wrapper, with the same resources the
/// sequencer charges and reserves. Keep the ordinary CallContract allowance in both totals.
fn validate_read_resources(
    output: &starknet_os::io::os_output::StarknetOsRunnerOutput,
    witnesses: &CommittedDataWitnesses,
) -> Vec<usize> {
    use blockifier::blockifier_versioned_constants::VersionedConstants;
    use blockifier::bouncer::BuiltinWeights;
    use blockifier::utils::get_gas_cost_from_vm_resources;
    use starknet_api::versioned_constants_logic::VersionedConstantsTrait;
    let costs = &VersionedConstants::latest_constants().os_constants.gas_costs;
    let proving_costs = BuiltinWeights::default().gas_costs;
    let trace = serde_json::to_value(&output.txs_trace).unwrap();
    let mut measured_calls = Vec::new();
    collect_profiled_committed_data_calls(&trace, &mut measured_calls);
    let mut report = Vec::new();
    let mut heights = Vec::new();
    let cache = CommittedDataReadSet::default();
    for call in measured_calls {
        let measured = &call["resources"];
        let (root, keys): (Felt, Vec<Felt>) =
            serde_json::from_value(call["committed_request"].clone()).unwrap();
        assert_eq!(keys.len(), 1);
        let proof = witnesses.get(root, keys[0]).unwrap();
        let height = proof.siblings.len();
        let mut gas = u64::MAX;
        let (_, extension) = read_values_shared(
            true,
            witnesses,
            &cache,
            starknet_api::abi::abi_utils::selector_from_name("get_value").0,
            &[root, keys[0]],
            &mut gas,
            &mut None,
        )
        .unwrap();
        let poseidons =
            measured["builtin_instance_counter"]["poseidon_builtin"].as_u64().unwrap_or(0) as usize;
        let expected = &get_const_syscall_resources(SyscallSelector::CallContract) + &extension;
        heights.push(height);
        let steps = usize::try_from(measured["n_steps"].as_u64().unwrap()).unwrap();
        let range_checks = usize::try_from(
            measured["builtin_instance_counter"]["range_check_builtin"].as_u64().unwrap(),
        )
        .unwrap();
        assert!(
            steps <= expected.n_steps,
            "OS steps {steps} exceed bouncer bound {} at height {height}",
            expected.n_steps
        );
        assert!(
            range_checks
                <= expected.builtin_instance_counter
                    [&cairo_vm::types::builtin_name::BuiltinName::range_check],
            "OS range checks {range_checks} exceed bouncer bound at height {height}"
        );
        // OsLogger does not attribute holes per syscall. Check the whole PIE below,
        // rather than interpreting its placeholder zero as a measurement.
        assert!(
            poseidons
                == expected
                    .builtin_instance_counter
                    .get(&cairo_vm::types::builtin_name::BuiltinName::poseidon)
                    .copied()
                    .unwrap_or(0)
        );
        let actual: cairo_vm::vm::runners::cairo_runner::ExecutionResources =
            serde_json::from_value(measured.clone()).unwrap();
        let sierra = get_gas_cost_from_vm_resources(&actual, &costs.base, &costs.builtins);
        let sierra_bound = get_gas_cost_from_vm_resources(&expected, &costs.base, &costs.builtins);
        let proving = get_gas_cost_from_vm_resources(&actual, &costs.base, &proving_costs);
        let proving_bound = get_gas_cost_from_vm_resources(&expected, &costs.base, &proving_costs);
        assert!(sierra <= sierra_bound, "Sierra resource allowance at height {height}");
        assert!(proving <= proving_bound, "proving resource allowance at height {height}");
        report.push(serde_json::json!({
            "height": height, "actual": actual, "reserved": expected,
            "sierra": sierra, "sierra_bound": sierra_bound,
            "extra_sierra_charged": resources_gas(&extension),
            "proving": proving, "proving_bound": proving_bound,
        }));
    }
    // Conservatively charge *all* PIE holes, including unrelated transaction/state work,
    // against this fixture's read headroom. This avoids relying on per-syscall hole attribution.
    let hole_gas = output.cairo_pie.execution_resources.n_memory_holes as u64
        * costs.base.memory_hole_gas_cost;
    for (actual, bound) in [("sierra", "sierra_bound"), ("proving", "proving_bound")] {
        let used: u64 = report.iter().map(|row| row[actual].as_u64().unwrap()).sum();
        let reserved: u64 = report.iter().map(|row| row[bound].as_u64().unwrap()).sum();
        let weights = if actual == "sierra" { &costs.builtins } else { &proving_costs };
        let squash = get_gas_cost_from_vm_resources(
            output.committed_data_finalizations.last().unwrap(),
            &costs.base,
            weights,
        );
        assert!(
            used + squash + hole_gas <= reserved,
            "read budget including all PIE holes: {actual}"
        );
    }
    if let Some(path) = std::env::var_os("COMMITTED_DATA_RESOURCE_REPORT") {
        let report = serde_json::json!({
            "reads": report, "whole_pie": output.cairo_pie.execution_resources,
            "whole_pie_hole_gas": hole_gas,
        });
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    heights
}

#[tokio::test]
async fn committed_data_root_rotation_and_shared_reads_full_os_pie() {
    let runner = prepare().await;
    let witnesses = CommittedDataWitnesses::new(
        runner.os_hints.os_hints_config.committed_data_witnesses.clone(),
    )
    .unwrap();
    let output = runner.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let heights = validate_read_resources(&output.runner_output, &witnesses);
    assert_eq!(heights.len(), 62, "profile every committed-data read in the fixture");
    if let Some(path) = std::env::var_os("COMMITTED_DATA_POC_PIE_PATH") {
        output.runner_output.cairo_pie.write_zip_file(std::path::Path::new(&path), true).unwrap();
    }
    eprintln!(
        "CommittedData full OS PIE resources: {:?}",
        output.runner_output.cairo_pie.execution_resources
    );
}

#[tokio::test]
async fn committed_data_optional_witnesses_do_not_change_ordinary_execution() {
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let mut outputs = Vec::new();
    for (enabled, include_unused_witness) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let (mut builder, [reader]) =
            TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
        builder.initial_state.block_context.use_committed_data = enabled;
        builder.os_hints_config.use_committed_data = enabled;
        // Neither execution permission nor unused private inputs may alter ordinary blocks.
        if include_unused_witness {
            let witnesses = vec![witness(Felt::MAX, 0, 0)];
            builder.initial_state.block_context.committed_data_witnesses =
                Arc::new(CommittedDataWitnesses::new(witnesses.clone()).unwrap());
            builder.os_hints_config.committed_data_witnesses = witnesses;
        }
        let calldata =
            create_calldata(reader, "test_storage_write", &[Felt::from(45), Felt::from(123)]);
        builder.add_funded_account_invoke(invoke_tx_args! { calldata });
        let output = builder.build().await.run();
        output.perform_default_validations();
        output.runner_output.cairo_pie.run_validity_checks().unwrap();
        outputs.push(output.runner_output.raw_os_output);
    }
    for output in &outputs[1..] {
        assert_eq!(&outputs[0], output, "optional inputs must not change ordinary public output");
    }
}

#[tokio::test]
async fn committed_data_bad_witness_is_rejected_during_replay() {
    let mut runner = prepare().await;
    // Execution already succeeded with a valid host cache. Corrupt only SNOS's private hint input.
    runner.os_hints.os_hints_config.committed_data_witnesses[1].siblings[0].hash += Felt::ONE;
    let error = starknet_os::runner::run_os_stateless(
        starknet_os::runner::DEFAULT_OS_LAYOUT,
        runner.os_hints,
    )
    .expect_err("SNOS must reject a corrupt membership proof");
    let error = error.to_string();
    // Replay rejects it before choosing a gas result; the direct single-read test separately
    // checks that Cairo rejects forged hints even when Rust validation is bypassed.
    assert!(
        error.contains("Committed-data witness does not match its root"),
        "unexpected error: {error}"
    );
}

/// Complete 30k/500k maps exercise hashed felt keys and two root publications each.
/// Keep this self-contained integration in the regular suite so large-map replay cannot regress.
#[tokio::test]
async fn committed_data_full_500k_snapshot_os_pie() {
    use blockifier::execution::syscalls::committed_data::CommittedDataSet;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    let mut witnesses = Vec::new();
    let started = std::time::Instant::now();
    let mut expected_heights = Vec::new();
    use starknet_types_core::hash::{Poseidon, StarkHash};
    let key = |index: u128| {
        let mut bytes = Poseidon::hash_array(&[Felt::from(index)]).to_bytes_be();
        bytes[0] &= 7;
        Felt::from_bytes_be(&bytes)
    };
    for size in [30_000_u128, 500_000] {
        for epoch in 0..2_u128 {
            let tree = CommittedDataSet::new(
                (0..size)
                    .map(|index| (key(index), Felt::from(100_000_000 + index * 100 + epoch)))
                    .collect(),
            )
            .unwrap();
            let root = tree.root();
            eprintln!(
                "{size} entries, epoch {epoch}: root={root:#x}, elapsed={:?}",
                started.elapsed()
            );
            assert!(tree.witness(key(size)).is_none());
            let calldata = create_calldata(reader, "test_storage_write", &[Felt::from(45), root]);
            builder.add_funded_account_invoke(invoke_tx_args! { calldata });
            for index in [0_u128, 17, size / 2, size - 1] {
                let w = tree.witness(key(index)).unwrap();
                assert!(w.verify());
                let calldata =
                    create_calldata(reader, "test_committed_data_read", &[key(index), w.value]);
                builder.add_funded_account_invoke(invoke_tx_args! { calldata });
                expected_heights.push(w.siblings.len());
                witnesses.push(w);
            }
        }
    }
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(witnesses.clone()).unwrap());
    let pricing_witnesses = builder.initial_state.block_context.committed_data_witnesses.clone();
    builder.os_hints_config.committed_data_witnesses = witnesses;
    let output = builder.build().await.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let mut heights = validate_read_resources(&output.runner_output, &pricing_witnesses);
    heights.sort_unstable();
    expected_heights.sort_unstable();
    assert_eq!(heights.len(), expected_heights.len(), "profile every full-map read");
    if let Some(path) = std::env::var_os("COMMITTED_DATA_POC_PIE_PATH") {
        output.runner_output.cairo_pie.write_zip_file(std::path::Path::new(&path), true).unwrap();
    }
    eprintln!(
        "500k full OS resources: {:?}; wall={:?}",
        output.runner_output.cairo_pie.execution_resources,
        started.elapsed()
    );
}

#[tokio::test]
async fn committed_data_disabled_input_cannot_prove_a_successful_read() {
    let mut runner = prepare().await;
    runner.os_hints.os_hints_config.use_committed_data = false;
    let result = starknet_os::runner::run_os_stateless(
        starknet_os::runner::DEFAULT_OS_LAYOUT,
        runner.os_hints,
    );
    assert!(result.is_err(), "disabled OS must not authenticate a host-only special call");
}

#[tokio::test]
async fn committed_data_missing_witness_cannot_replay_a_successful_read() {
    let mut runner = prepare().await;
    runner.os_hints.os_hints_config.committed_data_witnesses.clear();
    let result = starknet_os::runner::run_os_stateless(
        starknet_os::runner::DEFAULT_OS_LAYOUT,
        runner.os_hints,
    );
    assert!(result.is_err(), "missing input must not authenticate a host-only value");
}

#[tokio::test]
async fn committed_data_full_os_output_aggregates_with_standard_config_hash() {
    use starknet_os::hint_processor::aggregator_hint_processor::{
        AggregatorInput,
        DataAvailability,
    };
    let runner = prepare().await;
    let chain_info = runner.os_hints.os_hints_config.chain_info.clone();
    let public_keys = runner.os_hints.os_hints_config.public_keys.clone();
    let output = runner.run();
    output.perform_default_validations();
    let child_config_hash =
        output.runner_output.get_os_output(None).unwrap().common_os_output.starknet_os_config_hash;
    let child = output.runner_output.raw_os_output;
    let mut bootloader =
        vec![Felt::ONE, Felt::from(child.len() + 2), apollo_starknet_os_program::PROGRAM_HASHES.os];
    bootloader.extend(child);
    let standard_config_hash = chain_info.compute_os_config_hash(public_keys.as_ref()).unwrap();
    assert_eq!(child_config_hash, standard_config_hash);
    let input = AggregatorInput {
        bootloader_output: Some(bootloader),
        full_output: true,
        debug_mode: false,
        chain_id: (&chain_info.chain_id).try_into().unwrap(),
        fee_token_address: chain_info.strk_fee_token_address.into(),
        public_keys,
        da: DataAvailability::CallData,
    };
    let result = starknet_os::runner::run_aggregator(
        cairo_vm::types::layout_name::LayoutName::all_cairo,
        input,
    )
    .unwrap();
    result.cairo_pie.run_validity_checks().unwrap();
}

#[tokio::test]
async fn committed_data_invalid_requests_produce_provable_reverts_without_witnesses() {
    use blockifier::execution::syscalls::committed_data::COMMITTED_DATA_ADDRESS;
    use starknet_api::abi::abi_utils::selector_from_name;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    for (selector, args) in [
        (Felt::ZERO, vec![Felt::ZERO, Felt::ZERO]),
        (selector_from_name("get_value").0, vec![Felt::ZERO]),
        (selector_from_name("get_values").0, vec![Felt::ZERO, Felt::ZERO]),
        (selector_from_name("get_values").0, vec![Felt::ZERO, Felt::TWO, Felt::ZERO]),
        (selector_from_name("get_values").0, vec![Felt::ZERO; 1027]),
    ] {
        let mut raw = vec![COMMITTED_DATA_ADDRESS, selector, Felt::from(args.len())];
        raw.extend(args);
        let calldata = create_calldata(reader, "test_call_contract", &raw);
        let tx = builder.create_funded_account_invoke(invoke_tx_args! { calldata });
        builder.add_invoke_tx(tx, Some(String::new()), None);
    }
    let output = builder.build().await.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
}

#[tokio::test]
async fn committed_data_virtual_os_uses_standard_config_hash() {
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard_virtual([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    // Virtual OS accepts a single invoke and must use the ordinary config hash.
    let calldata = create_calldata(reader, "test_storage_read", &[Felt::from(45)]);
    builder.add_funded_account_invoke(invoke_tx_args! { calldata });
    builder.build().await.run_virtual_and_validate();
}

/// Real OS replay of batches, including zero/full-width values, duplicates and the maximum ABI
/// size.
#[tokio::test]
async fn committed_data_batches_match_os_and_bound_resources() {
    use blockifier::execution::syscalls::committed_data::{
        COMMITTED_DATA_ADDRESS,
        CommittedDataBatchProof,
        CommittedDataSet,
    };
    use starknet_api::abi::abi_utils::selector_from_name;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    builder.os_hints_config.full_output = true;
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    let tree = CommittedDataSet::new(vec![
        (Felt::ZERO, Felt::MAX),
        (Felt::TWO.pow(251_u32) - Felt::ONE, Felt::ONE),
    ])
    .unwrap();
    // Synthetic paths cover singleton and full-felt bit boundaries without constructing
    // adversarially large maps. The paired benchmark separately uses distinct real-map keys.
    let paths: Vec<_> = [0, 2, 15, 19, 63, 64, 127, 128, 249, 250, 251]
        .into_iter()
        .map(|height| witness_for_key(Felt::MAX, Felt::TWO.pow(251_u32) - Felt::ONE, height))
        .collect();
    let mut witnesses = vec![
        tree.witness(Felt::ZERO).unwrap(),
        tree.witness(Felt::TWO.pow(251_u32) - Felt::ONE).unwrap(),
    ];
    witnesses.extend(paths.iter().cloned());
    let sparse = CommittedDataSet::new(
        (0..300).map(|i| (Felt::from(i * 7919), Felt::from(i + 1))).collect(),
    )
    .unwrap();
    witnesses.extend(sparse.entries().iter().map(|(key, _)| sparse.witness(*key).unwrap()));
    // Warming one of two adjacent small leaves loses two discounts without saving a hash.
    let adjacent =
        CommittedDataSet::new(vec![(Felt::ZERO, Felt::ONE), (Felt::ONE, Felt::TWO)]).unwrap();
    witnesses.extend([Felt::ZERO, Felt::ONE, Felt::THREE].map(|key| adjacent.lookup_witness(key)));
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(witnesses.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = witnesses.clone();
    let pricing_witnesses = CommittedDataWitnesses::new(witnesses).unwrap();
    let mut depths =
        vec![(1, 1), (3, 1), (100, 1), (150, 1), (1024, 1), (1024, 0), (150, 19), (2, 251)];
    depths.extend(paths.iter().map(|path| (1, path.siblings.len())));
    let mut cases: Vec<_> = depths
        .into_iter()
        .map(|(count, height)| {
            let root = if height == 1 {
                tree.root()
            } else {
                paths.iter().find(|p| p.siblings.len() == height).unwrap().root
            };
            let keys: Vec<_> = (0..count)
                .map(|i| {
                    if height != 1 || i % 2 == 0 {
                        Felt::TWO.pow(251_u32) - Felt::ONE
                    } else {
                        Felt::ZERO
                    }
                })
                .collect();
            (root, keys, if height == 1 { count.min(2) } else { 1 }, height)
        })
        .collect();
    for keys in
        [vec![Felt::ZERO], vec![Felt::ZERO, Felt::ONE, Felt::THREE], vec![Felt::ZERO, Felt::ONE]]
    {
        cases.push((adjacent.root(), keys, 0, 0));
    }
    // Separate invokes in the same block: 200 cold, 100 fully overlapping,
    // then 50 overlapping + 50 new keys in the same root.
    for range in [0..200, 0..100, 150..250] {
        let keys = range.map(|i: usize| sparse.entries()[i].0).collect::<Vec<_>>();
        cases.push((sparse.root(), keys, 0, 0));
    }
    for count in [100, 150, 1024] {
        let keys: Vec<_> =
            (0..count).map(|i| sparse.entries()[(i * 17) % sparse.entries().len()].0).collect();
        let proof = CommittedDataBatchProof::from_dataset(&sparse, &keys).unwrap();
        cases.push((sparse.root(), keys, proof.unique_leaves(), proof.branches));
    }
    for (root, keys, _, _) in &cases {
        let mut args = vec![*root, Felt::from(keys.len())];
        args.extend(keys);
        let mut raw = vec![
            COMMITTED_DATA_ADDRESS,
            selector_from_name("get_values").0,
            Felt::from(args.len()),
        ];
        raw.extend(args);
        builder.add_funded_account_invoke(
            invoke_tx_args! {calldata: create_calldata(reader, "test_call_contract", &raw)},
        );
    }
    let output = builder.build().await.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let trace = serde_json::to_value(&output.runner_output.txs_trace).unwrap();
    fn collect(value: &serde_json::Value, calls: &mut Vec<serde_json::Value>) {
        match value {
            serde_json::Value::Array(values) => {
                for value in values {
                    collect(value, calls);
                }
            }
            serde_json::Value::Object(object) => {
                if object.get("committed_request").is_some_and(|request| !request.is_null()) {
                    calls.push(object["resources"].clone());
                }
                for value in object.values() {
                    collect(value, calls);
                }
            }
            _ => {}
        }
    }
    let mut calls = Vec::new();
    collect(&trace, &mut calls);
    assert_eq!(calls.len(), cases.len());
    use cairo_vm::vm::runners::cairo_runner::ExecutionResources;
    let mut actual = ExecutionResources::default();
    let mut reserved = ExecutionResources::default();
    let cache = CommittedDataReadSet::default();
    let mut seen = std::collections::HashSet::new();
    let mut cold_calls = 0;
    for (profile, (root, keys, _, _)) in calls.iter().zip(cases) {
        let before = seen.len();
        seen.extend(keys.iter().map(|key| (root, *key)));
        let cold = seen.len() > before;
        cold_calls += usize::from(cold);
        let profile: ExecutionResources = serde_json::from_value(profile.clone()).unwrap();
        let hash_builtin = cairo_vm::types::builtin_name::BuiltinName::poseidon;
        assert_eq!(
            profile.builtin_instance_counter.get(&hash_builtin).copied().unwrap_or(0) > 0,
            cold
        );
        actual += &profile;
        let mut calldata = vec![root, Felt::from(keys.len())];
        calldata.extend_from_slice(&keys);
        let mut gas = u64::MAX;
        let (_, extra) = read_values_shared(
            true,
            &pricing_witnesses,
            &cache,
            selector_from_name("get_values").0,
            &calldata,
            &mut gas,
            &mut None,
        )
        .unwrap();
        assert_eq!(
            profile.builtin_instance_counter.get(&hash_builtin).copied().unwrap_or(0),
            extra.builtin_instance_counter.get(&hash_builtin).copied().unwrap_or(0),
        );
        if root == sparse.root() {
            eprintln!(
                "sparse keys={} cold={} debit={} actual={profile:?}",
                keys.len(),
                seen.len() - before,
                u64::MAX - gas
            );
        }
        reserved += &(&get_const_syscall_resources(SyscallSelector::CallContract) + &extra);
    }
    // The cold proofs are inside the syscall profiles. Only the final dictionary
    // squash runs outside them and must be added to the measured work.
    let phases = &output.runner_output.committed_data_finalizations;
    assert_eq!(phases.len(), cold_calls + 1);
    assert!(cold_calls < calls.len());
    actual += phases.last().unwrap();
    // Conservatively include every PIE memory hole, including ordinary contract bytecode.
    actual.n_memory_holes = output.runner_output.cairo_pie.execution_resources.n_memory_holes;
    assert!(actual.n_steps <= reserved.n_steps);
    assert!(actual.n_memory_holes <= reserved.n_memory_holes);
    for (builtin, count) in &actual.builtin_instance_counter {
        assert!(
            *count <= reserved.builtin_instance_counter.get(builtin).copied().unwrap_or(0),
            "under-reserved {builtin:?}: actual={actual:?} reserved={reserved:?}"
        );
    }
    let constants =
        blockifier::blockifier_versioned_constants::VersionedConstants::create_for_testing();
    let gas = &constants.os_constants.gas_costs;
    let proving = blockifier::bouncer::BuiltinWeights::default().gas_costs;
    for costs in [&gas.builtins, &proving] {
        let actual_gas =
            blockifier::utils::get_gas_cost_from_vm_resources(&actual, &gas.base, costs);
        let reserved_gas =
            blockifier::utils::get_gas_cost_from_vm_resources(&reserved, &gas.base, costs);
        assert!(
            actual_gas <= reserved_gas,
            "call plus finalization: {actual:?}, reservation: {reserved:?}"
        );
    }
    if let Some(path) = std::env::var_os("COMMITTED_DATA_BATCH_PIE_PATH") {
        output.runner_output.cairo_pie.write_zip_file(std::path::Path::new(&path), true).unwrap();
    }
    eprintln!("committed-data call plus finalization actual={actual:?} reserved={reserved:?}");
}

/// Six successful reads per block share one proof. Omitted reverts cannot warm the cache.
#[rstest::rstest]
#[case::legacy_input(false)]
#[case::per_block_input(true)]
#[tokio::test]
async fn committed_data_shared_reads_follow_reverts_and_block_boundaries(
    #[case] per_block_input: bool,
) {
    use blockifier::execution::syscalls::committed_data::CommittedDataSet;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    let tree =
        CommittedDataSet::new((0..16).map(|key| (Felt::from(key), Felt::from(key + 7))).collect())
            .unwrap();
    let witnesses = vec![tree.witness(Felt::ONE).unwrap()];
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(witnesses.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = witnesses;
    for block in 0..2 {
        if block != 0 {
            builder.move_to_next_block();
        }
        for must_revert in [true, false, false] {
            let calldata = create_calldata(
                reader,
                "test_committed_data_catch",
                &[
                    tree.root(),
                    Felt::ONE,
                    Felt::ONE,
                    Felt::from(u8::from(must_revert)),
                    Felt::from(3),
                ],
            );
            let tx = builder.create_funded_account_invoke(invoke_tx_args! { calldata });
            builder.add_invoke_tx(tx, must_revert.then(String::new), None);
        }
    }
    let mut runner = builder.build().await;
    if per_block_input {
        let witnesses =
            std::mem::take(&mut runner.os_hints.os_hints_config.committed_data_witnesses);
        for block in &mut runner.os_hints.os_input.os_block_inputs {
            block.committed_data_witnesses = witnesses.clone();
        }
    }
    let output = runner.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let trace = serde_json::to_value(&output.runner_output.txs_trace).unwrap();
    let mut calls = Vec::new();
    collect_profiled_committed_data_calls(&trace, &mut calls);
    // txs_trace exposes only the final block. The phase list spans both.
    assert_eq!(calls.len(), 6);
    for (i, call) in calls.iter().enumerate() {
        let hashes =
            call["resources"]["builtin_instance_counter"]["poseidon_builtin"].as_u64().unwrap_or(0);
        assert_eq!(hashes > 0, i == 0, "unexpected proof work at read {i}");
    }
    // One cold proof and one dictionary squash in each block.
    let phases = &output.runner_output.committed_data_finalizations;
    assert_eq!(phases.len(), 4);
    let hash_builtin = cairo_vm::types::builtin_name::BuiltinName::poseidon;
    for (i, phase) in phases.iter().enumerate() {
        assert_eq!(phase.builtin_instance_counter[&hash_builtin] > 0, i % 2 == 0);
    }
}

/// Zero-default reads execute in Cairo across blocks, including repeated mixed batches.
#[tokio::test]
async fn committed_data_absence_returns_zero_across_blocks() {
    use blockifier::execution::syscalls::committed_data::{
        COMMITTED_DATA_ADDRESS,
        CommittedDataSet,
    };
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    let tree = CommittedDataSet::new(vec![
        (Felt::ZERO, Felt::ZERO),
        (Felt::TWO.pow(251_u32) - Felt::ONE, Felt::ONE),
    ])
    .unwrap();
    let proofs = vec![
        tree.lookup_witness(Felt::ZERO),
        tree.lookup_witness(Felt::ONE),
        tree.lookup_witness(Felt::TWO),
        tree.lookup_witness(Felt::TWO.pow(251_u32) - Felt::ONE),
    ];
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(proofs.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = proofs;
    for block in 0..2 {
        if block != 0 {
            builder.move_to_next_block();
        }
        let calldata = create_calldata(
            COMMITTED_DATA_ADDRESS.try_into().unwrap(),
            "get_value",
            &[tree.root(), Felt::ONE],
        );
        let tx = builder.create_funded_account_invoke(invoke_tx_args! { calldata });
        builder.add_invoke_tx(tx, None, None);
        let calldata =
            create_calldata(reader, "test_committed_data_catch_single", &[tree.root(), Felt::ONE]);
        builder.add_funded_account_invoke(invoke_tx_args! { calldata });
        for keys in [
            vec![Felt::ONE, Felt::TWO], // Both absent keys require authenticated evidence.
            vec![Felt::ONE; 1024],
            [vec![Felt::ZERO; 1023], vec![Felt::ONE]].concat(),
            vec![Felt::ONE],
            vec![Felt::ZERO, Felt::ONE, Felt::TWO.pow(251_u32) - Felt::ONE],
            vec![Felt::ZERO, Felt::TWO.pow(251_u32) - Felt::ONE, Felt::ONE],
            vec![Felt::ZERO, Felt::ZERO, Felt::ONE],
        ] {
            let mut args = vec![tree.root(), Felt::from(keys.len())];
            args.extend(keys);
            args.extend([Felt::ZERO, Felt::THREE]); // Repeat successful zero-default reads.
            let calldata = create_calldata(reader, "test_committed_data_catch", &args);
            builder.add_funded_account_invoke(invoke_tx_args! { calldata });
        }
    }
    let runner = builder.build().await;
    let receipts: Vec<_> = runner.os_hints.os_input.os_block_inputs.iter().flat_map(|block| {
        block.tx_execution_infos.iter().map(|tx| serde_json::json!({
            "gas": tx.total_gas, "reverted": tx.revert_error.is_some(), "resources": tx.actual_resources,
        }))
    }).collect();
    eprintln!("ABSENCE_RECEIPTS {}", serde_json::to_string(&receipts).unwrap());
    let charged_l2: u64 = runner
        .os_hints
        .os_input
        .os_block_inputs
        .iter()
        .flat_map(|block| &block.tx_execution_infos)
        .map(|tx| tx.total_gas.l2_gas.0)
        .sum();
    let output = runner.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let constants =
        blockifier::blockifier_versioned_constants::VersionedConstants::create_for_testing();
    let gas = &constants.os_constants.gas_costs;
    // Output cells are DA, not Cairo-1 execution builtins; receipts price DA separately.
    // Keep every execution step, memory hole and supported builtin in this L2 comparison.
    let mut execution = output.runner_output.cairo_pie.execution_resources.clone();
    execution.builtin_instance_counter.remove(&cairo_vm::types::builtin_name::BuiltinName::output);
    let actual_l2 =
        blockifier::utils::get_gas_cost_from_vm_resources(&execution, &gas.base, &gas.builtins);
    eprintln!("ABSENCE_WHOLE_PIE actual_l2={actual_l2} charged_l2={charged_l2}");
    assert!(
        actual_l2 <= charged_l2,
        "OS execution including all memory holes must fit charged L2 gas"
    );
    eprintln!(
        "Non-membership full OS resources: {:?}",
        output.runner_output.cairo_pie.execution_resources
    );
    if let Ok(directory) = std::env::var("COMMITTED_DATA_ABSENCE_REPORT_DIR") {
        let directory = std::path::Path::new(&directory);
        std::fs::create_dir_all(directory).unwrap();
        output
            .runner_output
            .cairo_pie
            .write_zip_file(&directory.join("absence-cairo-pie.zip"), true)
            .unwrap();
        std::fs::write(directory.join("absence-resources.json"), serde_json::to_vec_pretty(&serde_json::json!({
            "receipts": receipts, "execution_l2_equivalent": actual_l2, "charged_l2": charged_l2,
            "resources": output.runner_output.cairo_pie.execution_resources,
        })).unwrap()).unwrap();
    }
}

/// L1 handlers use the same authenticated zero-default semantics.
#[tokio::test]
async fn committed_data_absence_in_l1_handler_proves() {
    use blockifier::execution::syscalls::committed_data::CommittedDataSet;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    let tree = CommittedDataSet::new(vec![(Felt::ZERO, Felt::ZERO)]).unwrap();
    let proofs = vec![tree.lookup_witness(Felt::ZERO), tree.lookup_witness(Felt::ONE)];
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(proofs.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = proofs;
    builder.add_l1_handler(
        reader,
        "l1_committed_data_catch",
        calldata![Felt::ONE, tree.root(), Felt::TWO, Felt::ZERO, Felt::ONE],
        None,
    );
    let output = builder.build().await.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
}

/// A maximum-size mixed batch retains membership sharing and pays for each absence path.
#[tokio::test]
async fn committed_data_absence_after_maximum_distinct_prefix_proves() {
    use blockifier::execution::syscalls::committed_data::CommittedDataSet;
    let contract = FeatureContract::TestContract(CairoVersion::Cairo1(RunnableCairo1::Casm));
    let (mut builder, [reader]) =
        TestBuilder::create_standard([(contract, calldata![Felt::ZERO, Felt::ZERO])]).await;
    let tree = CommittedDataSet::new(
        (0..1024).map(|index| (Felt::from(index * 2), Felt::from(index))).collect(),
    )
    .unwrap();
    let mut keys: Vec<_> = tree.entries().iter().take(1023).map(|entry| entry.0).collect();
    keys.push(Felt::ONE);
    let proofs: Vec<_> = keys.iter().map(|key| tree.lookup_witness(*key)).collect();
    builder.initial_state.block_context.use_committed_data = true;
    builder.os_hints_config.use_committed_data = true;
    builder.initial_state.block_context.committed_data_witnesses =
        Arc::new(CommittedDataWitnesses::new(proofs.clone()).unwrap());
    builder.os_hints_config.committed_data_witnesses = proofs;
    let mut args = vec![tree.root(), Felt::from(keys.len())];
    args.extend(keys);
    args.extend([Felt::ZERO, Felt::THREE]);
    builder.add_funded_account_invoke(invoke_tx_args! {
        calldata: create_calldata(reader, "test_committed_data_catch", &args)
    });
    let runner = builder.build().await;
    let charged = runner.os_hints.os_input.os_block_inputs[0].tx_execution_infos[0].total_gas;
    let output = runner.run();
    output.perform_default_validations();
    output.runner_output.cairo_pie.run_validity_checks().unwrap();
    let mut resources = output.runner_output.cairo_pie.execution_resources.clone();
    resources.builtin_instance_counter.remove(&cairo_vm::types::builtin_name::BuiltinName::output);
    let constants =
        blockifier::blockifier_versioned_constants::VersionedConstants::create_for_testing();
    let gas = &constants.os_constants.gas_costs;
    let actual_l2 =
        blockifier::utils::get_gas_cost_from_vm_resources(&resources, &gas.base, &gas.builtins);
    assert!(actual_l2 <= charged.l2_gas.0, "{resources:?}, charged {charged:?}");
    let report = serde_json::json!({"charged": charged, "execution_l2_equivalent": actual_l2,
        "resources": output.runner_output.cairo_pie.execution_resources});
    eprintln!("ABSENCE_DISTINCT_PREFIX {report}");
    if let Ok(directory) = std::env::var("COMMITTED_DATA_ABSENCE_REPORT_DIR") {
        std::fs::write(
            std::path::Path::new(&directory).join("absence-distinct-prefix.json"),
            serde_json::to_vec_pretty(&report).unwrap(),
        )
        .unwrap();
    }
}
