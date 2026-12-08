//! The block read set carries the private witnesses needed for replay.
//! Authenticate new root/key reads once; later calls pay cache bookkeeping only.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cairo_vm::vm::runners::cairo_runner::ExecutionResources;

use super::*;

#[derive(Clone, Debug, Default)]
struct ReadSet {
    witnesses: HashMap<(Felt, Felt), Felt>,
}

/// One ordered block's charged (root, key) reads, including authenticated absence.
/// Clone shares state within a transaction; `fork` isolates speculative execution.
#[derive(Clone, Debug, Default)]
pub struct CommittedDataReadSet(Arc<Mutex<ReadSet>>);

impl CommittedDataReadSet {
    /// Witnesses required by admitted execution through either selector.
    pub fn witness_keys(&self) -> Vec<(Felt, Felt)> {
        let mut keys: Vec<_> = self
            .0
            .lock()
            .expect("Committed-data read set poisoned")
            .witnesses
            .keys()
            .copied()
            .collect();
        keys.sort_unstable();
        keys
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().expect("Committed-data read set poisoned").witnesses.is_empty()
    }

    pub fn fork(&self) -> Self {
        Self(Arc::new(Mutex::new(self.0.lock().expect("Committed-data read set poisoned").clone())))
    }

    /// Publish an accepted fork, or restore a checkpoint when execution is omitted by SNOS.
    pub fn replace_with(&self, other: &Self) {
        let replacement = other.0.lock().expect("Committed-data read set poisoned").clone();
        *self.0.lock().expect("Committed-data read set poisoned") = replacement;
    }
}

/// The cf40 block-sharing estimate retained for older tooling.
#[deprecated(note = "PR10 estimate. Use read_values with authenticated witnesses for PR11 pricing.")]
pub fn shared_request_resources(count: usize) -> ExecutionResources {
    cf40_request(count)
}
fn cf40_request(count: usize) -> ExecutionResources {
    use cairo_vm::types::builtin_name::BuiltinName;
    ExecutionResources {
        n_steps: 800 + 80 * count,
        n_memory_holes: 0,
        builtin_instance_counter: std::collections::BTreeMap::from([(
            BuiltinName::range_check,
            20 + 4 * count,
        )]),
    }
}

pub fn resources_gas(resources: &ExecutionResources) -> u64 {
    use cairo_vm::types::builtin_name::BuiltinName;
    let count = |name| resources.builtin_instance_counter.get(&name).copied().unwrap_or(0) as u64;
    resources.n_steps as u64 * STEP_SIERRA_GAS
        + resources.n_memory_holes as u64 * 10
        + count(BuiltinName::range_check) * RANGE_CHECK_SIERRA_GAS
        + count(BuiltinName::poseidon) * POSEIDON_SIERRA_GAS
        + count(BuiltinName::bitwise) * BITWISE_SIERRA_GAS
}

/// The cf40 cold-path estimate retained for older tooling.
#[deprecated(note = "PR10 estimate. Use read_values with authenticated witnesses for PR11 pricing.")]
pub fn standard_path_resources(count: usize) -> ExecutionResources {
    cf40_paths(count)
}
pub(super) fn cf40_resources(count: usize, unique: usize) -> ExecutionResources {
    &cf40_request(count) + &cf40_paths(unique)
}
fn cf40_paths(count: usize) -> ExecutionResources {
    if count == 0 {
        return ExecutionResources::default();
    }
    use cairo_vm::types::builtin_name::BuiltinName;
    ExecutionResources {
        n_steps: 252000 * count,
        n_memory_holes: 0,
        builtin_instance_counter: [
            (BuiltinName::range_check, 25200 * count),
            (BuiltinName::poseidon, 502 * count),
        ]
        .into(),
    }
}

/// Both selectors authenticate cold keys. Publish cached values only after payment.
pub fn read_values_shared(
    enabled: bool,
    witnesses: &CommittedDataWitnesses,
    read_set: &CommittedDataReadSet,
    selector: Felt,
    calldata: &[Felt],
    remaining_gas: &mut u64,
    failure: &mut Option<CommittedDataError>,
) -> Result<(Vec<Felt>, ExecutionResources), SyscallExecutorBaseError> {
    if !enabled {
        let error = CommittedDataError::Disabled;
        let info = error.to_string();
        failure.get_or_insert(error);
        return Err(SyscallExecutorBaseError::InvalidSyscallInput { input: selector, info });
    }
    let (keys, batch) = metered_read_keys(selector, calldata, remaining_gas, failure)?;
    let root = calldata[0];
    let availability = |error: CommittedDataError, failure: &mut Option<CommittedDataError>| {
        let result = SyscallExecutorBaseError::InvalidSyscallInput {
            input: selector,
            info: error.to_string(),
        };
        failure.get_or_insert(error);
        result
    };
    if keys.iter().any(|key| !valid_key(*key)) {
        return Err(availability(CommittedDataError::InvalidWitness, failure));
    }
    let requested: HashSet<_> = keys.iter().map(|key| (root, *key)).collect();
    let fits = |seen: &ReadSet| {
        seen.witnesses.len()
            + requested.iter().filter(|key| !seen.witnesses.contains_key(key)).count()
            <= MAX_COMMITTED_DATA_WITNESSES
    };
    // Transaction execution owns an isolated fork; nested calls share its authenticated values.
    let mut seen = read_set.0.lock().expect("Committed-data read set poisoned");
    if !fits(&seen) {
        return Err(availability(CommittedDataError::TooManyWitnesses, failure));
    }
    let mut cold: Vec<_> = requested
        .iter()
        .filter(|key| !seen.witnesses.contains_key(key))
        .map(|(_, key)| *key)
        .collect();
    cold.sort_unstable();
    let minimum = resources_gas(&pricing::base_resources(keys.len(), cold.len()));
    if *remaining_gas < minimum {
        return Err(availability(
            CommittedDataError::InsufficientGas { required: minimum, remaining: *remaining_gas },
            failure,
        ));
    }
    let (cold_values, mut resources) = if cold.is_empty() {
        (Vec::new(), pricing::base_resources(0, 0))
    } else {
        witnesses.priced_values(root, &cold, false).map_err(|error| availability(error, failure))?
    };
    // Match the experimental Cairo cache/finalization reservation. A compiled bound
    // and complete-PIE regressions are required before deployment.
    let warm_occurrences = keys.len() - cold.len();
    resources.n_steps += 86 * warm_occurrences + 450 + 80 * cold.len();
    resources.n_memory_holes += 18 * warm_occurrences + 80 + 12 * cold.len();
    *resources
        .builtin_instance_counter
        .entry(cairo_vm::types::builtin_name::BuiltinName::range_check)
        .or_default() += 5 * warm_occurrences + 16 + 6 * cold.len();
    charge_authenticated_read(selector, resources_gas(&resources), remaining_gas, failure)?;
    seen.witnesses
        .extend(cold.into_iter().zip(cold_values).map(|(key, value)| ((root, key), value)));
    let mut values = Vec::with_capacity(keys.len() + usize::from(batch));
    if batch {
        values.push(Felt::from(keys.len()));
    }
    values.extend(keys.iter().map(|key| seen.witnesses[&(root, *key)]));
    Ok((values, resources))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_hits_cannot_cost_more_than_a_cold_adjacent_pair() {
        let tree =
            CommittedDataSet::new(vec![(Felt::ZERO, Felt::ONE), (Felt::ONE, Felt::TWO)]).unwrap();
        let witnesses = CommittedDataWitnesses::new(
            [Felt::ZERO, Felt::ONE, Felt::THREE].map(|key| tree.lookup_witness(key)).to_vec(),
        )
        .unwrap();
        let read = |set: &CommittedDataReadSet, keys: &[Felt], mut gas: u64| {
            let calldata: Vec<_> = [tree.root(), Felt::from(keys.len())]
                .into_iter()
                .chain(keys.iter().copied())
                .collect();
            read_values_shared(
                true,
                &witnesses,
                set,
                selector_from_name("get_values").0,
                &calldata,
                &mut gas,
                &mut None,
            )
            .map(|(_, resources)| resources_gas(&resources))
        };
        let pair = [Felt::ZERO, Felt::ONE];
        let cold = read(&CommittedDataReadSet::default(), &pair, u64::MAX).unwrap();
        assert_eq!(cold, 398032);
        for first in pair {
            let set = CommittedDataReadSet::default();
            read(&set, &[first], u64::MAX).unwrap();
            assert!(read(&set, &pair, cold - 1).is_err());
            assert_eq!(set.witness_keys(), vec![(tree.root(), first)]);
            assert_eq!(read(&set, &pair, cold).unwrap(), cold);
            assert_eq!(read(&set, &pair, u64::MAX).unwrap(), 310760);
        }
        // For every subset, compare the same calldata before and after one additional hit.
        let request = [Felt::ZERO, Felt::ONE, Felt::THREE, Felt::ZERO];
        for mask in 0..8 {
            let set = CommittedDataReadSet::default();
            for (i, key) in request[..3].iter().enumerate() {
                if mask & (1 << i) != 0 {
                    read(&set, &[*key], u64::MAX).unwrap();
                }
            }
            let before = read(&set.fork(), &request, u64::MAX).unwrap();
            for key in &request[..3] {
                let next = set.fork();
                read(&next, &[*key], u64::MAX).unwrap();
                assert!(read(&next, &request, before).unwrap() <= before);
            }
        }
    }

    #[test]
    fn repeated_reads_reuse_paid_presence_and_absence_only() {
        let tree = CommittedDataSet::new(vec![(Felt::ONE, Felt::from(100))]).unwrap();
        let witnesses = CommittedDataWitnesses::new(vec![
            tree.lookup_witness(Felt::ZERO),
            tree.lookup_witness(Felt::ONE),
        ])
        .unwrap();
        let block = CommittedDataReadSet::default();
        let call = |read_set: &CommittedDataReadSet, mut gas| {
            read_values_shared(
                true,
                &witnesses,
                read_set,
                selector_from_name("get_values").0,
                &[tree.root(), Felt::THREE, Felt::ONE, Felt::ZERO, Felt::ONE],
                &mut gas,
                &mut None,
            )
        };
        let rejected = block.fork();
        assert!(call(&rejected, 0).is_err());
        assert!(rejected.is_empty());
        let accepted = block.fork();
        let (values, cold) = call(&accepted, u64::MAX).unwrap();
        assert_eq!(values, vec![Felt::THREE, Felt::from(100), Felt::ZERO, Felt::from(100)]);
        assert!(cold.n_memory_holes > 0);
        assert_eq!(call(&block, u64::MAX).unwrap().1, cold);
        block.replace_with(&accepted);
        let warm = call(&block, u64::MAX).unwrap().1;
        assert!(resources_gas(&warm) < resources_gas(&cold));
        assert_eq!(
            warm.builtin_instance_counter
                .get(&cairo_vm::types::builtin_name::BuiltinName::poseidon)
                .copied()
                .unwrap_or(0),
            0
        );
        assert_eq!(block.witness_keys().len(), 2);
    }

    #[test]
    fn warm_values_are_root_scoped_and_discarded_forks_do_not_leak() {
        let first =
            CommittedDataSet::new(vec![(Felt::ONE, Felt::from(100)), (Felt::TWO, Felt::from(200))])
                .unwrap();
        let second =
            CommittedDataSet::new(vec![(Felt::ONE, Felt::from(101)), (Felt::TWO, Felt::from(200))])
                .unwrap();
        let witnesses = CommittedDataWitnesses::new(vec![
            first.lookup_witness(Felt::ONE),
            first.lookup_witness(Felt::TWO),
            second.lookup_witness(Felt::ONE),
        ])
        .unwrap();
        let read = |set: &CommittedDataReadSet, root, keys: &[Felt], mut gas: u64| {
            let calldata: Vec<_> =
                [root, Felt::from(keys.len())].into_iter().chain(keys.iter().copied()).collect();
            read_values_shared(
                true,
                &witnesses,
                set,
                selector_from_name("get_values").0,
                &calldata,
                &mut gas,
                &mut None,
            )
        };
        let block = CommittedDataReadSet::default();
        let (_, cold) = read(&block, first.root(), &[Felt::ONE], u64::MAX).unwrap();
        let checkpoint = block.fork();
        let (_, mixed) = read(&block, first.root(), &[Felt::ONE, Felt::TWO], u64::MAX).unwrap();
        let (_, warm) = read(&block, first.root(), &[Felt::ONE, Felt::TWO], u64::MAX).unwrap();
        assert!(resources_gas(&warm) < resources_gas(&mixed));
        block.replace_with(&checkpoint);
        assert_eq!(read(&block, first.root(), &[Felt::ONE, Felt::TWO], u64::MAX).unwrap().1, mixed);
        let (changed, other_root) = read(&block, second.root(), &[Felt::ONE], u64::MAX).unwrap();
        assert_eq!(changed, vec![Felt::ONE, Felt::from(101)]);
        assert!(
            other_root.builtin_instance_counter
                [&cairo_vm::types::builtin_name::BuiltinName::poseidon]
                > 0
        );
        let fresh = CommittedDataReadSet::default();
        assert!(read(&fresh, first.root(), &[Felt::ONE], resources_gas(&cold) - 1).is_err());
        assert!(fresh.is_empty());
        assert_eq!(read(&fresh, first.root(), &[Felt::ONE], u64::MAX).unwrap().1, cold);
    }

    #[test]
    fn partial_read_reserves_proving_work_before_publishing_cache() {
        use blockifier_test_utils::cairo_versions::{CairoVersion, RunnableCairo1};
        use blockifier_test_utils::calldata::create_calldata;
        use starknet_api::execution_resources::GasAmount;
        use starknet_api::invoke_tx_args;

        use crate::blockifier::config::TransactionExecutorConfig;
        use crate::blockifier::transaction_executor::{
            TransactionExecutor,
            TransactionExecutorError,
        };
        use crate::context::BlockContext;
        use crate::state::state_api::StateReader;
        use crate::transaction::test_utils::{
            create_test_init_data,
            default_all_resource_bounds,
            invoke_tx_with_default_flags,
        };
        use crate::transaction::transaction_execution::Transaction;
        use crate::utils::get_gas_cost_from_vm_resources;

        let tree =
            CommittedDataSet::new(vec![(Felt::ZERO, Felt::ONE), (Felt::ONE, Felt::TWO)]).unwrap();
        let mut context = BlockContext::create_for_testing();
        context.use_committed_data = true;
        context.committed_data_witnesses = Arc::new(
            CommittedDataWitnesses::new(
                [Felt::ZERO, Felt::ONE].map(|key| tree.lookup_witness(key)).to_vec(),
            )
            .unwrap(),
        );
        let args = [tree.root(), Felt::TWO, Felt::ZERO, Felt::ONE];
        let run = |warm: bool, sierra: GasAmount, proving: GasAmount, used: (u64, u64)| {
            let mut context = context.clone();
            context.bouncer_config.block_max_capacity.sierra_gas = sierra;
            context.bouncer_config.block_max_capacity.proving_gas = proving;
            let data = create_test_init_data(
                &context.chain_info,
                CairoVersion::Cairo1(RunnableCairo1::Casm),
            );
            let tx = Transaction::Account(invoke_tx_with_default_flags(invoke_tx_args! {
                sender_address: data.account_address,
                resource_bounds: default_all_resource_bounds(),
                calldata: create_calldata(COMMITTED_DATA_ADDRESS.try_into().unwrap(), "get_values", &args),
            }));
            let mut executor =
                TransactionExecutor::new(data.state, context, TransactionExecutorConfig::default());
            let set = &executor.block_context.committed_data_read_set;
            let quote = |set: &CommittedDataReadSet, calldata: &[Felt]| {
                let mut gas = u64::MAX;
                read_values_shared(
                    true,
                    &executor.block_context.committed_data_witnesses,
                    set,
                    selector_from_name("get_values").0,
                    calldata,
                    &mut gas,
                    &mut None,
                )
                .unwrap()
                .1
            };
            let first = [tree.root(), Felt::ONE, Felt::ZERO];
            quote(set, if warm { &args[..] } else { &first });
            let extra = quote(&set.fork(), &args);
            let before = set.witness_keys();
            let nonce =
                executor.block_state.as_ref().unwrap().get_nonce_at(data.account_address).unwrap();
            // Consume one unit of the remaining capacity without changing the transaction cap.
            let mut occupied = crate::bouncer::BouncerWeights::empty();
            occupied.sierra_gas = GasAmount(used.0);
            occupied.proving_gas = GasAmount(used.1);
            executor.bouncer.lock().unwrap().set_bouncer_weights(occupied);
            let result = executor.execute(&tx);
            if used == (0, 0) {
                assert!(result.unwrap().0.revert_error.is_none());
                assert_eq!(executor.block_context.committed_data_read_set.witness_keys().len(), 2);
            } else {
                assert!(matches!(result, Err(TransactionExecutorError::BlockFull)), "{result:?}");
                assert_eq!(executor.block_context.committed_data_read_set.witness_keys(), before);
                assert_eq!(
                    executor
                        .block_state
                        .as_ref()
                        .unwrap()
                        .get_nonce_at(data.account_address)
                        .unwrap(),
                    nonce
                );
            }
            let weights = *executor.bouncer.lock().unwrap().get_bouncer_weights();
            (weights, extra)
        };
        let (partial, partial_extra) = run(false, GasAmount::MAX, GasAmount::MAX, (0, 0));
        let (warm, warm_extra) = run(true, GasAmount::MAX, GasAmount::MAX, (0, 0));
        eprintln!("partial={partial:?} warm={warm:?}");
        let base = &context.versioned_constants.os_constants.gas_costs.base;
        let costs = &context.bouncer_config.builtin_weights.gas_costs;
        let weighted = |r| get_gas_cost_from_vm_resources(r, base, costs);
        assert_eq!(
            partial.sierra_gas.0 - warm.sierra_gas.0,
            resources_gas(&partial_extra) - resources_gas(&warm_extra)
        );
        assert_eq!(
            partial.proving_gas.0 - warm.proving_gas.0,
            weighted(&partial_extra) - weighted(&warm_extra)
        );
        run(false, partial.sierra_gas, partial.proving_gas, (0, 0));
        run(false, partial.sierra_gas, partial.proving_gas, (1, 0));
        run(false, partial.sierra_gas, partial.proving_gas, (0, 1));
    }

    /// Both selectors consume the same block allowance; single reads keep their original gas.
    #[rstest::rstest]
    #[case::single("get_value", false)]
    #[case::batch("get_values", true)]
    fn witness_capacity_defers_a_transaction_without_consuming_its_nonce(
        #[case] selector: &str,
        #[case] batch: bool,
    ) {
        use blockifier_test_utils::cairo_versions::{CairoVersion, RunnableCairo1};
        use blockifier_test_utils::calldata::create_calldata;
        use starknet_api::invoke_tx_args;

        use crate::blockifier::config::TransactionExecutorConfig;
        use crate::blockifier::transaction_executor::{
            TransactionExecutor,
            TransactionExecutorError,
        };
        use crate::context::BlockContext;
        use crate::state::state_api::StateReader;
        use crate::transaction::test_utils::{
            create_test_init_data,
            default_all_resource_bounds,
            invoke_tx_with_default_flags,
        };
        use crate::transaction::transaction_execution::Transaction;

        let tree = CommittedDataSet::new(vec![(Felt::ZERO, Felt::TWO)]).unwrap();
        let mut context = BlockContext::create_for_testing();
        context.use_committed_data = true;
        context.committed_data_witnesses =
            Arc::new(CommittedDataWitnesses::new(vec![tree.witness(Felt::ZERO).unwrap()]).unwrap());
        let data =
            create_test_init_data(&context.chain_info, CairoVersion::Cairo1(RunnableCairo1::Casm));
        let args = if batch {
            vec![tree.root(), Felt::ONE, Felt::ZERO]
        } else {
            vec![tree.root(), Felt::ZERO]
        };
        let transaction = Transaction::Account(invoke_tx_with_default_flags(invoke_tx_args! {
            sender_address: data.account_address,
            resource_bounds: default_all_resource_bounds(),
            calldata: create_calldata(COMMITTED_DATA_ADDRESS.try_into().unwrap(), selector, &args),
        }));
        let mut executor = TransactionExecutor::new(
            data.state,
            context.clone(),
            TransactionExecutorConfig::default(),
        );
        // Model the distinct keys admitted before this transaction without executing 65k calls.
        executor.block_context.committed_data_read_set.0.lock().unwrap().witnesses.extend(
            (0..MAX_COMMITTED_DATA_WITNESSES).map(|key| ((Felt::ONE, Felt::from(key)), Felt::ZERO)),
        );
        let nonce =
            executor.block_state.as_ref().unwrap().get_nonce_at(data.account_address).unwrap();
        assert!(matches!(executor.execute(&transaction), Err(TransactionExecutorError::BlockFull)));
        assert_eq!(
            executor.block_state.as_ref().unwrap().get_nonce_at(data.account_address).unwrap(),
            nonce
        );
        assert_eq!(
            executor.block_context.committed_data_read_set.witness_keys().len(),
            MAX_COMMITTED_DATA_WITNESSES
        );
        let state = executor.block_state.take().unwrap();
        let mut next =
            TransactionExecutor::new(state, context, TransactionExecutorConfig::default());
        let (execution, _) = next.execute(&transaction).unwrap();
        assert!(execution.revert_error.is_none());
        assert_eq!(
            next.block_context.committed_data_read_set.witness_keys(),
            vec![(tree.root(), Felt::ZERO)]
        );
        assert_ne!(
            next.block_state.as_ref().unwrap().get_nonce_at(data.account_address).unwrap(),
            nonce
        );
    }
}
