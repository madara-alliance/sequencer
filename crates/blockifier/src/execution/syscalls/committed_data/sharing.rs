//! The block read set carries the private witnesses needed for replay.
//! Each admitted request funds its own proof, regardless of prior reads.
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use cairo_vm::vm::runners::cairo_runner::ExecutionResources;

use super::*;

#[derive(Clone, Debug, Default)]
struct ReadSet {
    witnesses: HashSet<(Felt, Felt)>,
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
            .iter()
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

pub fn resources_gas(resources: &ExecutionResources) -> u64 {
    use cairo_vm::types::builtin_name::BuiltinName;
    let count = |name| resources.builtin_instance_counter.get(&name).copied().unwrap_or(0) as u64;
    resources.n_steps as u64 * STEP_SIERRA_GAS
        + resources.n_memory_holes as u64 * 10
        + count(BuiltinName::range_check) * RANGE_CHECK_SIERRA_GAS
        + count(BuiltinName::poseidon) * POSEIDON_SIERRA_GAS
        + count(BuiltinName::bitwise) * BITWISE_SIERRA_GAS
}

pub(crate) fn read_outcome_with_permission(
    permission: Result<bool, CommittedDataError>,
    witnesses: &CommittedDataWitnesses,
    read_set: &CommittedDataReadSet,
    selector: Felt,
    calldata: &[Felt],
    remaining_gas: &mut u64,
    failure: &mut Option<CommittedDataError>,
) -> Result<(Vec<Felt>, ExecutionResources), SyscallExecutorBaseError> {
    let enabled = permission.map_err(|error| {
        let info = error.to_string();
        failure.get_or_insert(error);
        SyscallExecutorBaseError::InvalidSyscallInput { input: selector, info }
    })?;
    read_values_shared(enabled, witnesses, read_set, selector, calldata, remaining_gas, failure)
}

/// Both selectors fund per-call authentication. Publish the block witness set only after payment.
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
        seen.witnesses.len() + requested.difference(&seen.witnesses).count()
            <= MAX_COMMITTED_DATA_WITNESSES
    };
    if !fits(&read_set.0.lock().expect("Committed-data read set poisoned")) {
        return Err(availability(CommittedDataError::TooManyWitnesses, failure));
    }
    let minimum = resources_gas(&pricing::base_resources(keys.len(), requested.len()));
    if *remaining_gas < minimum {
        return Err(availability(
            CommittedDataError::InsufficientGas { required: minimum, remaining: *remaining_gas },
            failure,
        ));
    }
    let (values, resources) =
        witnesses.priced_values(root, keys, batch).map_err(|error| availability(error, failure))?;
    let mut seen = read_set.0.lock().expect("Committed-data read set poisoned");
    if !fits(&seen) {
        return Err(availability(CommittedDataError::TooManyWitnesses, failure));
    }
    charge_authenticated_read(selector, resources_gas(&resources), remaining_gas, failure)?;
    seen.witnesses.extend(requested);
    Ok((values, resources))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_reads_pay_for_both_outcomes_and_publish_only_paid_forks() {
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
        assert_eq!(call(&block, u64::MAX).unwrap().1, cold);
        assert_eq!(block.witness_keys().len(), 2);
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
        executor
            .block_context
            .committed_data_read_set
            .0
            .lock()
            .unwrap()
            .witnesses
            .extend((0..MAX_COMMITTED_DATA_WITNESSES).map(|key| (Felt::ONE, Felt::from(key))));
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

    #[rstest::rstest]
    #[case::single(false, 0)]
    #[case::first(true, 0)]
    #[case::middle(true, 2)]
    #[case::last(true, 3)]
    fn paid_absence_returns_zero_and_authenticates_the_whole_batch(
        #[case] batch: bool,
        #[case] position: usize,
    ) {
        let tree =
            CommittedDataSet::new(vec![(Felt::ZERO, Felt::ZERO), (Felt::ONE, Felt::MAX)]).unwrap();
        let keys: Vec<_> = if batch {
            (0..4).map(|index| if index == position { Felt::TWO } else { Felt::ONE }).collect()
        } else {
            vec![Felt::TWO]
        };
        let witnesses = CommittedDataWitnesses::new(vec![
            tree.lookup_witness(Felt::ONE),
            tree.lookup_witness(Felt::TWO),
        ])
        .unwrap();
        let selector = selector_from_name(if batch { "get_values" } else { "get_value" }).0;
        let mut calldata = vec![tree.root()];
        if batch {
            calldata.push(Felt::from(keys.len()));
        }
        calldata.extend_from_slice(&keys);
        let read_set = CommittedDataReadSet::default();
        let mut gas = 100_000_000;
        let mut failure = None;
        let (outcome, resources) =
            read_outcome(true, &witnesses, &read_set, selector, &calldata, &mut gas, &mut failure)
                .unwrap();
        let mut expected = if batch { vec![Felt::from(keys.len())] } else { vec![] };
        expected
            .extend(keys.iter().map(|key| if *key == Felt::TWO { Felt::ZERO } else { Felt::MAX }));
        assert_eq!(outcome, expected);
        assert!(failure.is_none());
        assert_eq!(100_000_000 - gas, resources_gas(&resources));
        let used = read_set.witness_keys();
        assert!(used.contains(&(tree.root(), Felt::TWO)));
        assert_eq!(used.contains(&(tree.root(), Felt::ONE)), batch);
        let mut underfunded_failure = None;
        assert!(
            read_outcome(
                true,
                &witnesses,
                &CommittedDataReadSet::default(),
                selector,
                &calldata,
                &mut (resources_gas(&resources) - 1),
                &mut underfunded_failure
            )
            .is_err()
        );
        assert!(matches!(underfunded_failure, Some(CommittedDataError::InsufficientGas { .. })));
    }

    #[rstest::rstest]
    #[case::all_absent(vec![Felt::TWO, Felt::THREE, Felt::TWO])]
    #[case::alternating(vec![Felt::TWO, Felt::ONE, Felt::THREE, Felt::ZERO, Felt::TWO])]
    #[case::maximum_duplicates(vec![Felt::TWO; MAX_COMMITTED_DATA_READ_KEYS])]
    fn mixed_reads_preserve_order_and_cache_absence(#[case] keys: Vec<Felt>) {
        let tree =
            CommittedDataSet::new(vec![(Felt::ZERO, Felt::ZERO), (Felt::ONE, Felt::MAX)]).unwrap();
        let witnesses = CommittedDataWitnesses::new(
            [Felt::ZERO, Felt::ONE, Felt::TWO, Felt::THREE]
                .map(|key| tree.lookup_witness(key))
                .to_vec(),
        )
        .unwrap();
        let mut calldata = vec![tree.root(), Felt::from(keys.len())];
        calldata.extend_from_slice(&keys);
        let read_set = CommittedDataReadSet::default();
        for _ in 0..2 {
            let mut gas = u64::MAX;
            let (values, resources) = read_outcome(
                true,
                &witnesses,
                &read_set,
                selector_from_name("get_values").0,
                &calldata,
                &mut gas,
                &mut None,
            )
            .unwrap();
            let expected: Vec<_> = std::iter::once(Felt::from(keys.len()))
                .chain(
                    keys.iter().map(|key| if *key == Felt::ONE { Felt::MAX } else { Felt::ZERO }),
                )
                .collect();
            assert_eq!(values, expected);
            assert_eq!(u64::MAX - gas, resources_gas(&resources));
        }
    }

    #[rstest::rstest]
    #[case::unavailable_suffix(false)]
    #[case::insufficient_gas(true)]
    fn incomplete_mixed_read_does_not_publish_partial_accounting(#[case] supplied_suffix: bool) {
        let tree = CommittedDataSet::new(vec![(Felt::ZERO, Felt::ONE)]).unwrap();
        let mut proofs = vec![tree.lookup_witness(Felt::ZERO), tree.lookup_witness(Felt::ONE)];
        if supplied_suffix {
            proofs.push(tree.lookup_witness(Felt::TWO));
        }
        let witnesses = CommittedDataWitnesses::new(proofs).unwrap();
        let reads = CommittedDataReadSet::default();
        let mut gas = if supplied_suffix { 0 } else { u64::MAX };
        let before = gas;
        let mut failure = None;
        assert!(
            read_outcome(
                true,
                &witnesses,
                &reads,
                selector_from_name("get_values").0,
                &[tree.root(), Felt::THREE, Felt::ZERO, Felt::ONE, Felt::TWO],
                &mut gas,
                &mut failure
            )
            .is_err()
        );
        assert!(reads.is_empty());
        assert_eq!(gas, before);
        assert!(failure.is_some());
    }

    #[test]
    fn absent_evidence_is_not_an_availability_fallback() {
        let mut failure = None;
        let mut gas = u64::MAX;
        assert!(
            read_outcome(
                true,
                &CommittedDataWitnesses::default(),
                &CommittedDataReadSet::default(),
                selector_from_name("get_value").0,
                &[Felt::ONE, Felt::TWO],
                &mut gas,
                &mut failure
            )
            .is_err()
        );
        let error = failure.unwrap();
        assert!(matches!(
            error,
            CommittedDataError::Unavailable { root, key } if root == Felt::ONE && key == Felt::TWO
        ));
        assert_eq!(
            error.to_string(),
            "Committed-data witness unavailable for root 0x1 and key 0x2"
        );
    }
}
