#!/usr/bin/env python3
"""Check or regenerate OS hashes with cairo-lang 0.14.3a3.

Uses the same source swaps and hash encodings as apollo_starknet_os_program.
Run python experiments/committed-data/program_hashes.py to check the compiled artifacts.
The script needs the Sequencer Python environment. --write updates starknet_os_config/src/program_hash.json.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from starkware.cairo.bootloaders.hash_program import HashFunction, compute_program_hash_chain
from starkware.cairo.lang.compiler.program import Program
from starkware.cairo.common.cairo_blake2s.blake2s_utils import calculate_blake2s_hash_from_felt252s


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    package = repo / 'crates/apollo_starknet_os_program'
    source = package / 'src/cairo'
    compiler = Path(sys.executable).parent / 'cairo-compile'
    results = {}
    with tempfile.TemporaryDirectory(prefix='committed_data-os-hashes-') as tmp:
        legacy = Path(tmp) / 'legacy'
        shutil.copytree(source, legacy)
        constants = legacy / 'starkware/starknet/core/os/constants.cairo'
        constants.write_text(constants.read_text()
                             .replace('STORAGE_READ_GAS_COST = 24070;', 'STORAGE_READ_GAS_COST = 18070;')
                             .replace('STORAGE_WRITE_GAS_COST = 59970;', 'STORAGE_WRITE_GAS_COST = 44970;'))
        virtual = Path(tmp) / 'virtual'
        shutil.copytree(source, virtual)
        for path in virtual.rglob('*__virtual.cairo'):
            shutil.copyfile(path, path.with_name(path.name.replace('__virtual.cairo', '.cairo')))
        for overlay in virtual.rglob('*__virtual.patch'):
            target = overlay.with_name(overlay.name.replace('__virtual.patch', '.cairo'))
            subprocess.run(['patch', '-s', str(target), str(overlay)], check=True)
        for name, root, entry in [
            ('os', source, 'starkware/starknet/core/os/os.cairo'),
            ('os_legacy_storage', legacy, 'starkware/starknet/core/os/os.cairo'),
            ('virtual_os', virtual, 'starkware/starknet/core/os/os.cairo'),
            ('aggregator', source, 'starkware/starknet/core/aggregator/main.cairo'),
        ]:
            output = Path(tmp) / (name + '.json')
            subprocess.run([str(compiler), str(root / entry), '--debug_info_with_source',
                            '--cairo_path', str(root), '--output', str(output)], check=True)
            program = Program.Schema().loads(output.read_text())
            results[name] = hex(compute_program_hash_chain(
                program, HashFunction.BLAKE, encode_blake2s_input=True,
                little_endian_for_blake2s=False))
            print(name, results[name], flush=True)
    results['aggregator_with_prefix'] = hex(calculate_blake2s_hash_from_felt252s(
        [int.from_bytes(b'AGGREGATOR', 'big'), int(results['aggregator'], 16)],
        encode=True, little_endian=False))
    target = repo / 'crates/starknet_os_config/src/program_hash.json'
    if args.write:
        # Match the Rust serde_json snapshot used by test_program_hashes.
        target.write_text(json.dumps(results, indent=2))
    else:
        assert results == json.loads(target.read_text()), 'Compiled program hashes differ'


if __name__ == '__main__':
    main()
