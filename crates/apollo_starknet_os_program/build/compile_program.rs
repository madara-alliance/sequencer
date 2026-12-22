use std::path::PathBuf;

use apollo_infra_utils::cairo0_compiler::{Cairo0CompilerError, compile_cairo0_program};
use apollo_infra_utils::compile_time_cargo_manifest_dir;

pub async fn compile_and_output_program(
    out_dir: PathBuf,
    path_to_main_file_from_cairo_root: &str,
    program_name: &str,
    cairo_root: Option<PathBuf>,
) {
    let cairo_root = cairo_root.unwrap_or_else(cairo_root_path);
    println!("cargo::warning=Compiling {program_name} program...");
    let bytes = match compile_cairo0_program(
        cairo_root.join(path_to_main_file_from_cairo_root),
        cairo_root,
    ) {
        Ok(bytes) => bytes,
        Err(Cairo0CompilerError::Cairo0CompilerVersion(error)) => {
            panic!(
                "Failed to verify correct cairo0 package installation. Please make sure you do \
                 not have a conflicting installation in your {}/bin directory.\nOriginal error: \
                 {error}.",
                std::env::var("CARGO_HOME").unwrap_or("${CARGO_HOME}".to_string())
            )
        }
        Err(other_error) => {
            panic!("Failed to compile the {program_name} program. Error:\n{other_error}.")
        }
    };
    println!(
        "cargo::warning=Done compiling {program_name}. Writing compiled bytes to output directory."
    );
    let bytes_path = out_dir.join(format!("{program_name}_bytes"));
    std::fs::write(&bytes_path, &bytes).unwrap_or_else(|error| {
        panic!("Failed to write the compiled {program_name} bytes to {bytes_path:?}: {error}.")
    });
}

#[cfg(feature = "test_programs")]
pub async fn compile_test_contracts(out_dir: PathBuf) {
    let mut task_set = tokio::task::JoinSet::new();
    task_set.spawn(compile_and_output_program(
        out_dir.clone(),
        "starkware/starknet/core/os/state/aliases_test.cairo",
        "aliases_test",
        None,
    ));
    task_set.spawn(compile_and_output_program(
        out_dir.clone(),
        "starkware/starknet/core/os/builtin_offset_increase_test.cairo",
        "builtin_offset_increase_test",
        None,
    ));
    task_set.spawn(compile_and_output_program(
        out_dir,
        "starkware/starknet/core/os/execution/committed_data_test.cairo",
        "committed_data_test",
        None,
    ));
    task_set.join_all().await;
}

pub fn cairo_root_path() -> PathBuf {
    PathBuf::from(compile_time_cargo_manifest_dir!()).join("src/cairo")
}

/// A legacy-price chain needs different Cairo bytecode, even with the same protocol version.
/// Work in a private copy so stock, virtual and legacy builds can run concurrently.
pub fn legacy_storage_root() -> std::io::Result<tempfile::TempDir> {
    let source = cairo_root_path();
    let output = tempfile::tempdir()?;
    for path in crate::dump_source::get_cairo_file_paths(&source) {
        let dest = output.path().join(path.strip_prefix(&source).unwrap());
        std::fs::create_dir_all(dest.parent().unwrap())?;
        std::fs::copy(path, dest)?;
    }
    let constants = output.path().join("starkware/starknet/core/os/constants.cairo");
    let mut text = std::fs::read_to_string(&constants)?;
    for (operation, current, legacy) in [("READ", 24070, 18070), ("WRITE", 59970, 44970)] {
        let declaration = format!("const STORAGE_{operation}_GAS_COST = {current};");
        assert_eq!(text.matches(&declaration).count(), 1, "Review the storage price change");
        text =
            text.replace(&declaration, &format!("const STORAGE_{operation}_GAS_COST = {legacy};"));
    }
    std::fs::write(constants, text)?;
    Ok(output)
}
