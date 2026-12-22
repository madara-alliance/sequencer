use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use crate::compile_program::cairo_root_path;
use crate::dump_source::get_cairo_file_paths;

const VIRTUAL_SUFFIX: &str = "__virtual";

pub struct VirtualCairoRoot {
    pub temp_dir: TempDir,
    /// Sorted list of relative paths of files that were swapped (virtual replaced original).
    pub swapped_files: Vec<String>,
}

/// Prepares a temporary Cairo root directory with `__virtual` files swapped in.
///
/// Returns a `VirtualCairoRoot` containing the temp directory and list of swapped files.
pub fn prepare_virtual_cairo_root() -> io::Result<VirtualCairoRoot> {
    let source_root = cairo_root_path();
    let temp_dir = TempDir::new()?;

    let paths = get_cairo_file_paths(&source_root);
    let mut replace_by_virtual: HashSet<_> =
        paths.iter().filter(|p| is_virtual_file(p)).map(to_non_virtual_path).collect();

    // Filter out non-virtual files that have a virtual counterpart.
    let paths_to_copy: Vec<_> = paths.iter().filter(|p| !replace_by_virtual.contains(*p)).collect();

    // Each virtual file should replace exactly one non-virtual file.
    assert_eq!(paths_to_copy.len(), paths.len() - replace_by_virtual.len());

    for src_path in paths_to_copy {
        let relative = to_non_virtual_path(src_path).strip_prefix(&source_root).unwrap().to_owned();
        let dst_path = temp_dir.path().join(relative);
        std::fs::create_dir_all(dst_path.parent().unwrap())?;
        // Client proofs use the upstream virtual OS and its existing PROOF1 allowlist.
        // Undo the Madara-only committed-data additions in the virtual copy, without
        // maintaining a second full copy of every affected Cairo file.
        let overlay = src_path.with_file_name(format!(
            "{}{VIRTUAL_SUFFIX}.patch",
            src_path.file_stem().unwrap().to_str().unwrap()
        ));
        if overlay.try_exists()? {
            let source = std::fs::read_to_string(src_path)?;
            let delta = std::fs::read_to_string(&overlay)?;
            let patch = diffy::Patch::from_str(&delta).map_err(io::Error::other)?;
            let virtual_source = diffy::apply(&source, &patch).map_err(io::Error::other)?;
            std::fs::write(dst_path, virtual_source)?;
            replace_by_virtual.insert(src_path.to_owned());
        } else {
            std::fs::copy(src_path, dst_path)?;
        }
    }

    // Collect sorted relative paths of swapped files.
    let mut swapped_files: Vec<_> = replace_by_virtual
        .iter()
        .map(|p| p.strip_prefix(&source_root).unwrap().to_str().unwrap().to_string())
        .collect();
    swapped_files.sort();

    Ok(VirtualCairoRoot { temp_dir, swapped_files })
}

fn is_virtual_file(path: &Path) -> bool {
    path.file_stem().and_then(|s| s.to_str()).is_some_and(|s| s.ends_with(VIRTUAL_SUFFIX))
}

fn to_non_virtual_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    let stem = path.file_stem().unwrap().to_str().unwrap();
    match stem.strip_suffix(VIRTUAL_SUFFIX) {
        Some(base) => path.with_file_name(format!("{base}.cairo")),
        None => path.to_path_buf(),
    }
}
