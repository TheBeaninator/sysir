use std::fs;
use std::path::Path;

/// BUG (E016): accepts a caller-supplied path without `openat2(RESOLVE_NO_SYMLINKS)`.
pub fn read_artifact(file_path: &Path) -> std::io::Result<String> {
    fs::read_to_string(file_path)
}
