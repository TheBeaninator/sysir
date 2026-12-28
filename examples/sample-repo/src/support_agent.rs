use std::process::Command;

/// BUG (E011): untrusted user-facing agent shells out via `sh`.
pub fn run_helper(cmd: &str) -> std::io::Result<String> {
    let out = Command::new("sh").arg("-c").arg(cmd).output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
