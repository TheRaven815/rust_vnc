//! End-to-end CLI tests verifying that `--help` never leaks `VNC_PASSWORD`.

use std::process::Command;

#[test]
fn viewer_help_hides_vnc_password_env_value() -> Result<(), Box<dyn std::error::Error>> {
    let sentinel = "SENTINEL_VIEWER_PW_4c3b2a19";

    for sub in ["connect", "listen"] {
        let out = Command::new(env!("CARGO_BIN_EXE_rustvnc"))
            .env("VNC_PASSWORD", sentinel)
            .args([sub, "--help"])
            .output()?;
        assert!(out.status.success(), "{sub} --help failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(sentinel) && !stderr.contains(sentinel),
            "{sub} --help must not print VNC_PASSWORD value"
        );
        assert!(stdout.contains("--password-stdin"));
    }
    Ok(())
}
