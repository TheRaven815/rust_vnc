//! End-to-end CLI tests verifying that `--help` never leaks secret environment variables.

use std::process::Command;

#[test]
fn server_help_hides_password_and_broker_token_env_values() -> Result<(), Box<dyn std::error::Error>>
{
    let pw_sentinel = "SENTINEL_SERVER_PW_9f8e7d6c";
    let tok_sentinel = "SENTINEL_BROKER_TOK_1a2b3c4d";

    let run_help = Command::new(env!("CARGO_BIN_EXE_rustvnc-server"))
        .env("RUSTVNC_SERVER_PASSWORD", pw_sentinel)
        .args(["run", "--help"])
        .output()?;
    assert!(run_help.status.success());
    let run_stdout = String::from_utf8_lossy(&run_help.stdout);
    let run_stderr = String::from_utf8_lossy(&run_help.stderr);
    assert!(
        !run_stdout.contains(pw_sentinel) && !run_stderr.contains(pw_sentinel),
        "run --help must not print RUSTVNC_SERVER_PASSWORD value"
    );
    assert!(run_stdout.contains("--password-stdin"));

    let broker_help = Command::new(env!("CARGO_BIN_EXE_rustvnc-server"))
        .env("RUSTVNC_BROKER_TOKEN", tok_sentinel)
        .args(["broker", "--help"])
        .output()?;
    assert!(broker_help.status.success());
    let broker_stdout = String::from_utf8_lossy(&broker_help.stdout);
    let broker_stderr = String::from_utf8_lossy(&broker_help.stderr);
    assert!(
        !broker_stdout.contains(tok_sentinel) && !broker_stderr.contains(tok_sentinel),
        "broker --help must not print RUSTVNC_BROKER_TOKEN value"
    );
    Ok(())
}
