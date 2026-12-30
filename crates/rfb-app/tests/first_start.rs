//! Starts the program like a new user does: an empty home folder and nothing prepared.
//!
//! Needs Xvfb and a software renderer: `cargo test -p rfb-app --test first_start -- --ignored`
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, dead_code)]

#[path = "../../rfb-server/tests/interop/x11.rs"]
mod x11;

use std::path::Path;
use std::process::Command;

use x11::{Display, Program, eventually};

fn rustvnc(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustvnc"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("LANG", "C.UTF-8");
    command
}

#[tokio::test]
#[ignore = "needs Xvfb"]
async fn first_start_with_and_without_the_sandbox() {
    for sandbox in [false, true] {
        // The sandbox always allows `/tmp`, so the home folder has to be somewhere else.
        let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("folder");
        let home = home.path();
        if sandbox {
            let config = home.join(".config/rustvnc");
            std::fs::create_dir_all(&config).expect("folder");
            std::fs::write(config.join("config.toml"), "FilesystemSandbox = true\n")
                .expect("settings");
        }
        let info = rustvnc(home).arg("info").output().expect("info");
        let info = String::from_utf8_lossy(&info.stdout).into_owned();
        assert_eq!(
            info.contains("filesystem sandbox active"),
            sandbox,
            "{info}"
        );

        let display = Display::virtual_screen(1280, 800);
        let mut window = Program::start(rustvnc(home).env("DISPLAY", &display.name));
        eventually("the window", || {
            assert!(window.is_running(), "sandbox {sandbox}: the program ended");
            let (_, _, pixels) = display.screenshot();
            let mut colours: Vec<_> = pixels.as_chunks::<4>().0.to_vec();
            colours.sort_unstable();
            colours.dedup();
            // An empty screen has one colour. Text alone has more shades than this.
            (colours.len() > 20).then_some(())
        })
        .await;
        // The first start creates the database and the log file.
        let data = home.join(".local/share/rustvnc");
        eventually("the database", || {
            let mut files = std::fs::read_dir(&data).ok()?.flatten();
            files
                .any(|file| file.path().extension().is_some_and(|ext| ext == "db"))
                .then_some(())
        })
        .await;
        let log = std::fs::read_to_string(data.join("logs/rustvnc.log")).expect("log file");
        assert!(log.contains("initialized"), "{log}");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(window.is_running(), "sandbox {sandbox}: the program ended");
    }
}
