//! Checks that the packaging files match the application.

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_ID: &str = "io.github.rustvnc.Viewer";
const METAINFO: &str =
    include_str!("../../../packaging/linux/io.github.rustvnc.Viewer.metainfo.xml");
const DESKTOP: &str = include_str!("../../../packaging/linux/io.github.rustvnc.Viewer.desktop");

#[test]
fn metainfo_lists_the_current_version_first() {
    let newest = METAINFO
        .split("<release version=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next());
    assert_eq!(
        newest,
        Some(VERSION),
        "add version {VERSION} and its date to {APP_ID}.metainfo.xml"
    );
}

#[test]
fn desktop_entry_uses_the_application_id() {
    assert!(METAINFO.contains(&format!("<id>{APP_ID}</id>")));
    assert!(METAINFO.contains(&format!(
        "<launchable type=\"desktop-id\">{APP_ID}.desktop</launchable>"
    )));
    assert!(DESKTOP.lines().any(|line| line == format!("Icon={APP_ID}")));
}
