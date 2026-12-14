---
version: 1
slug: "crates-rfb-app-src-address-book-rs"
primary_target: "crates/rfb-app/src/address_book.rs"
related_targets: ["crates/rfb-app/src/theme.rs","crates/rfb-app/src/session_ui.rs","crates/rfb-app/src/settings_ui.rs","crates/rfb-app/src/dialogs.rs","crates/rfb-app/src/inbound_ui.rs"]
---

# Desktop · Operate

## Direction contract

THESIS: Enter an address or find a saved machine at once, without a permanent navigation sidebar.

OWN-WORLD: Graphite, amber, a warm light equivalent, tabular addresses, thin rules and a terminal prompt. Use the same tab and action states for the viewer, settings and host.

STORY: Ctrl+K focuses the command field. Confirm with Enter or select a saved machine; feedback is immediate, without layout animations. Narrow rows stack host under name.

FIRST VIEWPORT: Full-width native header with RustVNC and device switch. Large inset command line with Connect on its right. Horizontal filters, new device and aligned device rows underneath.

FORM: User-selected terminal board (second option of round two, seed 1c5fe489).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
