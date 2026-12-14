# RustVNC desktop · Terminal board

The first control is the server address. Keep it pinned above the scrollable directory. The local server is a separate destination in the same window. Preserve the previous directory filter when returning.

Open Settings in a single, resizable native window. Keep the main window usable, and restore the existing Settings window when the gear is clicked again. Show About and update dialogs in the window that opened them.

## Surfaces and controls

- Resolve system, dark and light preferences through `AppPalette` in `crates/rfb-app/src/theme.rs`. Dark mode uses graphite (`#171719`), raised chrome (`#252528`) and amber (`#FFB043`) with dark action text. Light mode uses paper (`#FAF9F6`) and burnt amber (`#994A00`) with white action text.
- Use `board_tab` for navigation, including settings and session tabs. Pair the current label with an underline. Use a solid primary button for the main action, quiet buttons for secondary operations, red for destructive actions and errors.
- Use 14-point proportional type for body text and tabs, 13 for compact controls, 12.5 for hints and 18 for headings. Prefer Segoe UI Semibold on Windows. Use Cascadia Mono at weight 520 for endpoints, ports, paths, timestamps and fingerprints, with 650 for device names. Keep egui fallbacks for missing glyphs. Truncate long data with access to the full value.
- Draw icons with the shared vector painter. Interactive icon buttons need a localized tooltip and keyboard focus treatment. A saved encryption preference is not an active security indicator.

## Layout

Use 24-point desktop gutters, 12 below 640 points. Directory headings and rows share column stops. Below 770 points of directory width, omit labels; below 530, show the endpoint under the name. The favorite, connect and menu hit areas are independent. Keep dialogs within the viewport with scrollable content. Reserve the remote desktop for the session image, with compact controls at the edge.
