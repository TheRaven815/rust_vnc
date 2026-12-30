# RustVNC desktop design

The interface stays quiet so that the device list and the remote screen stand out. Prefer removing an element to decorating it. Use plain words, sentence case and one name for each thing. Every text exists in Turkish and English.

The look follows desktop tools such as VS Code: flat neutral surfaces, thin separators, compact rows, and the title bar as part of the application.

One field at the top of the home screen both searches devices and takes an address. It stays above the scrollable list. Enter opens the highlighted result; text that looks like an address (`.`, `:` or `[`) is offered as an address first. **This device** (the local server) and **Settings** are at the bottom of the sidebar. Settings, including About, opens in one resizable window; opening it again brings that window forward.

## Colors and type

- Colors come from `AppPalette` in `crates/rfb-app/src/theme.rs`: neutral greys and one blue accent, for dark and light mode. The accent marks the main action, checked boxes, focus and links. Red, amber and green appear only for errors, warnings and connection status.
- Body text is 13 points in Inter, which is bundled so that every system looks the same; system fonts fill in missing characters. `medium` is for names in lists, `strong` (semibold) for group headings, `title` for page and dialog titles, `caption` for supporting text. Monospace is only for fingerprints.
- Do not add uppercase labels, badges, pills, gradients or explanatory text that repeats the label.

## Controls

- Buttons, fields and drop-downs are `CONTROL_HEIGHT` tall with `RADIUS` corners. Each view has at most one `primary_button`; other actions use `secondary_button` or `ghost_button`, destructive ones `danger_button`.
- Settings pages use `card` with one `setting_row` per setting: the label on the left, the control on the right. On/off settings there use `switch_row`. They apply at once, without a save button.
- Dialogs use `form_row` and `check`, because their values apply only with the main button. Separate groups with `form_group`.
- Menus use `menu_row`, `submenu` and `menu_separator`. The left gutter holds the check mark, the right end the shortcut.
- Messages use `notice`. Dialogs use `show_modal`, `modal_title` and `modal_buttons`: title, text, then buttons aligned right with the main action last. Security warnings make rejecting the main action.
- Icons are the outline icons of Lucide, listed in `Icon` and painted by `paint_icon`. [How to add one](../crates/rfb-app/assets/fonts/README.md). Use an icon without text only when its meaning is common, and always with a localized tooltip. Otherwise use words.
- A saved encryption preference is not a connection status. Do not present it as one.

## Layout

- `viewer/window_frame.rs` draws the title bar, its tabs, the window buttons and the resize edges on Windows and Linux. macOS keeps its own title bar. The window buttons stay usable above dialogs.
- From 760 points of width the sidebar is visible; below that the same entries are in the menu button. Below 560 points of list width, a row shows the address under the name.
- In a session, controls are in the View, Keyboard and Tools menus. Only information, full screen, disconnect and hide stay in the toolbar. The status bar shows encryption, view only, resolution, frame rate and delay. File, chat and information windows open below the toolbar.
- Dialogs and windows stay inside the viewport and scroll when they do not fit.

## Reviewing changes

`cargo test -p rfb-app gallery::draw -- --ignored` draws every screen to `target/ui-gallery` at 100 % scale; set `RUSTVNC_GALLERY_SCALE` to another factor such as `1.5`. Look at the dark, light and narrow pictures before finishing a visual change.
