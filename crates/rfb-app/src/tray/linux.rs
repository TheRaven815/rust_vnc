//! Tray icon for Linux desktops over D-Bus: a `StatusNotifierItem` with a `com.canonical.dbusmenu`
//! menu. KDE, Cinnamon, `XFCE`, Waybar and others show it; GNOME needs the `AppIndicator`
//! extension. Needs no system library.

// The code that `interface` generates uses every argument.
#![allow(clippy::used_underscore_binding)]

use std::collections::HashMap;
use std::sync::mpsc;

use futures_util::StreamExt;
use tokio::sync::watch;
use zbus::connection::{Builder, Connection};
use zbus::object_server::SignalEmitter;

use zbus::{ObjectPath, OwnedVariant, Variant, fdo, interface};

use super::{TrayAction, status_text};
use crate::i18n::Locale;

const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";

/// Icon sizes for panels with normal and high pixel density.
const ICON_SIZES: [u32; 4] = [22, 32, 48, 64];

/// Width, height and ARGB pixels in network byte order.
type Pixmap = (i32, i32, Vec<u8>);

/// Icon name, pictures, title and text.
type ToolTip = (String, Vec<Pixmap>, String, String);

type Properties = HashMap<String, OwnedVariant>;

/// Handle of the tray icon. Dropping it removes the icon.
pub struct AppTray {
    status: watch::Sender<String>,
    actions: mpsc::Receiver<TrayAction>,
}

impl std::fmt::Debug for AppTray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppTray").finish_non_exhaustive()
    }
}

impl AppTray {
    /// Shows the icon in the background. Desktops without a tray simply do not display it.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn try_new(rgba: Vec<u8>, width: u32, height: u32, locale: Locale) -> Option<Self> {
        let icons = ICON_SIZES
            .iter()
            .filter_map(|&size| pixmap(&rgba, width, height, size))
            .collect();
        let (status, status_rx) = watch::channel(status_text(false, 0, 0, locale));
        let (actions_tx, actions) = mpsc::channel();
        std::thread::Builder::new()
            .name("rfb-tray".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                let result = match runtime {
                    Ok(runtime) => runtime
                        .block_on(run(icons, locale, actions_tx, status_rx))
                        .map_err(|err| err.to_string()),
                    Err(err) => Err(err.to_string()),
                };
                if let Err(err) = result {
                    tracing::debug!(target: "Tray", %err, "No tray icon");
                }
            })
            .ok()?;
        Some(Self { status, actions })
    }

    /// Updates the tooltip if its text changed.
    pub fn update_status(
        &mut self,
        server_running: bool,
        active_viewers: usize,
        active_tabs: usize,
        locale: Locale,
    ) {
        let text = status_text(server_running, active_viewers, active_tabs, locale);
        self.status.send_if_modified(|old| {
            let changed = *old != text;
            *old = text;
            changed
        });
    }

    /// Returns what the user chose in the tray since the last call.
    #[must_use]
    pub fn poll_action(&self) -> Option<TrayAction> {
        self.actions.try_recv().ok()
    }
}

/// Shows the icon until the [`AppTray`] is dropped.
async fn run(
    icons: Vec<Pixmap>,
    locale: Locale,
    actions: mpsc::Sender<TrayAction>,
    mut status: watch::Receiver<String>,
) -> zbus::Result<()> {
    let text = status.borrow_and_update().clone();
    let connection = serve(Builder::session(), icons, text, locale, actions).await?;
    let bus = fdo::DBusProxy::new(&connection).await?;
    let mut owners = bus
        .receive_name_owner_changed_with_args(&[(0, WATCHER)])
        .await?;
    register(&connection).await;
    loop {
        tokio::select! {
            change = owners.next() => {
                let Some(change) = change else { return Ok(()) };
                // The panel was started or restarted and does not know the icon.
                if change.args()?.new_owner().is_some() {
                    register(&connection).await;
                }
            }
            changed = status.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let text = status.borrow_and_update().clone();
                set_status(&connection, text).await?;
            }
        }
    }
}

/// Offers the icon and its menu on a connection.
async fn serve(
    builder: Builder<'_>,
    icons: Vec<Pixmap>,
    status: String,
    locale: Locale,
    actions: mpsc::Sender<TrayAction>,
) -> zbus::Result<Connection> {
    let item = Item {
        icons,
        status,
        actions: actions.clone(),
    };
    builder
        .serve_at(ITEM_PATH, item)
        .serve_at(MENU_PATH, Menu { locale, actions })
        .build()
        .await
}

/// Tells the panel about the icon. The unique name of the connection is used because sandboxes do
/// not allow others.
async fn register(connection: &Connection) {
    let Some(name) = connection.unique_name() else {
        return;
    };
    let registered = connection
        .call_method(
            Some(WATCHER),
            "/StatusNotifierWatcher",
            Some(WATCHER),
            "RegisterStatusNotifierItem",
            &name.as_str(),
        )
        .await;
    if let Err(err) = registered {
        tracing::debug!(target: "Tray", %err, "The desktop has no tray");
    }
}

async fn set_status(connection: &Connection, text: String) -> zbus::Result<()> {
    let item = connection
        .object_server()
        .interface::<_, Item>(ITEM_PATH)
        .await?;
    item.get_mut().await.status = text;
    Item::new_tool_tip(item.signal_emitter()).await
}

struct Item {
    icons: Vec<Pixmap>,
    status: String,
    actions: mpsc::Sender<TrayAction>,
}

#[interface(name = "org.kde.StatusNotifierItem", introspection_docs = false)]
#[allow(clippy::unused_self)]
impl Item {
    #[zbus(property)]
    fn category(&self) -> &'static str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &'static str {
        "rustvnc"
    }

    #[zbus(property)]
    fn title(&self) -> &'static str {
        "RustVNC"
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "Active"
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<Pixmap> {
        self.icons.clone()
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn tool_tip(&self) -> ToolTip {
        (
            String::new(),
            Vec::new(),
            self.status.clone(),
            String::new(),
        )
    }

    /// `false`: a click shows the window instead of the menu.
    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(MENU_PATH)
    }

    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.actions.send(TrayAction::ShowWindow);
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        let _ = self.actions.send(TrayAction::ShowWindow);
    }

    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// Entries of the menu by their ID. `None` is a separator.
const ENTRIES: [(i32, Option<TrayAction>); 4] = [
    (1, Some(TrayAction::ShowWindow)),
    (2, Some(TrayAction::ToggleInboundServer)),
    (3, None),
    (4, Some(TrayAction::Quit)),
];

/// ID of the menu that contains the entries.
const ROOT: i32 = 0;

struct Menu {
    locale: Locale,
    actions: mpsc::Sender<TrayAction>,
}

impl Menu {
    fn properties(&self, id: i32) -> Option<Properties> {
        let property = |name: &str, value: &'static str| (name.to_owned(), Variant::from(value));
        let property = if id == ROOT {
            property("children-display", "submenu")
        } else {
            let (_, action) = ENTRIES.iter().find(|(entry, _)| *entry == id)?;
            match action {
                Some(action) => property("label", action.label(self.locale)),
                None => property("type", "separator"),
            }
        };
        let (name, value) = property;
        Some(HashMap::from([(name, value.try_into().ok()?)]))
    }

    fn click(&self, id: i32, event: &str) {
        let entry = ENTRIES.iter().find(|(entry, _)| *entry == id);
        if event == "clicked"
            && let Some((_, Some(action))) = entry
        {
            let _ = self.actions.send(*action);
        }
    }
}

type Layout = (i32, Properties, Vec<OwnedVariant>);

#[interface(name = "com.canonical.dbusmenu", introspection_docs = false)]
#[allow(clippy::unused_self, clippy::needless_pass_by_value)]
impl Menu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "normal"
    }

    #[zbus(property)]
    fn text_direction(&self) -> &'static str {
        "ltr"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    /// The menu never changes, so its revision stays the same.
    #[zbus(out_args("revision", "layout"))]
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> fdo::Result<(u32, Layout)> {
        let properties = |id| {
            self.properties(id)
                .ok_or_else(|| fdo::Error::InvalidArgs(format!("no menu entry {id}")))
        };
        let mut children = Vec::new();
        if parent_id == ROOT && recursion_depth != 0 {
            for (id, _) in ENTRIES {
                let entry: Layout = (id, properties(id)?, Vec::new());
                let entry = OwnedVariant::try_from(Variant::from(entry))
                    .map_err(|err| fdo::Error::Failed(err.to_string()))?;
                children.push(entry);
            }
        }
        Ok((1, (parent_id, properties(parent_id)?, children)))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, Properties)> {
        let ids = if ids.is_empty() {
            ENTRIES.iter().map(|(id, _)| *id).collect()
        } else {
            ids
        };
        ids.into_iter()
            .filter_map(|id| Some((id, self.properties(id)?)))
            .collect()
    }

    fn get_property(&self, id: i32, name: &str) -> fdo::Result<OwnedVariant> {
        self.properties(id)
            .and_then(|mut properties| properties.remove(name))
            .ok_or_else(|| fdo::Error::InvalidArgs(format!("no property {name}")))
    }

    fn event(&self, id: i32, event_id: &str, _data: Variant<'_>, _timestamp: u32) {
        self.click(id, event_id);
    }

    #[zbus(out_args("id_errors"))]
    fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        for (id, event, _, _) in events {
            self.click(id, &event);
        }
        Vec::new()
    }

    #[zbus(out_args("need_update"))]
    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    #[zbus(out_args("updates_needed", "id_errors"))]
    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

/// Shrinks an RGBA picture to `size` x `size` by averaging, and converts it for D-Bus.
fn pixmap(rgba: &[u8], width: u32, height: u32, size: u32) -> Option<Pixmap> {
    let (width, height) = (usize::try_from(width).ok()?, usize::try_from(height).ok()?);
    let target = usize::try_from(size).ok()?;
    if width == 0 || height == 0 || rgba.len() != width.checked_mul(height)?.checked_mul(4)? {
        return None;
    }
    let span = |position: usize, source: usize| {
        let start = position * source / target;
        start..((position + 1) * source / target).max(start + 1)
    };
    let mut argb = Vec::with_capacity(target * target * 4);
    for y in 0..target {
        for x in 0..target {
            let (mut sums, mut alpha, mut count) = ([0u64; 3], 0u64, 0u64);
            for row in span(y, height) {
                for column in span(x, width) {
                    let at = (row * width + column) * 4;
                    let pixel = &rgba[at..at + 4];
                    let weight = u64::from(pixel[3]);
                    for (sum, value) in sums.iter_mut().zip(pixel) {
                        *sum += u64::from(*value) * weight;
                    }
                    alpha += weight;
                    count += 1;
                }
            }
            let byte = |value: u64| u8::try_from(value).unwrap_or(u8::MAX);
            argb.push(byte(alpha / count));
            argb.extend(sums.map(|sum| byte(sum / alpha.max(1))));
        }
    }
    let pixels = i32::try_from(size).ok()?;
    Some((pixels, pixels, argb))
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use zbus::Proxy;
    use zbus::conn::AuthMechanism;

    use super::*;

    #[test]
    fn icons_are_averaged_and_converted() {
        // Left half opaque red, right half transparent.
        let rgba: Vec<u8> = (0..16)
            .flat_map(|i| {
                if i % 4 < 2 {
                    [255, 0, 0, 255]
                } else {
                    [0, 9, 0, 0]
                }
            })
            .collect();
        let expected = [255, 255, 0, 0, 0, 0, 0, 0].repeat(2);
        assert_eq!(pixmap(&rgba, 4, 4, 2), Some((2, 2, expected)));
        let (_, _, large) = pixmap(&rgba, 4, 4, 22).unwrap_or_default();
        assert_eq!(large.len(), 22 * 22 * 4);
        assert_eq!(pixmap(&rgba, 4, 5, 2), None);
        assert_eq!(pixmap(&[], 0, 0, 2), None);
    }

    /// Talks to the icon like a panel does, over a direct connection instead of a bus.
    #[tokio::test]
    async fn panels_can_read_and_use_the_icon() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        let (actions_tx, actions) = mpsc::channel();
        let icons = vec![(1, 1, vec![255, 1, 2, 3])];
        let guid = zbus::Guid::generate();
        let server = Builder::tcp_stream(server)
            .server(guid)
            .p2p()
            .auth_mechanism(AuthMechanism::Anonymous);
        let client = Builder::tcp_stream(client)
            .p2p()
            .auth_mechanism(AuthMechanism::Anonymous)
            .build();
        let server = serve(
            server,
            icons.clone(),
            "RustVNC".to_owned(),
            Locale::En,
            actions_tx,
        );
        let (server, client) = tokio::try_join!(server, client)?;

        let item = Proxy::new(&client, "org.a.b", ITEM_PATH, "org.kde.StatusNotifierItem").await?;
        assert_eq!(item.get_property::<Vec<Pixmap>>("IconPixmap").await?, icons);
        assert_eq!(item.get_property::<String>("Status").await?, "Active");
        let menu_path: zbus::OwnedObjectPath = item.get_property("Menu").await?;
        assert_eq!(menu_path.as_str(), MENU_PATH);
        let tip: ToolTip = item.get_property("ToolTip").await?;
        assert_eq!(tip.2, "RustVNC");
        let mut changes = item.receive_signal("NewToolTip").await?;
        set_status(&server, "busy".to_owned()).await?;
        tokio::time::timeout(Duration::from_secs(5), changes.next()).await?;
        item.call_method("Activate", &(3, 4)).await?;
        assert_eq!(actions.try_recv(), Ok(TrayAction::ShowWindow));

        let menu = Proxy::new(&client, "org.a.b", MENU_PATH, "com.canonical.dbusmenu").await?;
        let (_, layout): (u32, Layout) = menu
            .call("GetLayout", &(ROOT, -1, Vec::<String>::new()))
            .await?;
        assert_eq!(layout.2.len(), ENTRIES.len());
        let groups: Vec<(i32, Properties)> = menu
            .call(
                "GetGroupProperties",
                &(vec![1, 3, 99], Vec::<String>::new()),
            )
            .await?;
        assert_eq!(groups.len(), 2);
        let label: String = groups[0].1["label"].try_clone()?.try_into()?;
        assert_eq!(label, "Show RustVNC");
        assert!(groups[1].1.contains_key("type"));
        menu.call_method("Event", &(3, "clicked", Variant::from(0), 0u32))
            .await?;
        menu.call_method("Event", &(4, "hovered", Variant::from(0), 0u32))
            .await?;
        assert!(actions.try_recv().is_err());
        menu.call_method("Event", &(4, "clicked", Variant::from(0), 0u32))
            .await?;
        assert_eq!(actions.try_recv(), Ok(TrayAction::Quit));
        Ok(())
    }
}
