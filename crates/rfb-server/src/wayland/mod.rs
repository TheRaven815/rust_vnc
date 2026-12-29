//! One non-persistent desktop portal session per server, shared by video and input.

mod input;
mod video;

use std::path::PathBuf;
use std::time::Duration;

use ashpd::desktop::{
    CreateSessionOptions, PersistMode, Session, SessionPortal,
    remote_desktop::{DeviceType, RemoteDesktop, SelectDevicesOptions, StartOptions},
    screencast::{
        CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
        StartCastOptions, Stream,
    },
};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::{AuthConfig, InputInjector, NoopInputInjector, ScreenCapturer, ServerError};

type Backends = (Box<dyn ScreenCapturer>, Box<dyn InputInjector>);

pub(super) fn is_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"))
}

fn portal_error(error: impl std::fmt::Display) -> ServerError {
    ServerError::Capture(format!("Wayland desktop portal: {error}"))
}

fn devices(auth: &AuthConfig) -> DeviceType {
    let mut devices = DeviceType::empty();
    let default_login = auth.users.is_empty() || auth.allow_none || auth.vnc_password.is_some();
    for permissions in default_login
        .then(|| auth.default_role.default_permissions())
        .into_iter()
        .chain(auth.users.iter().map(|user| user.permissions))
    {
        if permissions.keyevents {
            devices.insert(DeviceType::KEYBOARD);
        }
        if permissions.pointerevents {
            devices.insert(DeviceType::POINTER);
        }
    }
    devices
}

fn restore_token_path(required: DeviceType) -> Option<PathBuf> {
    let base = crate::default_identity_path()?.parent()?.to_path_buf();
    let suffix = if required.is_empty() {
        "wayland-screencast-token"
    } else {
        "wayland-remotedesktop-token"
    };
    Some(base.join(suffix))
}

fn load_restore_token(required: DeviceType) -> Option<String> {
    let path = restore_token_path(required)?;
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn save_restore_token(required: DeviceType, token: Option<&str>) {
    let Some(path) = restore_token_path(required) else {
        return;
    };
    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
        {
            let _ = file.write_all(token.as_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(&path, token.as_bytes());
    }
}

fn clear_restore_token(required: DeviceType) {
    if let Some(path) = restore_token_path(required) {
        let _ = std::fs::remove_file(path);
    }
}

pub(super) async fn open(auth: &AuthConfig) -> Result<Backends, ServerError> {
    let required = devices(auth);
    let saved = load_restore_token(required);
    let had_saved = saved.is_some();
    match tokio::time::timeout(Duration::from_secs(120), request(required, saved)).await {
        Ok(Ok(backends)) => Ok(backends),
        Ok(Err(err)) if had_saved => {
            tracing::info!(target: "RfbServerCapture", %err, "Saved Wayland restore token rejected; requesting fresh grant");
            clear_restore_token(required);
            tokio::time::timeout(Duration::from_secs(120), request(required, None))
                .await
                .map_err(|_| portal_error("screen selection timed out"))?
        }
        Ok(Err(err)) => Err(err),
        Err(_) => Err(portal_error("screen selection timed out")),
    }
}

#[allow(clippy::too_many_lines)] // One portal conversation, step by step.
async fn request(
    required: DeviceType,
    restore_token: Option<String>,
) -> Result<Backends, ServerError> {
    // A private connection also releases pending requests if startup is cancelled.
    let bus = ashpd::zbus::Connection::session()
        .await
        .map_err(portal_error)?;
    let cast = Screencast::with_connection(bus.clone())
        .await
        .map_err(portal_error)?;
    let mut options = SelectSourcesOptions::default()
        .set_sources(SourceType::MONITOR)
        .set_multiple(false);
    if cast
        .available_cursor_modes()
        .await
        .is_ok_and(|m| m.contains(CursorMode::EMBEDDED))
    {
        options = options.set_cursor_mode(CursorMode::EMBEDDED);
    }

    let cancel = CancellationToken::new();
    let guard = cancel.clone().drop_guard();
    let (stream, fd, injector): (_, _, Box<dyn InputInjector>) = if required.is_empty() {
        let session = cast
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(portal_error)?;
        let session = monitor_session(session, cancel.clone()).await?;
        let options = options
            .set_persist_mode(PersistMode::ExplicitlyRevoked)
            .set_restore_token(restore_token.as_deref());
        cast.select_sources(&session, options)
            .await
            .map_err(portal_error)?
            .response()
            .map_err(portal_error)?;
        let result = cast
            .start(&session, None, StartCastOptions::default())
            .await
            .map_err(portal_error)?
            .response()
            .map_err(portal_error)?;
        save_restore_token(required, result.restore_token());
        let stream = selected(result.streams())?;
        let fd = cast
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(portal_error)?;
        (stream, fd, Box::new(NoopInputInjector))
    } else {
        let remote = RemoteDesktop::with_connection(bus)
            .await
            .map_err(portal_error)?;
        if !remote
            .available_device_types()
            .await
            .map_err(portal_error)?
            .contains(required)
        {
            return Err(portal_error(
                "RemoteDesktop input unavailable; select ViewOnly for screen sharing",
            ));
        }
        let session = remote
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(portal_error)?;
        let session = monitor_session(session, cancel.clone()).await?;
        // Per xdg-desktop-portal spec, persistence/restore tokens belong on RemoteDesktop.SelectDevices
        // when combining RemoteDesktop + Screencast.
        remote
            .select_devices(
                &session,
                SelectDevicesOptions::default()
                    .set_devices(required)
                    .set_persist_mode(PersistMode::ExplicitlyRevoked)
                    .set_restore_token(restore_token.as_deref()),
            )
            .await
            .map_err(portal_error)?
            .response()
            .map_err(portal_error)?;
        cast.select_sources(&session, options)
            .await
            .map_err(portal_error)?
            .response()
            .map_err(portal_error)?;
        let result = remote
            .start(&session, None, StartOptions::default())
            .await
            .map_err(portal_error)?
            .response()
            .map_err(portal_error)?;
        if !result.devices().contains(required) {
            return Err(portal_error(
                "input permission denied; select ViewOnly to share without control",
            ));
        }
        save_restore_token(required, result.restore_token());
        let stream = selected(result.streams())?;
        let fd = cast
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(portal_error)?;
        let injector = input::start(remote, session, &stream, cancel.clone());
        (stream, fd, injector)
    };
    let capture = video::start(fd, &stream, cancel).await?;
    guard.disarm();
    Ok((Box::new(capture), injector))
}

fn selected(streams: &[Stream]) -> Result<Stream, ServerError> {
    match streams {
        [stream]
            if stream
                .source_type()
                .is_none_or(|source| source == SourceType::MONITOR)
                && stream.pipe_wire_node_id() != u32::MAX =>
        {
            Ok(stream.clone())
        }
        _ => Err(portal_error("select exactly one monitor")),
    }
}

async fn monitor_session<T: SessionPortal + Send + Sync + 'static>(
    session: Session<T>,
    cancel: CancellationToken,
) -> Result<std::sync::Arc<Session<T>>, ServerError> {
    let session = std::sync::Arc::new(session);
    let owner = session.clone();
    let (ready, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _guard = cancel.clone().drop_guard();
        let closed = match owner.receive_closed().await {
            Ok(closed) => closed,
            Err(err) => {
                let _ = ready.send(Err(portal_error(err)));
                return;
            }
        };
        let _ = ready.send(Ok(()));
        tokio::pin!(closed);
        tokio::select! {
            _ = closed.next() => cancel.cancel(),
            () = cancel.cancelled() => {
                let _ = tokio::time::timeout(Duration::from_secs(2), owner.close()).await;
            }
        }
    });
    rx.await.map_err(portal_error)??;
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Role, UserAccount};

    #[test]
    fn request_only_input_granted_by_host_policy() {
        let mut auth = AuthConfig {
            default_role: Role::ViewOnly,
            ..AuthConfig::default()
        };
        assert!(devices(&auth).is_empty());
        let mut user = UserAccount::new("test", "demo", Role::Standard);
        user.permissions.keyevents = false;
        auth.users.push(user);
        auth.default_role = Role::Admin;
        assert_eq!(devices(&auth), DeviceType::POINTER);
        auth.allow_none = true;
        assert_eq!(devices(&auth), DeviceType::KEYBOARD | DeviceType::POINTER);
    }
}
