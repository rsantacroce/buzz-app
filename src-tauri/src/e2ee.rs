//! End-to-end encrypted channels (Marmot/MLS), behind the `e2ee` Cargo
//! feature. The host owns the keys and the MLS state; the webview sends
//! commands and receives decrypted messages for the signed-in account only.
//!
//! One session runs per community. Each has its own authenticated relay
//! socket, because kind 445 and gift-wrap events are signed by one-time keys
//! that the app's ordinary write path refuses by design.

use crate::identity::IdentityHost;
use serde_json::Value;

type Result<T> = std::result::Result<T, String>;

#[cfg(feature = "e2ee")]
pub(crate) use enabled::E2eeHost;
#[cfg(not(feature = "e2ee"))]
#[derive(Default)]
pub(crate) struct E2eeHost;

/// Whether this build can run encrypted channels.
#[tauri::command]
pub(crate) fn e2ee_available() -> bool {
    cfg!(feature = "e2ee")
}

/// Start (or restart) the community's session for the signed-in account.
/// Events arrive on `on_event` until `e2ee_stop` or sign-out. `viewer` is the
/// account the page shows; a development page pinned to another account gets
/// no session, because the host can only encrypt as its own key.
#[tauri::command]
pub(crate) async fn e2ee_start<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    host: tauri::State<'_, E2eeHost>,
    identity: tauri::State<'_, IdentityHost>,
    community: String,
    viewer: String,
    on_event: tauri::ipc::Channel<Value>,
) -> Result<()> {
    #[cfg(feature = "e2ee")]
    return enabled::start(
        app,
        host.inner(),
        identity.inner(),
        community,
        viewer,
        on_event,
    )
    .await;
    #[cfg(not(feature = "e2ee"))]
    {
        let _ = (app, host, identity, community, viewer, on_event);
        Err("This build has no end-to-end encryption".into())
    }
}

/// Run one session command; see `buzz_e2ee::Command` for the shapes.
#[tauri::command]
pub(crate) async fn e2ee_request(
    host: tauri::State<'_, E2eeHost>,
    identity: tauri::State<'_, IdentityHost>,
    community: String,
    command: Value,
) -> Result<Value> {
    #[cfg(feature = "e2ee")]
    return enabled::request(host.inner(), identity.inner(), community, command).await;
    #[cfg(not(feature = "e2ee"))]
    {
        let _ = (host, identity, community, command);
        Err("This build has no end-to-end encryption".into())
    }
}

/// Stop the community's session. Local state stays on disk.
#[tauri::command]
pub(crate) fn e2ee_stop(host: tauri::State<'_, E2eeHost>, community: String) -> Result<()> {
    #[cfg(feature = "e2ee")]
    return enabled::stop(host.inner(), &community);
    #[cfg(not(feature = "e2ee"))]
    {
        let _ = (host, community);
        Ok(())
    }
}

#[cfg(feature = "e2ee")]
mod enabled {
    use super::Result;
    use crate::identity::IdentityHost;
    use buzz_e2ee::{Command, Session, SessionConfig, SessionEvent, StorageKeys};
    use serde_json::Value;
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{Arc, Mutex},
    };
    use tauri::Manager;

    /// Keychain service of the local database keys, apart from the identity's.
    const SERVICE: &str = if cfg!(debug_assertions) {
        "xyz.block.buzz.desktop.e2ee.debug"
    } else {
        "xyz.block.buzz.desktop.e2ee"
    };
    /// Most communities with a running session.
    const MAX_SESSIONS: usize = 8;

    struct Running {
        viewer: String,
        session: Arc<Session>,
    }

    #[derive(Default)]
    pub(crate) struct E2eeHost(Mutex<HashMap<String, Running>>);

    impl E2eeHost {
        fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Running>> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    /// `wss://host[:port]` of a community origin, as NIP-42 names the relay.
    fn relay_url(community: &str) -> Result<(String, String)> {
        let origin = crate::relay::origin(community)?;
        let authority = origin.authority().to_owned();
        Ok((format!("wss://{authority}"), authority))
    }

    /// The two SQLCipher keys for `account`, created in the OS credential
    /// store on first use.
    fn storage_keys(account: &str) -> Result<StorageKeys> {
        use buzz_credential_store::{self as store, Error};
        let split = |bytes: &[u8]| -> Result<StorageKeys> {
            let (mls, index) = bytes
                .split_at_checked(32)
                .ok_or("Saved encryption keys are damaged")?;
            Ok(StorageKeys {
                mls: mls
                    .try_into()
                    .map_err(|_| "Saved encryption keys are damaged")?,
                index: index
                    .try_into()
                    .map_err(|_| "Saved encryption keys are damaged")?,
            })
        };
        match store::read(SERVICE, account) {
            Ok(saved) => split(&saved),
            Err(Error::Absent) => {
                let mut fresh = zeroize::Zeroizing::new([0u8; 64]);
                getrandom::fill(fresh.as_mut_slice())
                    .map_err(|_| "Could not create encryption keys")?;
                match store::add(SERVICE, account, fresh.as_slice()) {
                    Ok(()) => split(fresh.as_slice()),
                    // Another window created them first.
                    Err(Error::Occupied) => split(
                        &store::read(SERVICE, account)
                            .map_err(|_| "Could not read encryption keys")?,
                    ),
                    Err(_) => Err("Could not save encryption keys".into()),
                }
            }
            Err(_) => Err("Could not read encryption keys".into()),
        }
    }

    pub(super) async fn start<R: tauri::Runtime>(
        app: tauri::AppHandle<R>,
        host: &E2eeHost,
        identity: &IdentityHost,
        community: String,
        expected_viewer: String,
        on_event: tauri::ipc::Channel<Value>,
    ) -> Result<()> {
        let (relay_url, authority) = relay_url(&community)?;
        let data = app.path().app_data_dir().map_err(|e| e.to_string())?;
        let (secret_key, viewer) = identity
            .with_key(|key, viewer| Ok((zeroize::Zeroizing::new(*key), viewer.to_owned())))
            .await?;
        if viewer != expected_viewer {
            return Err("Encryption account changed".into());
        }
        // One state directory per account and relay: MLS state is per device,
        // and a relay host is not a safe path segment as is.
        let relay_dir: String = authority
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let state_dir: PathBuf = data.join("e2ee").join(relay_dir).join(&viewer);
        let account = format!("{viewer}@{authority}");
        let storage_keys = tauri::async_runtime::spawn_blocking(move || storage_keys(&account))
            .await
            .map_err(|_| "Could not read encryption keys")??;
        let watched = identity.clone();
        let expected = viewer.clone();
        let session = Session::start(
            SessionConfig {
                state_dir,
                secret_key: *secret_key,
                relay_url,
                storage_keys,
            },
            move |event: SessionEvent| {
                // After sign-out or an account switch nothing more is shown.
                if matches!(watched.matches_cached_viewer(&expected), Some(Ok(true))) {
                    if let Ok(value) = serde_json::to_value(&event) {
                        let _ = on_event.send(value);
                    }
                }
            },
        )
        .map_err(|e| e.to_string())?;
        let mut sessions = host.lock();
        if !sessions.contains_key(&community) && sessions.len() >= MAX_SESSIONS {
            return Err("Too many encrypted communities are open".into());
        }
        // Replacing an entry drops its session, which stops it.
        sessions.insert(
            community,
            Running {
                viewer,
                session: Arc::new(session),
            },
        );
        Ok(())
    }

    pub(super) async fn request(
        host: &E2eeHost,
        identity: &IdentityHost,
        community: String,
        command: Value,
    ) -> Result<Value> {
        let command: Command =
            serde_json::from_value(command).map_err(|_| "Invalid encryption command")?;
        let viewer = identity.viewer().await?;
        let session = {
            let mut sessions = host.lock();
            match sessions.get(&community) {
                Some(running) if running.viewer == viewer => running.session.clone(),
                Some(_) => {
                    sessions.remove(&community);
                    return Err("Encryption account changed".into());
                }
                None => return Err("Encryption is not running for this community".into()),
            }
        };
        session.request(command).await
    }

    pub(super) fn stop(host: &E2eeHost, community: &str) -> Result<()> {
        host.lock().remove(community);
        Ok(())
    }
}
