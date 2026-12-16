// SPDX-License-Identifier: GPL-3.0-or-later
//! Profile proxy credentials share the account and lifetime of the profile's
//! other secrets. The webview only receives the non-secret endpoint.

use super::{
    invalid, off_async_worker, open_store, CredentialStore, Proxy, CLI_PROXY, UNAVAILABLE,
};
use crate::user_partitions;
use std::io;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) const PREFIX: &str = "transfer_proxy_";

pub(crate) fn key(id: &str) -> String {
    format!("{PREFIX}{id}")
}

pub(crate) fn saved_for(
    store: &CredentialStore,
    owner: Option<i64>,
    id: Option<&str>,
) -> io::Result<Option<Proxy>> {
    let Some(id) = id else {
        return super::saved(store);
    };
    if id.trim().is_empty() {
        return Err(invalid("Missing proxy profile ID."));
    }
    let key = key(id);
    use user_partitions::CheckedRow;
    match user_partitions::resolve_owner_aware_checked(store, owner, &key)
        .map_err(|_| io::Error::other(UNAVAILABLE))?
    {
        CheckedRow::Value(record) => decode(Some(&record)),
        CheckedRow::Absent => Ok(None),
        CheckedRow::Withheld => Err(io::Error::other(UNAVAILABLE)),
    }
}

pub(crate) fn decode(record: Option<&str>) -> io::Result<Option<Proxy>> {
    // A JSON null replaces the whole secret when the user selects Inherit.
    // This lets the account's existing atomic list + credential save handle
    // both setting and clearing an override, including rollback on failure.
    serde_json::from_str::<Option<Proxy>>(record.unwrap_or("null"))
        .map_err(|_| io::Error::other(UNAVAILABLE))?
        .map(Proxy::validate)
        .transpose()
}

/// A provider captures the override when built. A short-lived task-local
/// scope reaches constructors that build HTTP clients. Independent FTP and
/// SSH workers carry their own clone, since spawning a task ends that scope.
#[derive(Clone, Debug, Default)]
pub struct Route(Option<Arc<Proxy>>);

tokio::task_local! { static ROUTE: Route; }

impl Route {
    pub(crate) fn named(id: &str, owner: Option<i64>) -> Result<Self, String> {
        Self::load(Some(id), owner).map_err(|e| e.to_string())
    }
    pub(crate) fn load(id: Option<&str>, owner: Option<i64>) -> io::Result<Self> {
        let Some(id) = id.filter(|id| !id.is_empty()) else {
            return Ok(Self::default());
        };
        if CLI_PROXY.get().is_some() {
            return Ok(Self::default());
        }
        #[cfg(test)]
        {
            let _ = (id, owner);
            Ok(Self::capture())
        }
        #[cfg(not(test))]
        off_async_worker(|| {
            let store =
                CredentialStore::from_cache().ok_or_else(|| io::Error::other(super::LOCKED))?;
            Self::from_store(&store, owner, id)
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(proxy: Arc<Proxy>) -> Self {
        Self(Some(proxy))
    }

    pub(crate) fn from_store(
        store: &CredentialStore,
        owner: Option<i64>,
        id: &str,
    ) -> io::Result<Self> {
        saved_for(store, owner, Some(id)).map(|proxy| Self(proxy.map(Arc::new)))
    }

    pub(crate) fn capture() -> Self {
        ROUTE.try_with(Clone::clone).unwrap_or_default()
    }

    pub(crate) fn selected(&self) -> Option<Arc<Proxy>> {
        self.0.clone()
    }

    pub(crate) fn build<T>(&self, f: impl FnOnce() -> T) -> T {
        ROUTE.sync_scope(self.clone(), f)
    }

    pub(crate) async fn run<F: std::future::Future>(&self, future: F) -> F::Output {
        ROUTE.scope(self.clone(), future).await
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProfileProxyEdit {
    profile_id: String,
    source_id: Option<String>,
    proxy: Option<Proxy>,
}

#[tauri::command]
pub(crate) async fn save_profiles_with_proxy(
    webview: tauri::Webview,
    app: tauri::AppHandle,
    profiles: Vec<serde_json::Value>,
    edit: ProfileProxyEdit,
    expected_user_id: i64,
    expected_revision: String,
) -> Result<Vec<serde_json::Value>, String> {
    crate::only_main_window(webview.label(), "save_profiles_with_proxy")?;
    let store = open_store()?;
    let ProfileProxyEdit {
        profile_id,
        source_id,
        proxy,
    } = edit;
    if profile_id.trim().is_empty()
        || !profiles
            .iter()
            .any(|p| p.get("id").and_then(|v| v.as_str()) == Some(&profile_id))
    {
        return Err("Missing proxy profile.".into());
    }
    let value = off_async_worker(|| {
        user_partitions::credential_write_user_guard(
            user_partitions::active_user_for_save()?,
            Some(expected_user_id),
        )?;
        let source = source_id.as_deref().unwrap_or(&profile_id);
        let proxy = proxy
            .map(|proxy| super::draft_for(&store, Some(expected_user_id), Some(source), proxy))
            .transpose()
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&proxy)
            .map(Zeroizing::new)
            .map_err(|_| "Cannot encode proxy settings.".to_string())
    })?;
    user_partitions::user_partitions_save_profiles_and_credential(
        app,
        profiles,
        Some((key(&profile_id), value.to_string())),
        Some(expected_user_id),
        Some(expected_revision),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn concurrent_profiles_override_the_default_only_for_their_own_workers() {
        use super::super::{current, TEST_PROXY};
        let proxy = |port: u16| {
            Arc::new(decode(Some(&format!(r#"{{"endpoint":{{"kind":"http","host":"proxy","port":{port},"username":""}},"password":""}}"#))).unwrap().unwrap())
        };
        let port = || current().unwrap().unwrap().endpoint.port;
        let worker = |expected| async move {
            tokio::task::yield_now().await;
            assert_eq!(port(), expected);
            let captured = Route::capture();
            tokio::spawn(async move {
                assert_eq!(captured.build(port), expected);
            })
            .await
            .unwrap();
        };
        TEST_PROXY
            .scope(proxy(8080), async {
                let a = Route(Some(proxy(8081)));
                let b = Route(Some(proxy(8082)));
                tokio::join!(a.run(worker(8081)), b.run(worker(8082)), async {
                    assert_eq!(port(), 8080);
                });
                assert_eq!(port(), 8080);
            })
            .await;
        assert!(current().unwrap().is_none());
    }

    #[test]
    fn only_a_missing_or_cleared_override_inherits() {
        assert!(decode(None).unwrap().is_none());
        assert!(decode(Some("null")).unwrap().is_none());
        assert!(decode(Some("bad record")).is_err());
        assert!(decode(Some(
            r#"{"endpoint":{"kind":"http","host":"proxy","port":0,"username":""},"password":""}"#
        ))
        .is_err());
        assert_ne!(key("a"), key("b"));
    }
}
