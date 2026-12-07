//! SSO authentication for desktop releases and their download page.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::auth::AuthError;
use crate::http::{self, ConsoleState};
use crate::release_catalog;
use crate::ui;

pub(crate) use crate::release_catalog::ASSET_ROUTE;

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let session = http::read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let catalog = release_catalog::read_catalog(state.release_cache.clone()).await;
    Ok(ui::downloads(&session, catalog.as_ref()).into_response())
}

pub(crate) async fn asset(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path((platform, sha256)): Path<(String, String)>,
) -> Result<Response, AuthError> {
    http::read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    Ok(
        release_catalog::open_asset(state.release_cache.clone(), &platform, sha256)
            .await
            .unwrap_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    "Arquivo de release indisponível. Atualize a página de downloads.",
                )
                    .into_response()
            }),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use std::{env, fs, path::PathBuf};

    use crate::release_catalog::{Catalog, read_catalog};

    const REPOSITORY: &str = "ryro-hq/sinete";
    const PREVIEW_NAME: &str = "sinete-macos-arm64-preview.zip";

    pub(crate) const SAMPLE_ZIP_BYTES: &[u8] = b"PK\x03\x04fixture";
    pub(crate) const PREVIEW_SHA256: &str =
        "102855d599837ca8258d565736139b711e301989df39f506468076decfea1dac";

    pub(crate) struct SampleCache(pub(crate) PathBuf);

    impl SampleCache {
        pub(crate) fn new() -> Self {
            let path = env::temp_dir().join(format!("sinete-releases-{}", Uuid::now_v7()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        pub(crate) fn publish(&self, assets: &[Value]) {
            self.write_catalog(&json!({"schema": 1, "repository": REPOSITORY, "assets": assets}));
        }

        fn write_catalog(&self, json: &Value) {
            let staging = self.0.join("catalog.staging");
            fs::write(&staging, serde_json::to_vec(json).unwrap()).unwrap();
            fs::rename(staging, self.0.join("catalog.json")).unwrap();
        }

        #[cfg(sinete_db_tests)]
        pub(crate) fn write_preview(&self, bytes: &[u8]) {
            let staging = self.0.join("asset.staging");
            fs::write(&staging, bytes).unwrap();
            fs::rename(staging, self.0.join(format!("{PREVIEW_SHA256}.asset"))).unwrap();
        }

        pub(crate) async fn catalog(&self) -> Option<Catalog> {
            read_catalog(Some(self.0.clone())).await
        }
    }

    impl Drop for SampleCache {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn preview_asset() -> Value {
        json!({
            "platform": "macos-arm64",
            "tag": "v1.2.3",
            "name": PREVIEW_NAME,
            "sha256": PREVIEW_SHA256,
            "size": SAMPLE_ZIP_BYTES.len(),
            "prerelease": true
        })
    }
}
