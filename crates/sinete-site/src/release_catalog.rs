//! Client downloads from the trusted GitHub Releases synchronization cache.

use std::fs;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{Context, SHA256};
use axum::body::Body;
use axum::http::{HeaderValue, header};
use axum::response::Response;
use serde::Deserialize;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;

const MAX_CATALOG_BYTES: u64 = 8 * 1024;
const MAX_ASSET_BYTES: u64 = 256 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const REPOSITORY: &str = "ryro-hq/sinete";
const MACOS_PREVIEW_NAME: &str = "sinete-macos-arm64-preview.zip";
const WINDOWS_PREVIEW_NAME: &str = "sinete-windows-x86_64-preview.zip";
const WINDOWS_MSI_NAME: &str = "sinete-windows-x86_64.msi";
const WINDOWS_UNSIGNED_MSI_NAME: &str = "sinete-windows-x86_64-unsigned.msi";
/// Canonical path pattern for the member-only attachment endpoint.
pub const ASSET_ROUTE: &str = "/downloads/{platform}/{sha256}";
/// The upstream release listing supplying the catalog.
pub const RELEASES_URL: &str = "https://github.com/ryro-hq/sinete/releases";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
/// An architecture and operating system supported by the client catalog.
pub enum Platform {
    #[serde(rename = "macos-arm64")]
    /// macOS on Apple Silicon.
    MacosArm64,
    #[serde(rename = "macos-x86_64")]
    /// macOS on Intel.
    MacosX86_64,
    #[serde(rename = "windows-x86_64")]
    /// Windows on x64.
    WindowsX86_64,
    #[serde(rename = "windows-arm64")]
    /// Windows on ARM64.
    WindowsArm64,
}

impl Platform {
    /// All catalog platforms in display order.
    pub const ALL: [Self; 4] = [
        Self::MacosArm64,
        Self::MacosX86_64,
        Self::WindowsX86_64,
        Self::WindowsArm64,
    ];

    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::WindowsArm64 => "windows-arm64",
        }
    }

    /// The display name shown in the console.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MacosArm64 => "macOS · Apple Silicon",
            Self::MacosX86_64 => "macOS · Intel",
            Self::WindowsX86_64 => "Windows · x64",
            Self::WindowsArm64 => "Windows · ARM64",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// A package validated against the expected GitHub Releases metadata.
pub struct Asset {
    platform: Platform,
    /// The GitHub release tag.
    pub tag: String,
    /// The original, validated asset filename.
    pub name: String,
    /// The lowercase SHA-256 of the release asset.
    pub sha256: String,
    size: u64,
    /// Whether the source release is marked as a prerelease.
    pub prerelease: bool,
}

impl Asset {
    fn valid(&self) -> bool {
        let tag = self.tag.as_bytes();
        !tag.is_empty()
            && tag.len() <= 128
            && tag[0].is_ascii_alphanumeric()
            && tag
                .iter()
                .copied()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            && (1..=MAX_ASSET_BYTES).contains(&self.size)
            && self.sha256.len() == 64
            && self.sha256.bytes().all(|byte| HEX_DIGITS.contains(&byte))
            && self.valid_name()
    }

    fn valid_name(&self) -> bool {
        match self.name.as_str() {
            MACOS_PREVIEW_NAME => return self.platform == Platform::MacosArm64 && self.prerelease,
            WINDOWS_PREVIEW_NAME | WINDOWS_UNSIGNED_MSI_NAME => {
                return self.platform == Platform::WindowsX86_64 && self.prerelease;
            }
            WINDOWS_MSI_NAME => return self.platform == Platform::WindowsX86_64,
            _ => {}
        }
        let Some((base, extension)) = self.name.rsplit_once('.') else {
            return false;
        };
        base.strip_prefix("sinete-agent-") == Some(self.platform.slug())
            && match self.platform {
                Platform::MacosArm64 | Platform::MacosX86_64 => {
                    matches!(extension, "pkg" | "dmg" | "zip")
                }
                Platform::WindowsX86_64 | Platform::WindowsArm64 => {
                    matches!(extension, "msi" | "exe" | "zip")
                }
            }
    }

    /// Whether this is a simulated-client preview.
    #[must_use]
    pub fn is_preview(&self) -> bool {
        matches!(
            self.name.as_str(),
            MACOS_PREVIEW_NAME | WINDOWS_PREVIEW_NAME
        )
    }

    /// Whether this is the release workflow's explicitly unsigned MSI.
    #[must_use]
    pub fn is_unsigned_msi(&self) -> bool {
        self.name == WINDOWS_UNSIGNED_MSI_NAME
    }

    /// The upstream release page.
    #[must_use]
    pub fn release_url(&self) -> String {
        format!("{RELEASES_URL}/tag/{}", self.tag)
    }

    /// The attachment path pinned to this package digest.
    #[must_use]
    pub fn download_path(&self) -> String {
        format!("/downloads/{}/{}", self.platform.slug(), self.sha256)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// A bounded snapshot of the synced GitHub Releases metadata.
pub struct Catalog {
    schema: u32,
    repository: String,
    assets: Vec<Asset>,
}

impl Catalog {
    fn load(directory: &Path) -> Option<Self> {
        let path = directory.join("catalog.json");
        let file = open_regular_file(&path)?;
        if file.metadata().ok()?.len() > MAX_CATALOG_BYTES {
            return None;
        }
        let mut json = Vec::new();
        file.take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut json)
            .ok()?;
        if json.len() as u64 > MAX_CATALOG_BYTES {
            return None;
        }
        let catalog: Self = serde_json::from_slice(&json).ok()?;
        if catalog.schema != 1
            || catalog.repository != REPOSITORY
            || catalog.assets.len() > Platform::ALL.len()
            || catalog.assets.iter().enumerate().any(|(index, asset)| {
                !asset.valid()
                    || catalog.assets[..index]
                        .iter()
                        .any(|previous| previous.platform == asset.platform)
            })
        {
            return None;
        }
        Some(catalog)
    }

    /// Whether the source catalog has any desktop-client assets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// The single release asset available for the selected platform.
    #[must_use]
    pub fn asset(&self, platform: Platform) -> Option<&Asset> {
        self.assets.iter().find(|asset| asset.platform == platform)
    }
}

fn open_regular_file(path: &Path) -> Option<File> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

fn verified_file(directory: &Path, asset: &Asset) -> Option<File> {
    let path = directory.join(format!("{}.asset", asset.sha256));
    let mut file = open_regular_file(&path)?;
    if file.metadata().ok()?.len() != asset.size {
        return None;
    }
    let mut context = Context::new(&SHA256);
    let mut limited = (&mut file).take(asset.size + 1);
    let mut buffer = vec![0; READ_CHUNK_BYTES];
    loop {
        let read = limited.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    let actual = context.finish();
    if file.stream_position().ok()? != asset.size
        || !actual
            .as_ref()
            .iter()
            .zip(asset.sha256.as_bytes().as_chunks::<2>().0)
            .all(|(byte, encoded)| {
                let hex = [
                    HEX_DIGITS[usize::from(byte >> 4)],
                    HEX_DIGITS[usize::from(byte & 0x0f)],
                ];
                *encoded == hex
            })
    {
        return None;
    }

    // The synchronizer publishes immutable digest-addressed files. Keep the
    // verified descriptor so renames or removals cannot switch the response.
    file.seek(SeekFrom::Start(0)).ok()?;
    Some(file)
}

/// Reads and validates the latest complete snapshot from the local cache.
pub async fn read_catalog(directory: Option<PathBuf>) -> Option<Catalog> {
    let directory = directory?;
    tokio::task::spawn_blocking(move || Catalog::load(&directory))
        .await
        .ok()
        .flatten()
}

/// Validates a listed asset before building the streamed attachment response.
/// Authenticate the caller before invoking this function.
pub async fn open_asset(
    directory: Option<PathBuf>,
    platform: &str,
    sha256: String,
) -> Option<Response> {
    let platform = Platform::ALL
        .into_iter()
        .find(|entry| entry.slug() == platform)?;
    let directory = directory?;
    let (asset, file) = tokio::task::spawn_blocking(move || {
        let catalog = Catalog::load(&directory)?;
        let asset = catalog
            .assets
            .into_iter()
            .find(|asset| asset.platform == platform && asset.sha256 == sha256)?;
        let file = verified_file(&directory, &asset)?;
        Some((asset, file))
    })
    .await
    .ok()
    .flatten()?;

    let file = tokio::fs::File::from_std(file).take(asset.size);
    let stream = ReaderStream::with_capacity(file, READ_CHUNK_BYTES);
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(asset.size));
    let attachment = format!("attachment; filename=\"{}\"", asset.name);
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&attachment).ok()?,
    );
    Some(response)
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;

    pub(crate) const SAMPLE_ZIP_BYTES: &[u8] = b"PK\x03\x04fixture";
    pub(crate) const PREVIEW_SHA256: &str =
        "102855d599837ca8258d565736139b711e301989df39f506468076decfea1dac";

    pub(crate) struct SampleCache(pub(crate) PathBuf);

    impl SampleCache {
        pub(crate) fn new() -> Self {
            let path = std::env::temp_dir().join(format!("sinete-releases-{}", Uuid::now_v7()));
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

        pub(crate) fn write_preview(&self, bytes: &[u8]) {
            let staging = self.0.join("asset.staging");
            fs::write(&staging, bytes).unwrap();
            fs::rename(staging, self.0.join(format!("{PREVIEW_SHA256}.asset"))).unwrap();
        }

        pub(crate) fn catalog(&self) -> Option<Catalog> {
            Catalog::load(&self.0)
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
            "name": MACOS_PREVIEW_NAME,
            "sha256": PREVIEW_SHA256,
            "size": SAMPLE_ZIP_BYTES.len(),
            "prerelease": true
        })
    }

    #[test]
    fn validates_github_repository_and_metadata_before_exposing_a_catalog() {
        let cache = SampleCache::new();
        assert!(cache.catalog().is_none());
        cache.publish(&[]);
        assert!(cache.catalog().unwrap().assets.is_empty());
        let preview = preview_asset();
        cache.publish(&[preview.clone(), preview.clone()]);
        assert!(cache.catalog().is_none());

        for (field, value) in [
            ("platform", json!("linux-x86_64")),
            ("tag", json!("bad/path")),
            ("tag", json!("../v1.2.3")),
            ("name", json!("../sinete-agent-macos-arm64.pkg")),
            ("name", json!("sinete-agent-windows-arm64.msi")),
            ("prerelease", json!(false)),
            ("size", json!(MAX_ASSET_BYTES + 1)),
            ("sha256", json!(PREVIEW_SHA256.to_uppercase())),
            ("download_url", json!("https://invalid.example/client.zip")),
        ] {
            let mut invalid = preview.clone();
            invalid[field] = value;
            cache.publish(&[invalid]);
            assert!(cache.catalog().is_none(), "{field}");
        }
        cache.write_catalog(
            &json!({"schema": 1, "repository": "foreign/sinete", "assets": [preview.clone()]}),
        );
        assert!(cache.catalog().is_none());
        cache.publish(&[preview]);
        let catalog = cache.catalog().unwrap();
        let asset = catalog.asset(Platform::MacosArm64).unwrap();
        assert_eq!(
            asset.release_url(),
            "https://github.com/ryro-hq/sinete/releases/tag/v1.2.3"
        );
    }

    #[test]
    fn serves_the_verified_descriptor_after_atomic_replacement_and_rejects_corruption() {
        let cache = SampleCache::new();
        cache.publish(&[preview_asset()]);
        let catalog = cache.catalog().unwrap();
        let asset = catalog.asset(Platform::MacosArm64).unwrap();
        assert!(verified_file(&cache.0, asset).is_none());

        cache.write_preview(SAMPLE_ZIP_BYTES);
        let mut verified = verified_file(&cache.0, asset).unwrap();
        let mut tampered = SAMPLE_ZIP_BYTES.to_vec();
        tampered[4] ^= 1;
        cache.write_preview(&tampered);
        assert!(verified_file(&cache.0, asset).is_none());
        let mut received = Vec::new();
        verified.read_to_end(&mut received).unwrap();
        assert_eq!(received, SAMPLE_ZIP_BYTES);

        cache.write_preview(&SAMPLE_ZIP_BYTES[1..]);
        assert!(verified_file(&cache.0, asset).is_none());
    }

    #[test]
    fn accepts_windows_x64_release_installers_and_restricts_unsigned_to_prereleases() {
        let cache = SampleCache::new();
        for (name, platform, prerelease, valid) in [
            (WINDOWS_MSI_NAME, "windows-x86_64", false, true),
            (WINDOWS_MSI_NAME, "windows-x86_64", true, true),
            (WINDOWS_UNSIGNED_MSI_NAME, "windows-x86_64", true, true),
            (WINDOWS_UNSIGNED_MSI_NAME, "windows-x86_64", false, false),
            (WINDOWS_MSI_NAME, "windows-arm64", false, false),
            (WINDOWS_UNSIGNED_MSI_NAME, "windows-arm64", true, false),
        ] {
            let mut asset = preview_asset();
            asset["name"] = json!(name);
            asset["platform"] = json!(platform);
            asset["prerelease"] = json!(prerelease);
            cache.publish(&[asset]);
            let catalog = cache.catalog();
            assert_eq!(catalog.is_some(), valid, "{name}, {platform}, {prerelease}");
            if let Some(catalog) = catalog {
                let asset = catalog.asset(Platform::WindowsX86_64).unwrap();
                assert_eq!(asset.is_unsigned_msi(), name == WINDOWS_UNSIGNED_MSI_NAME);
                assert!(!asset.is_preview());
            }
        }
    }
}
