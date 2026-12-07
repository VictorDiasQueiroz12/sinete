use std::fmt;

use http::Uri;

use crate::s3::Credentials;

/// Where and how to reach the bucket.
#[derive(Clone)]
pub struct S3Config {
    /// Endpoint, for example `https://s3.sa-east-1.amazonaws.com`.
    pub endpoint: Uri,
    /// Region used in the signature, for example `sa-east-1`.
    pub region: String,
    /// The bucket (created beforehand with Object Lock enabled).
    pub bucket: String,
    /// Path-style URLs (`endpoint/bucket/key`), needed by most
    /// S3-compatible servers; otherwise virtual-hosted (`bucket.endpoint`).
    pub path_style: bool,
    /// Credentials.
    pub credentials: Credentials,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("credentials", &self.credentials)
            .finish()
    }
}
