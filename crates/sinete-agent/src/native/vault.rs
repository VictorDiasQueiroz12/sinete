//! The Vault as the engine sees it.

use std::future::Future;
use std::pin::Pin;

use crate::portal::{NativeClient, NativeError, NativeList, SignInput};

/// A boxed future, so that [`NativeVault`] can be used as `dyn`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The two native routes of the Vault. [`NativeClient`] is the real one;
/// tests use a fake.
pub trait NativeVault: Send + Sync + 'static {
    /// The certificates the person may use on this computer.
    fn list(&self) -> BoxFuture<'_, Result<NativeList, NativeError>>;

    /// One signature over a digest.
    fn sign(&self, input: SignInput) -> BoxFuture<'_, Result<Vec<u8>, NativeError>>;
}

impl NativeVault for NativeClient {
    fn list(&self) -> BoxFuture<'_, Result<NativeList, NativeError>> {
        Box::pin(NativeClient::list(self))
    }

    fn sign(&self, input: SignInput) -> BoxFuture<'_, Result<Vec<u8>, NativeError>> {
        Box::pin(async move { NativeClient::sign(self, &input).await })
    }
}
