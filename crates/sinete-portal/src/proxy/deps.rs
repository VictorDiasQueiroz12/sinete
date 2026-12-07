use std::fmt;
use std::sync::Arc;

use crate::identity::SessionVerifier;
use crate::recorder::RequestRecorder;
use crate::signer::RemoteSigner;
/// Everything the proxy needs from the rest of the system.
#[derive(Clone)]
pub struct ProxyDeps {
    /// The vault.
    pub signer: Arc<dyn RemoteSigner>,
    /// Checks session tokens on `CONNECT`.
    pub sessions: Arc<dyn SessionVerifier>,
    /// Records sessions and requests.
    pub recorder: Arc<dyn RequestRecorder>,
}

impl fmt::Debug for ProxyDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyDeps")
    }
}
