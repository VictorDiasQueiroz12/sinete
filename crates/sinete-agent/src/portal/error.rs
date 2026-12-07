//! The error type of the device flow.

/// Why a portal operation failed. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The typed Sinete address is not an address this agent accepts.
    #[error("the Sinete address is not valid")]
    Address,
    /// The address does not answer as a Sinete: no discovery document, or
    /// one that is invalid, from another host, or served without HTTPS.
    #[error("this address does not answer as a Sinete")]
    NotASinete,
    /// The address cannot be reached at all.
    #[error("no connection to Sinete")]
    NoNetwork,
    /// The agent's data folder for this Sinete cannot be read or written.
    #[error("cannot read or write the agent's data folder")]
    Store,
    /// The settings stored for this Sinete are not valid.
    #[error("the stored settings of this Sinete are not valid")]
    StoredSettings,
    /// This computer holds no device certificate yet: pair it first.
    #[error("this computer is not paired with Sinete yet")]
    NotPaired,
    /// An internal configuration value (such as a portal address) is not
    /// acceptable.
    #[error("invalid agent configuration")]
    Config,
    /// A CA the Sinete publishes cannot be loaded.
    #[error("cannot load a TLS CA of this Sinete")]
    Certificate,
    /// The portal CA cannot be used for the browser: not PEM, or not valid
    /// X.509 certificates.
    #[error("cannot use the portal CA for the browser: expected X.509 certificates")]
    BrowserPortalCa,
    /// The device certificate, its key or its device-id SAN is invalid.
    #[error("cannot load the device identity or its device-id URI SAN")]
    DeviceIdentity,
    /// The system random number generator failed.
    #[error("cannot generate a secure random value")]
    Random,
    /// The Console's pairing endpoints cannot be reached.
    #[error("cannot reach the Sinete pairing service")]
    PairService,
    /// The Console answered the pairing with something unexpected.
    #[error("the Sinete pairing response is invalid")]
    PairResponse,
    /// The pairing window closed or the Console refused the pairing.
    #[error("the device pairing expired or was refused")]
    PairExpired,
    /// The device session expired.
    #[error("the Sinete device session expired")]
    Expired,
    /// The Edge knows this computer but an administrator has not released
    /// it yet.
    #[error("an administrator has not released this computer yet")]
    DeviceNotReleased,
    /// The Sinete's certificates no longer match what this computer stored
    /// when it was paired: pair it again.
    #[error("this Sinete changed its security settings; pair this computer again")]
    SecurityChanged,
    /// The Edge no longer accepts the device session: pair the device
    /// again. The Edge does not say why (for example, the device was
    /// revoked in the Console).
    #[error("the Sinete device session is no longer valid; pair this device again")]
    SessionInvalid,
    /// No verified mTLS connection to the Edge could be opened.
    #[error("cannot open a verified mTLS connection to the Sinete Edge")]
    EdgeConnect,
    /// The Edge refused the tunnel with this HTTP status.
    #[error("the Sinete Edge refused the connection (HTTP {0})")]
    EdgeDenied(u16),
    /// The certificate rule asks for recent identity confirmation.
    #[error("the certificate requires recent identity confirmation")]
    AssuranceRequired,
    /// The Edge's answer to the tunnel request is malformed.
    #[error("the Sinete Edge returned an invalid response")]
    EdgeResponse,
    /// The portal's TLS certificate does not verify.
    #[error("the TLS certificate presented for the portal is invalid")]
    PortalTls,
    /// The portal's HTTP response cannot be read.
    #[error("cannot read the portal response")]
    PortalResponse,
    /// The portal did not answer in time.
    #[error("the portal request timed out")]
    PortalTimeout,
    /// The portal answered with this non-success HTTP status.
    #[error("the portal returned HTTP {0}")]
    PortalDenied(u16),
    /// The output file or the terminal cannot be written.
    #[error("cannot write the output file or terminal")]
    Output,
    /// The browser or its loopback proxy cannot be started, or it failed.
    #[error("cannot start the configured browser or its local proxy")]
    Browser,
}
