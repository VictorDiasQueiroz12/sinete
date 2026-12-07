//! The error type of the device flow.

/// Why a portal operation failed. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The configuration file cannot be read.
    #[error("cannot read the agent configuration")]
    ConfigRead,
    /// The configuration is malformed or names an unacceptable endpoint.
    #[error("invalid agent configuration")]
    Config,
    /// A configured CA file cannot be loaded.
    #[error("cannot load a configured TLS CA")]
    Certificate,
    /// `browser_portal_ca` cannot be read or is not a PEM file of valid
    /// X.509 certificates.
    #[error("cannot load browser_portal_ca: expected a PEM file of X.509 certificates")]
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
