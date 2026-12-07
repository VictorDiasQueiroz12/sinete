//! Messages exchanged between the desktop app and the agent service.
//!
//! Every frame on the wire is a JSON object prefixed by its length (see
//! [`super::codec`]). The app sends [`ClientFrame`]s; the service answers
//! with [`ServerFrame`]s, which are either a reply to a request (matched by
//! `id`) or an unsolicited [`Event`].
//!
//! All types reject unknown fields, so a frame produced by a different
//! build or crafted by another program fails loudly instead of being half
//! understood. The frames carry no version: both ends ship in the same
//! archive and speak one current shape.
//!
//! The device session token and the device key never leave the service.
//! The device-flow user code shown during login
//! is meant to be read by the user and is not a credential on its own.

use serde::{Deserialize, Serialize};

/// A frame sent by the desktop app to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFrame {
    /// Request identifier chosen by the app, echoed in the reply.
    pub id: u64,
    /// What the app asks for.
    pub request: Request,
}

impl ClientFrame {
    /// Builds a frame for `request`.
    #[must_use]
    pub fn new(id: u64, request: Request) -> Self {
        Self { id, request }
    }
}

/// A frame sent by the service to the desktop app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFrame {
    /// Reply or event.
    pub message: ServerMessage,
}

impl ServerFrame {
    /// Builds a reply frame to the request with identifier `id`.
    #[must_use]
    pub fn reply(id: u64, response: Response) -> Self {
        Self {
            message: ServerMessage::Reply { id, response },
        }
    }

    /// Builds an event frame.
    #[must_use]
    pub fn event(event: Event) -> Self {
        Self {
            message: ServerMessage::Event { event },
        }
    }
}

/// Body of a [`ServerFrame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ServerMessage {
    /// Answer to the request with the same `id`.
    Reply {
        /// Identifier of the request being answered.
        id: u64,
        /// The answer.
        response: Response,
    },
    /// Something happened that the app should show.
    Event {
        /// The event.
        event: Event,
    },
}

/// Requests from the app to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Request {
    /// Current state of the agent.
    Status,
    /// Start an OAuth device-flow login. The service talks to the identity
    /// provider and keeps the resulting token; the app only shows the code.
    StartLogin,
    /// The user's answer to a [`PickRequest`].
    PickCertificate(PickCertificateResponse),
    /// Notices published by the organization for this user.
    ListNotices,
    /// What this user did with certificates recently.
    MyUsage,
    /// Pause or resume the token relay.
    SetPaused {
        /// `true` to pause, `false` to resume.
        paused: bool,
    },
    /// What the native store holds now: the organization's certificates by
    /// name, whether the computer is released, and whether each is
    /// installed. Answered with [`Response::Native`].
    NativeStatus,
    /// The user's answer to a [`ConfirmRequest`].
    ConfirmUse(ConfirmUseAnswer),
    /// Sign out: the session ends and every certificate leaves the
    /// operating system's store before the answer.
    SignOut,
}

/// Responses from the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Response {
    /// Answer to [`Request::Status`].
    Status(StatusInfo),
    /// Answer to [`Request::StartLogin`].
    LoginStarted(DeviceFlowInfo),
    /// Answer to [`Request::ListNotices`].
    Notices(NoticeList),
    /// Answer to [`Request::MyUsage`].
    Usage(UsageReport),
    /// Answer to [`Request::NativeStatus`].
    Native(NativeInfo),
    /// The request was accepted and has no other result.
    Ack,
    /// The request failed.
    Error(ErrorInfo),
}

/// Events pushed by the service without a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Event {
    /// A program asked for a certificate and the user must choose one.
    PickCertificate(PickRequest),
    /// The device-flow login finished and a device session is open.
    LoginCompleted(SessionInfo),
    /// A new notice arrived.
    Notice(Notice),
    /// The agent was paused or resumed.
    PausedChanged {
        /// Whether the agent is now paused.
        paused: bool,
    },
    /// The login attempt or the device session ended.
    SessionEnded {
        /// What ended and why.
        reason: SessionEndReason,
    },
    /// The native store changed: a certificate was added, replaced or
    /// removed, or the computer's state changed.
    NativeChanged(NativeInfo),
    /// A program asked to sign with a certificate and no confirmation is
    /// open for it: the user allows or denies, once per window.
    ConfirmUse(ConfirmRequest),
    /// The question of a [`ConfirmRequest`] is no longer open (answered,
    /// timed out or the session ended): the app closes it.
    ConfirmUseClosed {
        /// The request that closed.
        request: ConfirmRequestId,
    },
}

/// Why [`Event::SessionEnded`] was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndReason {
    /// The pairing expired or was refused before a session opened.
    PairingFailed,
    /// The device session reached its expiry; the user logs in again.
    Expired,
    /// The Sinete no longer accepts the device session (revoked or invalid).
    Invalid,
    /// The user signed out.
    SignedOut,
}

/// The device session opened by the device-flow login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    /// Device identifier from the device certificate.
    pub device_id: String,
    /// Seconds until the session expires.
    pub expires_in_secs: u32,
}

/// Snapshot of the agent's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusInfo {
    /// Version of the agent service.
    pub agent_version: String,
    /// Logged-in user, if any.
    pub user: Option<UserInfo>,
    /// Whether the device key is in the TPM and attested by the server.
    pub device_attested: bool,
    /// Whether the mTLS tunnel to the edge is up. The live agent has no
    /// tunnel and always reports `false`.
    pub edge_connected: bool,
    /// Whether the relay is paused.
    pub paused: bool,
    /// A certificate choice waiting for the user, if any.
    pub pending_pick: Option<PickRequest>,
    /// The paired device session, if one is open.
    pub session: Option<SessionInfo>,
}

/// Public information about the logged-in user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserInfo {
    /// Name to show.
    pub display_name: String,
    /// E-mail address of the account.
    pub email: String,
    /// Organization the user belongs to.
    pub organization: String,
}

/// What the user needs to finish an OAuth device-flow login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceFlowInfo {
    /// Page the user opens in the system browser.
    pub verification_uri: String,
    /// Short code the user types on that page.
    pub user_code: String,
    /// Seconds until the code expires.
    pub expires_in_secs: u32,
}

/// Identifier of a pending certificate choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PickRequestId(pub u64);

/// Identifier of a pending use confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfirmRequestId(pub u64);

/// A program asked to sign with a certificate: the user confirms once per
/// window for that certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    /// Identifier to answer with.
    pub id: ConfirmRequestId,
    /// The certificate's name, as the person sees it.
    pub certificate: String,
    /// The program that asked, when the agent could tell (Windows). `None`
    /// on macOS, where the system does not name the caller.
    pub program: Option<ProgramInfo>,
    /// How long an allowed use stays open, in seconds.
    pub window_secs: u32,
}

/// The user's answer to a [`ConfirmRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmUseAnswer {
    /// The request being answered.
    pub request: ConfirmRequestId,
    /// `true` opens the window for the certificate.
    pub allow: bool,
}

/// Where the native store stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeState {
    /// No session: nothing is installed.
    Off,
    /// The session is open and an administrator has not released this
    /// computer: nothing is installed.
    NotReleased,
    /// The list was fetched and the store matches it.
    Ready,
    /// The Sinete could not be reached at the last check; what was
    /// installed stays until it answers or the session ends.
    Unreachable,
    /// The system's own component is missing: the key storage provider
    /// is not installed or registered (Windows), or the token extension is
    /// not enabled (macOS). Nothing is installed; the person has to install
    /// Sinete again or enable the component.
    ComponentMissing,
}

/// One certificate of the native list, for the app's screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCertificateInfo {
    /// Vault identifier.
    pub id: CertificateId,
    /// The name the person sees.
    pub label: String,
    /// End of validity, seconds since the epoch.
    pub not_after_unix: i64,
    /// `false` when the person has to confirm their identity again before
    /// the certificate can be used.
    pub ready: bool,
    /// Whether it is in the operating system's store now.
    pub installed: bool,
}

/// What the native store holds: the answer to [`Request::NativeStatus`] and
/// the payload of [`Event::NativeChanged`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInfo {
    /// Where the store stands.
    pub state: NativeState,
    /// The organization's certificates the person may use here.
    pub certificates: Vec<NativeCertificateInfo>,
    /// The organization's display name, when the Sinete gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// The display name of the person signed in, when the Sinete gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
}

/// Identifier of a certificate, as assigned by the vault.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CertificateId(pub String);

/// A program asked for a certificate through the KSP or PKCS#11 module and
/// more than one is allowed: the user picks one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickRequest {
    /// Identifier to answer with.
    pub id: PickRequestId,
    /// Program that asked.
    pub program: ProgramInfo,
    /// Certificates the policy allows for this program.
    pub candidates: Vec<CertificateSummary>,
}

/// The program that asked for a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramInfo {
    /// File name of the executable.
    pub name: String,
    /// Full path of the executable.
    pub path: String,
    /// Code-signing publisher, when the binary is signed.
    pub publisher: Option<String>,
}

/// Kind of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateKind {
    /// e-CNPJ (company).
    ECnpj,
    /// e-CPF (person).
    ECpf,
    /// Any other certificate.
    Other,
}

/// What the app shows about a certificate. No key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateSummary {
    /// Vault identifier.
    pub id: CertificateId,
    /// Holder name from the subject.
    pub holder: String,
    /// CNPJ or CPF, formatted.
    pub document: String,
    /// Kind of certificate.
    pub kind: CertificateKind,
    /// Expiry date (ISO 8601, `YYYY-MM-DD`).
    pub not_after: String,
}

/// The user's answer to a [`PickRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickCertificateResponse {
    /// The request being answered.
    pub request: PickRequestId,
    /// Chosen certificate, or `None` if the user cancelled.
    pub certificate: Option<CertificateId>,
}

/// Severity of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeLevel {
    /// Informational.
    Info,
    /// Needs attention soon (for example, a certificate about to expire).
    Warning,
    /// Needs attention now.
    Critical,
}

/// A notice for the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    /// Identifier.
    pub id: String,
    /// Severity.
    pub level: NoticeLevel,
    /// Short title.
    pub title: String,
    /// Body text.
    pub body: String,
    /// When it was published (RFC 3339).
    pub published_at: String,
}

/// List of notices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeList {
    /// Notices, newest first.
    pub notices: Vec<Notice>,
}

/// How a certificate was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPath {
    /// Through the local proxy, from the browser.
    Proxy,
    /// Through the KSP or PKCS#11 module, from a desktop program.
    Token,
}

/// One line of the "my usage" report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEntry {
    /// Holder of the certificate used.
    pub certificate_holder: String,
    /// How it was used.
    pub path: AccessPath,
    /// Portal host (proxy) or program name (token).
    pub target: String,
    /// Number of uses in the period.
    pub count: u32,
    /// Last use (RFC 3339).
    pub last_used_at: String,
}

/// The user's own recent usage, as recorded by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageReport {
    /// Number of days covered.
    pub period_days: u32,
    /// Usage lines.
    pub entries: Vec<UsageEntry>,
}

/// Machine-readable error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The frame could not be decoded.
    BadRequest,
    /// The request needs a logged-in user.
    NotLoggedIn,
    /// The referenced pick request does not exist or has expired.
    UnknownPickRequest,
    /// The referenced confirmation does not exist or is closed.
    UnknownConfirmRequest,
    /// Not implemented yet in this build.
    Unsupported,
    /// Something failed inside the service.
    Internal,
}

/// Error answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorInfo {
    /// Error code.
    pub code: ErrorCode,
    /// Human-readable message, never containing secrets.
    pub message: String,
}

impl ErrorInfo {
    /// Builds an error answer.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
