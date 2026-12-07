/// What happened. The kind itself is not sensitive and can be logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventKind {
    /// A certificate signed something (TLS handshake, token or document).
    CertificateUsed,
    /// A certificate signed a digest for a computer's operating system store
    /// (the native path). It records the person, the computer and the digest's
    /// hash, and no host: the Vault is never told one.
    CertificateUsedNative,
    /// A policy denied a use of a certificate.
    PolicyDenied,
    /// A proxied session to a portal was opened.
    SessionOpened,
    /// One request inside a proxied session was forwarded.
    RequestForwarded,
    /// A rule, grant, import or revocation was applied.
    RuleChanged,
    /// Someone logged in to the console (or failed to).
    ConsoleLogin,
    /// Someone searched the history in the console.
    HistorySearched,
    /// Someone opened recorded session content.
    ContentRead,
    /// A report was exported.
    ReportExported,
    /// A Sinete process started.
    ProcessStarted,
    /// A proxied session to a portal was closed.
    SessionClosed,
    /// A portal response inside a proxied session was recorded.
    ResponseRecorded,
}

impl EventKind {
    /// Stable name used as the OpenTelemetry `event.name` when exported.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CertificateUsed => "sinete.certificate.used",
            Self::CertificateUsedNative => "sinete.certificate.used_native",
            Self::PolicyDenied => "sinete.policy.denied",
            Self::SessionOpened => "sinete.session.opened",
            Self::RequestForwarded => "sinete.request.forwarded",
            Self::RuleChanged => "sinete.rule.changed",
            Self::ConsoleLogin => "sinete.console.login",
            Self::HistorySearched => "sinete.history.searched",
            Self::ContentRead => "sinete.content.read",
            Self::ReportExported => "sinete.report.exported",
            Self::ProcessStarted => "sinete.process.started",
            Self::SessionClosed => "sinete.session.closed",
            Self::ResponseRecorded => "sinete.response.recorded",
        }
    }

    /// The kind whose [`name`](Self::name) is `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::CertificateUsed,
            Self::CertificateUsedNative,
            Self::PolicyDenied,
            Self::SessionOpened,
            Self::RequestForwarded,
            Self::RuleChanged,
            Self::ConsoleLogin,
            Self::HistorySearched,
            Self::ContentRead,
            Self::ReportExported,
            Self::ProcessStarted,
        ]
        .into_iter()
        .find(|k| k.name() == name)
    }
}
