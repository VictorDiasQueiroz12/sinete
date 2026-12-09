//! The public HTTP routes of a Sinete installation, as data.
//!
//! One table says which requests may pass the front of the product, which
//! process answers each and what that process receives. Anything that is not in
//! [`ROUTES`] does not exist from outside.
//!
//! [`find`] works on the method and the request target exactly as they were
//! sent. It decodes nothing, normalizes nothing and never matches by prefix, so
//! what was matched is what the upstream gets.
//!
//! Tests keep the table in agreement with the gateway's NGINX template and with
//! the routers of the Vault and the Console.

use self::Segment::Lit;

/// A method a public route can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
}

impl Method {
    /// The method as it is written in a request line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
        }
    }
}

/// One segment of a path, between two slashes. No segment is ever empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    /// Exactly this text.
    Lit(&'static str),
    /// Hexadecimal digits of either case and hyphens, in any arrangement. The
    /// upstream checks that it is an identifier.
    HexUuid,
    /// A UUID in its 8-4-4-4-12 form, in either case.
    Uuid,
    /// Base64url characters, between `min` and `max` of them.
    Token {
        /// Fewest characters.
        min: usize,
        /// Most characters.
        max: usize,
    },
    /// A SHA-256 digest in lower-case hexadecimal.
    Digest64,
    /// The name of a download platform: lower-case letters, digits, `_` and `-`.
    Platform,
}

impl Segment {
    fn matches(self, text: &[u8]) -> bool {
        match self {
            Self::Lit(literal) => text == literal.as_bytes(),
            Self::HexUuid => !text.is_empty() && text.iter().all(|byte| is_hex_or_hyphen(*byte)),
            Self::Uuid => {
                text.len() == 36
                    && text.iter().enumerate().all(|(index, byte)| match index {
                        8 | 13 | 18 | 23 => *byte == b'-',
                        _ => byte.is_ascii_hexdigit(),
                    })
            }
            Self::Token { min, max } => {
                (min..=max).contains(&text.len())
                    && text
                        .iter()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            }
            Self::Digest64 => {
                text.len() == 64
                    && text
                        .iter()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            }
            Self::Platform => {
                !text.is_empty()
                    && text
                        .iter()
                        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
            }
        }
    }
}

fn is_hex_or_hyphen(byte: u8) -> bool {
    byte.is_ascii_hexdigit() || byte == b'-'
}

/// What may follow the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    /// Nothing, not even a lone `?`.
    None,
    /// Any query, or none.
    Any,
    /// No query, or exactly `notice=` and one of these values.
    Notice(&'static [&'static str]),
}

impl Query {
    fn matches(self, query: Option<&[u8]>) -> bool {
        match (self, query) {
            (_, None) | (Self::Any, Some(_)) => true,
            (Self::None, Some(_)) => false,
            (Self::Notice(values), Some(query)) => query
                .strip_prefix(b"notice=")
                .is_some_and(|value| values.iter().any(|known| known.as_bytes() == value)),
        }
    }
}

/// The media types a `POST` to a route may have. A `GET` or `HEAD` has no body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Media {
    /// The route takes no `POST`.
    None,
    /// Exactly `application/octet-stream`, without parameters.
    Octet,
    /// `application/json`.
    Json,
    /// `application/json`, or no body and no `Content-Type`.
    JsonOrEmpty,
    /// `application/x-www-form-urlencoded`, or no body and no `Content-Type`.
    FormOrEmpty,
    /// Either of the two, or no body and no `Content-Type`.
    JsonOrFormOrEmpty,
}

/// The process that answers a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// `sinete vault`
    Vault,
    /// `sinete console`
    Console,
}

/// What happens to the request's `Cookie` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cookie {
    /// It is sent to the upstream.
    Forward,
    /// It is left out and the request goes on.
    Drop,
    /// A request that has one is answered `403`.
    Refuse,
}

/// The kind of a route. It decides everything that does not depend on the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The certificate upload page and its submission.
    Upload,
    /// The browser's sign-in, passkey and device writes that the Vault serves.
    Login,
    /// The agent's calls.
    Machine,
    /// The document an agent reads before it pairs.
    Discovery,
    /// The Console's pages, their assets and their writes.
    Page,
    /// A release asset, which can take long to send.
    Download,
}

/// The header with the address of the client's TCP connection. It is always set
/// by the front of the product and never copied from a request.
pub const CLIENT_ADDRESS: &str = "x-sinete-client-address";

impl Class {
    /// The name of the class in test data and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Login => "login",
            Self::Machine => "machine",
            Self::Discovery => "discovery",
            Self::Page => "page",
            Self::Download => "download",
        }
    }

    /// The process that answers.
    #[must_use]
    pub const fn upstream(self) -> Upstream {
        match self {
            Self::Upload | Self::Login | Self::Machine | Self::Discovery => Upstream::Vault,
            Self::Page | Self::Download => Upstream::Console,
        }
    }

    /// The only headers the upstream receives, in lower case, besides the ones
    /// that frame the message. `host` is the configured authority and
    /// [`CLIENT_ADDRESS`] the connection's; the others are the client's.
    #[must_use]
    pub const fn headers(self) -> &'static [&'static str] {
        match self {
            Self::Upload => &["host", "content-type", "origin", "authorization"],
            Self::Login => &[
                "host",
                "content-type",
                "origin",
                "cookie",
                "sec-fetch-site",
                "accept",
                CLIENT_ADDRESS,
            ],
            Self::Machine => &[
                "host",
                "content-type",
                "origin",
                "sec-fetch-site",
                "accept",
                CLIENT_ADDRESS,
            ],
            Self::Discovery => &["host", "accept"],
            Self::Page | Self::Download => &[
                "host",
                "content-type",
                "origin",
                "cookie",
                "sec-fetch-site",
                "accept",
                "x-sinete-workspace",
            ],
        }
    }

    /// What happens to a `Cookie` header.
    #[must_use]
    pub const fn cookie(self) -> Cookie {
        match self {
            Self::Login | Self::Page | Self::Download => Cookie::Forward,
            Self::Upload | Self::Discovery => Cookie::Drop,
            Self::Machine => Cookie::Refuse,
        }
    }

    /// Whether a `Set-Cookie` of the upstream reaches the client.
    #[must_use]
    pub const fn passes_set_cookie(self) -> bool {
        matches!(self, Self::Login | Self::Page | Self::Download)
    }

    /// The largest request body, in bytes.
    #[must_use]
    pub const fn body_max(self) -> u32 {
        match self {
            // The Vault's 1 MiB bundle, a 1 KiB password and their framing.
            Self::Upload => 1_049_602,
            Self::Login | Self::Page => 32 * 1024,
            Self::Machine => 3 * 1024,
            Self::Discovery | Self::Download => 0,
        }
    }
}

/// One public route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// A fixed name for logs, counters and tests. It never holds request data.
    pub id: &'static str,
    /// The methods of the route. `HEAD` is served only where it is listed.
    pub methods: &'static [Method],
    /// The segments of the path; none for `/`.
    pub path: &'static [Segment],
    /// What may follow the path.
    pub query: Query,
    /// What a `POST` may carry.
    pub media: Media,
    /// The kind of the route.
    pub class: Class,
}

impl Route {
    fn matches_path(&self, path: &[u8]) -> bool {
        let Some(rest) = path.strip_prefix(b"/") else {
            return false;
        };
        if rest.is_empty() {
            return self.path.is_empty();
        }
        let mut sent = rest.split(|byte| *byte == b'/');
        self.path
            .iter()
            .all(|segment| sent.next().is_some_and(|text| segment.matches(text)))
            && sent.next().is_none()
    }
}

const GET: &[Method] = &[Method::Get];
const READ: &[Method] = &[Method::Get, Method::Head];
const POST: &[Method] = &[Method::Post];

/// A route of the Vault that is read.
const fn vault_read(id: &'static str, path: &'static [Segment], class: Class) -> Route {
    Route {
        id,
        methods: GET,
        path,
        query: Query::None,
        media: Media::None,
        class,
    }
}

/// A route that takes a `POST` and no query.
const fn write(id: &'static str, path: &'static [Segment], media: Media, class: Class) -> Route {
    Route {
        id,
        methods: POST,
        path,
        query: Query::None,
        media,
        class,
    }
}

/// A page or asset of the Console: `GET` and `HEAD`, with any query.
const fn page(id: &'static str, path: &'static [Segment]) -> Route {
    Route {
        id,
        methods: READ,
        path,
        query: Query::Any,
        media: Media::None,
        class: Class::Page,
    }
}

/// A page of the Console whose form posts to its own address.
const fn form_page(id: &'static str, path: &'static [Segment]) -> Route {
    Route {
        methods: &[Method::Get, Method::Head, Method::Post],
        media: Media::JsonOrFormOrEmpty,
        ..page(id, path)
    }
}

/// A write of the Console.
const fn console_write(id: &'static str, path: &'static [Segment]) -> Route {
    write(id, path, Media::JsonOrFormOrEmpty, Class::Page)
}

/// Every public route. No request matches two of them.
pub const ROUTES: &[Route] = &[
    vault_read("a1-upload", &[Lit("a1"), Lit("upload")], Class::Upload),
    vault_read(
        "a1-upload-css",
        &[Lit("a1"), Lit("upload.css")],
        Class::Upload,
    ),
    vault_read(
        "a1-upload-js",
        &[Lit("a1"), Lit("upload.js")],
        Class::Upload,
    ),
    write("a1-submit", &[Lit("a1")], Media::Octet, Class::Upload),
    write(
        "oidc-login",
        &[Lit("auth"), Lit("oidc"), Lit("login")],
        Media::JsonOrFormOrEmpty,
        Class::Login,
    ),
    Route {
        query: Query::Any,
        ..vault_read(
            "oidc-callback",
            &[Lit("auth"), Lit("oidc"), Lit("callback")],
            Class::Login,
        )
    },
    write(
        "oidc-reauth",
        &[Lit("auth"), Lit("oidc"), Lit("reauth")],
        Media::JsonOrFormOrEmpty,
        Class::Login,
    ),
    write(
        "logout",
        &[Lit("auth"), Lit("logout")],
        Media::JsonOrFormOrEmpty,
        Class::Login,
    ),
    write(
        "user-disable",
        &[Lit("admin"), Lit("users"), Segment::HexUuid, Lit("disable")],
        Media::FormOrEmpty,
        Class::Login,
    ),
    write(
        "passkey-start",
        &[Lit("account"), Lit("passkeys"), Lit("start")],
        Media::JsonOrEmpty,
        Class::Login,
    ),
    write(
        "passkey-finish",
        &[Lit("account"), Lit("passkeys")],
        Media::Json,
        Class::Login,
    ),
    write(
        "devices-write",
        &[Lit("devices")],
        Media::FormOrEmpty,
        Class::Login,
    ),
    write(
        "pair-start",
        &[Lit("agent"), Lit("pair"), Lit("start")],
        Media::Json,
        Class::Machine,
    ),
    write(
        "pair-token",
        &[Lit("agent"), Lit("pair"), Lit("token")],
        Media::Json,
        Class::Machine,
    ),
    write(
        "native-certificates",
        &[Lit("agent"), Lit("native"), Lit("certificates")],
        Media::Json,
        Class::Machine,
    ),
    write(
        "native-sign",
        &[Lit("agent"), Lit("native"), Lit("sign")],
        Media::Json,
        Class::Machine,
    ),
    vault_read(
        "discovery",
        &[Lit(".well-known"), Lit("sinete")],
        Class::Discovery,
    ),
    page("home", &[]),
    page("login", &[Lit("login")]),
    page("account", &[Lit("account")]),
    page("session-status", &[Lit("auth"), Lit("session-status")]),
    page("reauth", &[Lit("auth"), Lit("reauth")]),
    page("admin-users", &[Lit("admin"), Lit("users")]),
    page("admin-sso", &[Lit("admin"), Lit("sso")]),
    page("history", &[Lit("history")]),
    page("approvals", &[Lit("approvals")]),
    page("downloads", &[Lit("downloads")]),
    page("certificates", &[Lit("certificates")]),
    Route {
        // The notices the Vault's redirect after the devices form names.
        query: Query::Notice(&["approved", "revoked", "revoked_own", "released", "invalid"]),
        ..page("devices", &[Lit("devices")])
    },
    page("console-js", &[Lit("assets"), Lit("console.js")]),
    page("console-css", &[Lit("assets"), Lit("console.css")]),
    page("inventory-js", &[Lit("assets"), Lit("inventory.js")]),
    page("inventory-css", &[Lit("assets"), Lit("inventory.css")]),
    page("passkeys-js", &[Lit("assets"), Lit("custody-passkeys.js")]),
    page("usage-css", &[Lit("assets"), Lit("usage.css")]),
    Route {
        class: Class::Download,
        ..page(
            "download",
            &[Lit("downloads"), Segment::Platform, Segment::Digest64],
        )
    },
    form_page(
        "certificate-usage",
        &[Lit("certificates"), Segment::HexUuid, Lit("usage")],
    ),
    form_page(
        "user-usage",
        &[
            Lit("admin"),
            Lit("users"),
            Segment::HexUuid,
            Lit("certificate-usage"),
        ],
    ),
    console_write(
        "approval-approve",
        &[Lit("approvals"), Segment::Uuid, Lit("approve")],
    ),
    console_write(
        "approval-apply",
        &[Lit("approvals"), Segment::Uuid, Lit("apply")],
    ),
    console_write(
        "passkey-proposal",
        &[
            Lit("account"),
            Lit("passkey-proposals"),
            Segment::Token { min: 22, max: 1400 },
        ],
    ),
    console_write("a1-grant", &[Lit("certificates"), Lit("a1"), Lit("grant")]),
    console_write("a3-create", &[Lit("certificates"), Lit("a3")]),
    console_write(
        "a3-update",
        &[
            Lit("certificates"),
            Lit("a3"),
            Segment::HexUuid,
            Lit("update"),
        ],
    ),
    console_write(
        "a3-delete",
        &[
            Lit("certificates"),
            Lit("a3"),
            Segment::HexUuid,
            Lit("delete"),
        ],
    ),
];

/// The route of a request, by its method and its raw target (path and query).
#[must_use]
pub fn find(method: &str, target: &[u8]) -> Option<&'static Route> {
    let mut parts = target.splitn(2, |byte| *byte == b'?');
    let path = parts.next()?;
    let query = parts.next();
    ROUTES.iter().find(|route| {
        route.methods.iter().any(|known| known.as_str() == method)
            && route.query.matches(query)
            && route.matches_path(path)
    })
}
