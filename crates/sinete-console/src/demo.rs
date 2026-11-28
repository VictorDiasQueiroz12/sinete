//! Illustrative data for the screens: the people, companies and numbers of
//! the mockups in `docs/design/screens/`.
//!
//! Used by tests and by the demo (`cargo run -p sinete-console --example
//! demo`). [`crate::run`] never uses it: production starts with empty
//! in-memory stores until `sinete-db` provides the real ones.
//!
//! The demo user signs in with [`EMAIL`], [`PASSWORD`] and the fixed
//! second-factor code [`CODE`] ([`StaticCodes`], not TOTP).

use std::sync::Arc;

use secrecy::SecretString;
use time::{Date, Duration, OffsetDateTime, Time, UtcOffset};

use crate::Services;
use crate::approvals::{
    Approval, DiffKind, DiffLine, InMemoryApprovals, Proposal, ProposalKind, ProposalStatus,
};
use crate::auth::webauthn::SoftAuthenticator;
use crate::auth::{
    InMemoryPasskeys, InMemoryRateLimiter, InMemoryUserDirectory, PasswordHasher, StaticCodes,
    StoredPasskey, UserId, UserRecord,
};
use crate::certificates::{Certificate, CertificateKind, InMemoryCertificates, Revocation};
use crate::history::{
    BlockReason, ChainProof, EventDetail, HistoryAction, HistoryEntry, InMemoryHistory, Outcome,
    RecordedFile,
};
use crate::overview::{Attention, HourCount, InMemoryOverview, LedgerStatus, Overview, Shell};
use crate::replay::{
    EncryptedPayload, InMemoryArchive, Marker, MarkerKind, RecordedHeader, RecordedRequest,
    RecordedSession, RecordedValue,
};
use crate::rules::{Effect, InMemoryRules, Rule, Schedule};
use crate::session::InMemorySessionStore;
use crate::store::StoreError;
use crate::vault::NoVault;

/// E-mail of the demo user (Ana Lima, administrator).
pub const EMAIL: &str = "ana.lima@silvacontabil.com.br";
/// Password of the demo user.
pub const PASSWORD: &str = "sinete-demo";
/// Second-factor code of the demo user.
pub const CODE: &str = "123456";
/// Id of the demo user.
pub const USER_ID: &str = "user:ana";
/// Id of the recorded session in the demo.
pub const SESSION_ID: &str = "s_8c1e";
/// Id of the selected event in the demo.
pub const EVENT_ID: &str = "ev-184102";
/// Id of the selected rule in the demo.
pub const RULE_ID: &str = "fiscal-carteira-a";
/// Id of the actionable proposal in the demo.
pub const PROPOSAL_ID: &str = "p-0042";

const ORGANIZATION: &str = "Silva Contabilidade";
const PADARIA: &str = "Padaria Pão Bom LTDA";
const MERCADO: &str = "Mercado Bom Preço ME";
const MARIA: &str = "Maria Souza";
const JOAO: &str = "João Lima";
const ANA: &str = "Ana Lima";
const CARLOS: &str = "Carlos Dias";

/// Offset of the demo organization (São Paulo).
const OFFSET: UtcOffset = match UtcOffset::from_hms(-3, 0, 0) {
    Ok(o) => o,
    Err(_) => UtcOffset::UTC,
};

/// Demo backends: one user, the mockups' data. `hasher` is used for the
/// demo password (tests pass cheap parameters).
///
/// # Errors
///
/// Fails if hashing the password fails or a store lock is poisoned.
pub fn services(hasher: PasswordHasher) -> Result<Services, crate::Error> {
    let now = OffsetDateTime::now_utc().to_offset(OFFSET);
    let today = now.date();
    let users = InMemoryUserDirectory::new();
    let ana = UserId::new(USER_ID);
    let mut record = UserRecord::local(
        ana.clone(),
        EMAIL,
        ANA,
        Some(hasher.hash(&SecretString::from(PASSWORD))?),
    )?;
    record.admin = true;
    record.groups = vec!["Administradores".to_owned()];
    let handle = record.webauthn_handle.clone();
    users.insert(record)?;
    let codes = StaticCodes::new();
    codes.set(ana.clone(), SecretString::from(CODE))?;
    // A software passkey so the approval screens look as designed. Its key
    // lives only in this process: browsers cannot use it.
    let passkeys = InMemoryPasskeys::new();
    let soft = SoftAuthenticator::new(&handle)?;
    let point = soft.public_key();
    passkeys.insert(StoredPasskey {
        credential_id: soft.credential_id.clone(),
        user: ana,
        cose_key: soft.cose_key(),
        public_key: point,
        sign_count: 0,
        aaguid: [0; 16],
        label: "Demo".to_owned(),
        created_at: OffsetDateTime::now_utc(),
        last_used_at: None,
    })?;

    Ok(Services {
        sessions: Arc::new(InMemorySessionStore::new()),
        users: Arc::new(users),
        second_factor: Arc::new(codes),
        passkeys: Arc::new(passkeys),
        vault: Arc::new(NoVault),
        oidc: None,
        rate_limiter: Arc::new(InMemoryRateLimiter::default()),
        history: Arc::new(history(today)?),
        overview: Arc::new(overview(now, today)),
        certificates: Arc::new(certificates(now)),
        rules: Arc::new(rules()),
        approvals: Arc::new(approvals(today)),
        archive: Arc::new(archive(today)),
        password_hasher: hasher,
    })
}

fn at(day: Date, h: u8, m: u8, s: u8) -> OffsetDateTime {
    let time = Time::from_hms(h, m, s).unwrap_or(Time::MIDNIGHT);
    day.with_time(time).assume_offset(OFFSET)
}

fn entry(
    id: &str,
    when: OffsetDateTime,
    actor: &str,
    certificate: &str,
    action: HistoryAction,
    detail: &str,
    outcome: Outcome,
) -> HistoryEntry {
    HistoryEntry {
        id: id.to_owned(),
        at: when,
        actor: actor.to_owned(),
        certificate: certificate.to_owned(),
        action,
        detail: detail.to_owned(),
        outcome,
    }
}

fn history(today: Date) -> Result<InMemoryHistory, StoreError> {
    let h = InMemoryHistory::new();
    let yesterday = today.previous_day().unwrap_or(today);
    let rows = [
        entry(
            "ev-184090",
            at(today, 9, 14, 2),
            MARIA,
            PADARIA,
            HistoryAction::Proxy,
            "Entrou no `br/ecac` com o certificado",
            Outcome::Allowed,
        ),
        entry(
            "ev-184091",
            at(today, 9, 14, 9),
            MARIA,
            PADARIA,
            HistoryAction::Proxy,
            "Abriu a caixa postal",
            Outcome::Allowed,
        ),
        entry(
            "ev-184117",
            at(today, 9, 31, 40),
            JOAO,
            PADARIA,
            HistoryAction::Proxy,
            "`portal.exemplo.com.br` pediu certificado",
            Outcome::Blocked(BlockReason::AppNotAllowed),
        ),
        entry(
            "ev-184120",
            at(today, 9, 33, 12),
            "PJe Office · Ana",
            "Ana Lima (e-CPF)",
            HistoryAction::Sign,
            "Assinou uma petição pelo modo token",
            Outcome::Allowed,
        ),
        entry(
            "ev-184125",
            at(today, 9, 34, 55),
            "ERP Fiscal",
            MERCADO,
            HistoryAction::Sign,
            "Assinou a NF-e 4.512",
            Outcome::Allowed,
        ),
        entry(
            "ev-184131",
            at(today, 9, 40, 18),
            ANA,
            "",
            HistoryAction::Audit,
            "Abriu o conteúdo da sessão de Maria, aprovado por Carlos Dias",
            Outcome::Audit,
        ),
        entry(
            "ev-183977",
            at(yesterday, 22, 47, 15),
            MARIA,
            MERCADO,
            HistoryAction::Proxy,
            "Tentou entrar no `br/ecac`",
            Outcome::Blocked(BlockReason::OutsideHours),
        ),
    ];
    for row in rows {
        h.push(row)?;
    }
    h.push_detail(EventDetail {
        entry: entry(
            EVENT_ID,
            at(today, 9, 22, 31),
            MARIA,
            PADARIA,
            HistoryAction::Proxy,
            "Enviou `DCTFWeb.xml` no e-CAC",
            Outcome::Allowed,
        ),
        summary: "Maria enviou DCTFWeb.xml".to_owned(),
        context: format!("e-CAC · {PADARIA} · modo proxy"),
        rule: Some(RULE_ID.to_owned()),
        login: Some("passkey · há 1h 12min".to_owned()),
        device: Some("notebook-maria · atestado".to_owned()),
        origin: Some("10.0.4.17 · BR".to_owned()),
        file: Some(RecordedFile {
            size: 48 * 1024,
            sha256: "3c9a5f02d81e44b7a0c3e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e71e2".to_owned(),
        }),
        chain: ChainProof {
            seq: 184_102,
            hash: "9f2c41d07b3e8a65c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5ce07a".to_owned(),
            checkpoint: Some(at(today, 9, 20, 0)),
        },
        session: Some(SESSION_ID.to_owned()),
    })?;
    Ok(h)
}

fn overview(now: OffsetDateTime, today: Date) -> InMemoryOverview {
    let hourly = [1, 3, 13, 23, 31, 25, 11, 9, 18, 20, 14, 5, 2]
        .into_iter()
        .zip(6u8..)
        .map(|(count, hour)| HourCount { hour, count })
        .collect();
    let overview = Overview {
        now,
        uses_today: 184,
        certificates_used: 9,
        people: 14,
        blocked: vec![
            (BlockReason::OutsideHours, 5),
            (BlockReason::AppNotAllowed, 2),
        ],
        open_sessions: vec![
            ("e-CAC".to_owned(), 8),
            ("gov.br".to_owned(), 3),
            ("SEFAZ-SP".to_owned(), 1),
        ],
        expiring_30d: 3,
        first_expiry_days: Some(9),
        hourly,
        attention: vec![
            Attention::PendingApprovals {
                count: 2,
                summary: "Nova regra do grupo Fiscal e acesso para João Lima.".to_owned(),
            },
            Attention::CertificateExpiring {
                certificate: "cert-mercado".to_owned(),
                kind: "e-CNPJ".to_owned(),
                holder: "Mercado Bom Preço".to_owned(),
                days: 9,
            },
            Attention::LedgerVerified {
                at: at(today, 6, 0, 0),
                events: 184_223,
                last_timestamp: at(today, 9, 20, 0),
            },
        ],
    };
    let shell = Shell {
        organization: Some(ORGANIZATION.to_owned()),
        ledger: Some(LedgerStatus {
            intact: true,
            seq: 184_223,
            checkpoint: at(today, 9, 20, 0),
        }),
    };
    InMemoryOverview::new(overview, shell)
}

fn certificates(now: OffsetDateTime) -> InMemoryCertificates {
    let days = Duration::days;
    InMemoryCertificates::new(vec![
        Certificate {
            id: "cert-padaria".to_owned(),
            kind: CertificateKind::ECnpj,
            holder: PADARIA.to_owned(),
            document: "12.345.678/0001-90".to_owned(),
            not_before: now - days(635),
            not_after: now + days(260) + Duration::hours(12),
            revoked: None,
            uses_30d: 1204,
            people_30d: 6,
            services_30d: 0,
            rules: vec![RULE_ID.to_owned(), "dp-esocial".to_owned()],
        },
        Certificate {
            id: "cert-mercado".to_owned(),
            kind: CertificateKind::ECnpj,
            holder: MERCADO.to_owned(),
            document: "98.765.432/0001-10".to_owned(),
            not_before: now - days(356),
            not_after: now + days(9) + Duration::hours(12),
            revoked: None,
            uses_30d: 842,
            people_30d: 4,
            services_30d: 1,
            rules: vec!["erp-nfe".to_owned()],
        },
        Certificate {
            id: "cert-ana".to_owned(),
            kind: CertificateKind::ECpf,
            holder: ANA.to_owned(),
            document: "***.456.789-**".to_owned(),
            not_before: now - days(270),
            not_after: now + days(95) + Duration::hours(12),
            revoked: None,
            uses_30d: 63,
            people_30d: 1,
            services_30d: 0,
            rules: vec!["ana-pje-office".to_owned()],
        },
        Certificate {
            id: "cert-oficina".to_owned(),
            kind: CertificateKind::ECnpj,
            holder: "Oficina Rota 9 EIRELI".to_owned(),
            document: "45.112.903/0001-27".to_owned(),
            not_before: now - days(400),
            not_after: now + days(320),
            revoked: Some(Revocation {
                at: now - days(9),
                by: ANA.to_owned(),
                reason: "cliente encerrou o contrato".to_owned(),
            }),
            uses_30d: 0,
            people_30d: 0,
            services_30d: 0,
            rules: Vec::new(),
        },
    ])
}

const FISCAL_CEDAR: &str = r#"permit (
  principal in Group::"fiscal",
  action == Action::"tls_client_auth",
  resource in CertGroup::"carteira-a"
) when {
  context.app in [App::"br/ecac", App::"br/gov-br-login"] &&
  context.local_time.weekday in [1, 2, 3, 4, 5] &&
  context.local_time.hour >= 8 && context.local_time.hour < 19 &&
  context.auth.mfa && context.auth.age_minutes <= 480 &&
  context.device.attested
};"#;

fn weekdays(hours: (u8, u8)) -> Schedule {
    Schedule {
        days: [true, true, true, true, true, false, false],
        hours: Some(hours),
        timezone: "São Paulo".to_owned(),
    }
}

#[allow(clippy::too_many_arguments, reason = "seed data, one call per row")]
fn rule(
    id: &str,
    title: &str,
    principal: (&str, &str),
    certificates: (&str, &str),
    apps: &[&str],
    schedule: Schedule,
    requires: &[&str],
    effect: Effect,
) -> Rule {
    Rule {
        id: id.to_owned(),
        version: 1,
        title: title.to_owned(),
        principal: principal.0.to_owned(),
        principal_detail: principal.1.to_owned(),
        certificates: certificates.0.to_owned(),
        certificates_detail: certificates.1.to_owned(),
        apps: apps.iter().map(|s| (*s).to_owned()).collect(),
        schedule,
        requires: requires.iter().map(|s| (*s).to_owned()).collect(),
        effect,
        cedar: String::new(),
        valid: true,
        change_note: None,
        quorum: 2,
    }
}

fn rules() -> InMemoryRules {
    let mut fiscal = rule(
        RULE_ID,
        "Fiscal no e-CAC",
        ("Grupo Fiscal", "Grupo Fiscal · 6 pessoas"),
        ("Carteira A · 5", "Carteira A · 5 certificados"),
        &["e-CAC", "gov.br login"],
        weekdays((8, 19)),
        &["segundo fator nas últimas 8h", "dispositivo atestado"],
        Effect::Permit,
    );
    fiscal.version = 7;
    FISCAL_CEDAR.clone_into(&mut fiscal.cedar);
    fiscal.change_note = Some(
        "Passa a liberar o login do gov.br. Ninguém fora do Grupo Fiscal ganha acesso novo, e nenhum certificado fora da Carteira A é afetado."
            .to_owned(),
    );
    InMemoryRules::new(vec![
        fiscal,
        rule(
            "dp-esocial",
            "DP no eSocial",
            ("Grupo DP", "Grupo DP · 3 pessoas"),
            ("Padaria Pão Bom", PADARIA),
            &["eSocial"],
            weekdays((8, 18)),
            &["rede do escritório"],
            Effect::Permit,
        ),
        rule(
            "ana-pje-office",
            "Ana no PJe Office",
            (ANA, ANA),
            ("e-CPF Ana", "e-CPF de Ana Lima"),
            &["PJe Office"],
            Schedule::always("São Paulo"),
            &["notebook-ana", "programa oficial"],
            Effect::Permit,
        ),
        rule(
            "erp-nfe",
            "ERP emite NF-e",
            ("ERP Fiscal", "ERP Fiscal · token de serviço"),
            ("Mercado Bom Preço", MERCADO),
            &["NF-e"],
            Schedule::always("São Paulo"),
            &["token de serviço"],
            Effect::Permit,
        ),
        rule(
            "fora-do-brasil",
            "Nada de fora do Brasil",
            ("Todos", "Todas as pessoas e sistemas"),
            ("Todos", "Todos os certificados"),
            &[],
            Schedule::always("São Paulo"),
            &["acesso de fora do Brasil"],
            Effect::Forbid,
        ),
    ])
}

fn approvals(today: Date) -> InMemoryApprovals {
    let yesterday = today.previous_day().unwrap_or(today);
    let line = |kind, text: &str| DiffLine {
        kind,
        text: text.to_owned(),
    };
    InMemoryApprovals::new(vec![
        Proposal {
            id: PROPOSAL_ID.to_owned(),
            kind: ProposalKind::RuleChange,
            title: "Fiscal também no login do gov.br".to_owned(),
            proposed_by: UserId::new("user:carlos"),
            proposed_by_name: CARLOS.to_owned(),
            proposed_at: at(today, 8, 52, 0),
            target: Some(format!("{RULE_ID} v6 → v7")),
            subject: None,
            diff: vec![
                line(DiffKind::Context, " context.app in ["),
                line(DiffKind::Context, "   App::\"br/ecac\","),
                line(DiffKind::Added, "   App::\"br/gov-br-login\","),
                line(DiffKind::Context, " ] &&"),
                line(DiffKind::Removed, " context.local_time.hour < 18 &&"),
                line(DiffKind::Added, " context.local_time.hour < 19 &&"),
            ],
            impact: vec![
                (
                    "Quem ganha acesso".to_owned(),
                    "6 pessoas do Grupo Fiscal".to_owned(),
                ),
                ("Novo onde".to_owned(), "login do gov.br".to_owned()),
                ("Novo quando".to_owned(), "18h às 19h, seg–sex".to_owned()),
            ],
            required: 2,
            approvals: vec![Approval {
                by: UserId::new("user:carlos"),
                by_name: CARLOS.to_owned(),
                at: at(today, 8, 52, 0),
            }],
            status: ProposalStatus::Pending,
            change_sha256: [0; 32],
            last_error: None,
        },
        Proposal {
            id: "p-0043".to_owned(),
            kind: ProposalKind::AccessGrant,
            title: "Dar a João Lima acesso ao Grupo DP".to_owned(),
            proposed_by: UserId::new(USER_ID),
            proposed_by_name: ANA.to_owned(),
            proposed_at: at(yesterday, 17, 3, 0),
            target: None,
            subject: Some(JOAO.to_owned()),
            diff: Vec::new(),
            impact: Vec::new(),
            required: 2,
            approvals: Vec::new(),
            status: ProposalStatus::Pending,
            change_sha256: [0; 32],
            last_error: None,
        },
    ])
}

fn archive(today: Date) -> InMemoryArchive {
    let text = |name: &str, value: &str| RecordedHeader {
        name: name.to_owned(),
        value: RecordedValue::Text(value.to_owned()),
    };
    let request = |id: &str, when, method: &str, path: &str, status| RecordedRequest {
        id: id.to_owned(),
        at: when,
        method: method.to_owned(),
        path: path.to_owned(),
        status,
        duration_ms: 120,
        headers: vec![
            text("Host", "cav.receita.fazenda.gov.br"),
            text("User-Agent", "Firefox 145 · Windows 11"),
        ],
        payload: None,
    };
    let mut upload = request(
        "r5",
        at(today, 9, 22, 31),
        "POST",
        "/dctfweb/transmitir",
        200,
    );
    upload.duration_ms = 412;
    upload.headers = vec![
        text("Host", "cav.receita.fazenda.gov.br"),
        text("Content-Type", "multipart/form-data"),
        RecordedHeader {
            name: "Cookie".to_owned(),
            value: RecordedValue::Digest(
                "7d1e0b6f2a9c4d3e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7ca90c".to_owned(),
            ),
        },
        text("User-Agent", "Firefox 145 · Windows 11"),
    ];
    upload.payload = Some(EncryptedPayload {
        name: "DCTFWeb.xml".to_owned(),
        size: 48 * 1024,
        sha256: "3c9a5f02d81e44b7a0c3e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e71e2".to_owned(),
    });
    InMemoryArchive::new(vec![RecordedSession {
        id: SESSION_ID.to_owned(),
        user: MARIA.to_owned(),
        app: "e-CAC".to_owned(),
        certificate: PADARIA.to_owned(),
        device: "notebook-maria".to_owned(),
        started_at: at(today, 9, 14, 0),
        ended_at: Some(at(today, 9, 31, 7)),
        request_count: 86,
        files_sent: 1,
        markers: vec![
            Marker {
                at: at(today, 9, 14, 2),
                label: "Login com certificado".to_owned(),
                kind: MarkerKind::Login,
            },
            Marker {
                at: at(today, 9, 22, 31),
                label: "Envio de DCTFWeb.xml".to_owned(),
                kind: MarkerKind::Upload,
            },
            Marker {
                at: at(today, 9, 31, 7),
                label: "Saiu".to_owned(),
                kind: MarkerKind::Logout,
            },
        ],
        requests: vec![
            request(
                "r1",
                at(today, 9, 14, 2),
                "GET",
                "/autenticacao/login/certificado",
                302,
            ),
            request("r2", at(today, 9, 14, 5), "GET", "/ecac/", 200),
            request("r3", at(today, 9, 14, 9), "GET", "/ecac/caixapostal", 200),
            request(
                "r4",
                at(today, 9, 20, 44),
                "GET",
                "/dctfweb/declaracoes?pa=10/2026",
                200,
            ),
            upload,
            request(
                "r6",
                at(today, 9, 22, 33),
                "GET",
                "/dctfweb/recibo/2026-10-0049",
                200,
            ),
            request("r7", at(today, 9, 31, 7), "GET", "/autenticacao/sair", 302),
        ],
    }])
}
