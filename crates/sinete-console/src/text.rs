//! Every string the console shows, in Brazilian Portuguese.
//!
//! Pages never spell out copy themselves: they use the constants and the
//! small formatters here, so a second language means one more module with
//! the same items (and a choice per request). Data that comes from storage
//! (names, details) is not translated.

use time::{Month, OffsetDateTime, Weekday};

/// `lang` attribute of every page.
pub(crate) const LANG: &str = "pt-BR";
/// Product name, also the wordmark.
pub(crate) const PRODUCT: &str = "Sinete";
/// Suffix of every `<title>`.
pub(crate) const TITLE_SUFFIX: &str = " · Sinete";
/// Skip link.
pub(crate) const SKIP_TO_CONTENT: &str = "Pular para o conteúdo";
/// Footer licence line.
pub(crate) const LICENSE: &str = "AGPL-3.0-only";

// Navigation.
pub(crate) const NAV_LABEL: &str = "Principal";
pub(crate) const NAV_OVERVIEW: &str = "Visão geral";
pub(crate) const NAV_HISTORY: &str = "Histórico";
pub(crate) const NAV_SESSIONS: &str = "Sessões";
pub(crate) const NAV_CERTIFICATES: &str = "Certificados";
pub(crate) const NAV_RULES: &str = "Regras";
pub(crate) const NAV_APPROVALS: &str = "Aprovações";
pub(crate) const NAV_PEOPLE: &str = "Pessoas";
pub(crate) const NAV_SETTINGS: &str = "Configurações";
pub(crate) const NAV_SOON: &str = "em breve";
pub(crate) const ORGANIZATION: &str = "Organização";
pub(crate) const SIGN_OUT: &str = "Sair";
pub(crate) const LEDGER_INTACT: &str = "Histórico íntegro";
pub(crate) const LEDGER_BROKEN: &str = "Histórico com falha";

/// "seq 184.223 · carimbo 09:20".
pub(crate) fn ledger_line(seq: u64, checkpoint: &str) -> String {
    format!("seq {} · carimbo {checkpoint}", number(seq))
}

/// Badge on the approvals item, for screen readers.
pub(crate) fn pending_badge(n: usize) -> String {
    plural(n, "aprovação pendente", "aprovações pendentes")
}

// Sign-in.
pub(crate) const LOGIN_TITLE: &str = "Entrar";
pub(crate) const LOGIN_HEADLINE: &str = "Cada assinatura, com dono e motivo.";
pub(crate) const LOGIN_PITCH: &str = "Os certificados da empresa ficam no cofre. Você usa no e-CAC, no gov.br e na SEFAZ sem nunca ter a chave no seu computador.";
pub(crate) const LOGIN_POINTS: [(&str, &str); 3] = [
    ("Chave no servidor", "Cifrada e assinada só no cofre."),
    ("Regra por site", "Pessoa, certificado e horário."),
    ("Histórico completo", "Encadeado e verificável."),
];
pub(crate) const LOGIN_LEAD: &str = "Use a passkey deste computador ou a conta da empresa.";
pub(crate) const LOGIN_PASSKEY: &str = "Entrar com passkey";
pub(crate) const LOGIN_SSO: &str = "Entrar com a conta da empresa";
pub(crate) const LOGIN_OR_PASSWORD: &str = "ou com e-mail e senha";
pub(crate) const EMAIL: &str = "E-mail";
pub(crate) const PASSWORD: &str = "Senha";
pub(crate) const CONTINUE: &str = "Continuar";
pub(crate) const LOGIN_NEXT_STEP: &str =
    "Com senha, você confirma com um segundo fator no próximo passo.";
pub(crate) const LOGIN_SECURE: &str =
    "Conexão protegida. Todo acesso fica registrado no histórico.";

/// Shown for every failed sign-in, whatever the cause.
pub const LOGIN_FAILED: &str =
    "Não foi possível entrar. Confira o e-mail e a senha e tente de novo.";
/// Shown for every failed second factor.
pub const SECOND_FACTOR_FAILED: &str = "O código não foi aceito. Tente de novo.";
/// Shown when the rate limiter refuses an attempt.
pub const TOO_MANY_ATTEMPTS: &str = "Muitas tentativas. Espere alguns minutos e tente de novo.";

// Second factor.
pub(crate) const MFA_TITLE: &str = "Confirme que é você";
pub(crate) const MFA_LEAD_BEFORE: &str = "A senha de ";
pub(crate) const MFA_LEAD_AFTER: &str = " está certa. Falta o segundo fator para liberar o acesso.";
pub(crate) const MFA_PASSKEY: &str = "Usar passkey";
pub(crate) const MFA_OR_CODE: &str = "ou código do app autenticador";
pub(crate) const MFA_CODE: &str = "Código de 6 dígitos";
pub(crate) const MFA_VERIFY: &str = "Confirmar";
pub(crate) const MFA_EXPIRES: &str = "Este passo expira em ";
pub(crate) const MFA_BACK: &str = "Voltar e trocar de conta";

/// Warning under the second-factor card.
pub(crate) fn mfa_attempts(max: u32) -> String {
    format!(
        "Depois de {max} códigos errados esta tentativa é encerrada, e o administrador recebe um alerta."
    )
}

// Errors and stubs.
pub(crate) const NOT_FOUND_TITLE: &str = "Página não encontrada";
pub(crate) const NOT_FOUND_TEXT: &str = "Não há nada neste endereço.";
pub(crate) const ERROR_TITLE: &str = "Algo deu errado";
pub(crate) const ERROR_TEXT: &str =
    "O console não conseguiu concluir o pedido. Tente de novo mais tarde.";
pub(crate) const REFUSED_TITLE: &str = "Pedido recusado";
pub(crate) const REFUSED_TEXT: &str =
    "Não foi possível verificar o pedido. Recarregue a página e tente de novo.";
pub(crate) const BACK_TO_CONSOLE: &str = "Voltar ao console";
pub(crate) const BACK: &str = "Voltar";
pub(crate) const NOT_IMPLEMENTED_TITLE: &str = "Ainda não implementado";
pub(crate) const NOT_IMPLEMENTED_TEXT: &str = "Esta ação ainda não existe nesta versão do console. Nada foi alterado e nenhum pedido foi enviado ao cofre.";

// Overview.
pub(crate) const OVERVIEW_OPEN_HISTORY: &str = "Abrir histórico";
pub(crate) const OVERVIEW_IMPORT: &str = "Importar certificado";
pub(crate) const OVERVIEW_SUMMARY: &str = "Resumo de hoje";
pub(crate) const STAT_USES: &str = "Usos de certificado hoje";
pub(crate) const STAT_BLOCKED: &str = "Bloqueados por regra";
pub(crate) const STAT_SESSIONS: &str = "Sessões abertas agora";
pub(crate) const STAT_EXPIRING: &str = "Vencem em 30 dias";
pub(crate) const CHART_TITLE: &str = "Usos por hora";
pub(crate) const ATTENTION_TITLE: &str = "Pede sua atenção";
pub(crate) const ATTENTION_NONE: &str = "Nada pendente agora.";
pub(crate) const RECENT_TITLE: &str = "Agora há pouco";
pub(crate) const SEE_ALL: &str = "Ver tudo";
pub(crate) const RECENT_NONE: &str = "Nenhum uso registrado ainda.";

/// "Bom dia, Ana" by the local hour.
pub(crate) fn greeting(hour: u8, first_name: &str) -> String {
    let hello = match hour {
        5..=11 => "Bom dia",
        12..=17 => "Boa tarde",
        _ => "Boa noite",
    };
    format!("{hello}, {first_name}")
}

/// "em 9 certificados, por 14 pessoas".
pub(crate) fn stat_uses_note(certificates: u32, people: u32) -> String {
    format!(
        "em {}, por {}",
        plural(certificates as usize, "certificado", "certificados"),
        plural(people as usize, "pessoa", "pessoas")
    )
}

/// "o primeiro em 9 dias".
pub(crate) fn stat_expiring_note(days: Option<i64>) -> String {
    match days {
        Some(d) => format!("o primeiro em {}", days_phrase(d)),
        None => "nenhum no período".to_owned(),
    }
}

/// "hoje, 06h às 18h".
pub(crate) fn chart_range(first: u8, last: u8) -> String {
    format!("hoje, {first:02}h às {last:02}h")
}

/// Accessible description of the hourly chart.
pub(crate) fn chart_label(peak_hour: u8, peak: u32) -> String {
    format!("Gráfico de barras dos usos por hora: pico de {peak} usos às {peak_hour}h")
}

/// Tooltip of one bar.
pub(crate) fn chart_bar(hour: u8, count: u32) -> String {
    format!("{hour:02}h: {}", plural(count as usize, "uso", "usos"))
}

pub(crate) fn attention_approvals(count: usize) -> String {
    format!(
        "{} {} aprovação",
        plural(count, "mudança", "mudanças"),
        if count == 1 { "espera" } else { "esperam" }
    )
}

pub(crate) fn attention_expiring(kind: &str, holder: &str, days: i64) -> String {
    format!("{kind} de {holder} vence em {}", days_phrase(days))
}

pub(crate) const ATTENTION_EXPIRING_TEXT: &str =
    "Peça o novo .pfx ao cliente; as regras continuam valendo.";

pub(crate) fn attention_verified(at: &str) -> String {
    format!("Histórico verificado às {at}")
}

pub(crate) fn attention_verified_text(events: u64, tsa: &str) -> String {
    format!(
        "{} eventos encadeados, último carimbo da TSA às {tsa}.",
        number(events)
    )
}

// History.
pub(crate) const HISTORY_LEAD: &str = "Tudo que cada pessoa fez com cada certificado. Cada linha está encadeada e pode ser conferida.";
pub(crate) const HISTORY_EXPORT: &str = "Exportar relatório";
pub(crate) const HISTORY_SEARCH: &str = "Buscar no histórico";
pub(crate) const HISTORY_PLACEHOLDER: &str = "Pessoa, certificado, site ou arquivo";
pub(crate) const HISTORY_FILTER: &str = "Filtrar";
pub(crate) const HISTORY_PERIOD: &str = "Período";
pub(crate) const HISTORY_ACTION: &str = "Ação";
pub(crate) const HISTORY_OUTCOME: &str = "Resultado";
pub(crate) const ALL_FEMININE: &str = "todas";
pub(crate) const ALL_MASCULINE: &str = "todos";
pub(crate) const COL_WHEN: &str = "Quando";
pub(crate) const COL_WHO: &str = "Quem";
pub(crate) const COL_CERTIFICATE: &str = "Certificado";
pub(crate) const COL_WHAT: &str = "O que fez";
pub(crate) const COL_OUTCOME: &str = "Resultado";
pub(crate) const HISTORY_EMPTY: &str = "Nenhum evento encontrado.";
pub(crate) const HISTORY_TRUNCATED: &str = "Refine a busca para ver eventos mais antigos.";
pub(crate) const EVENT_DETAIL: &str = "Detalhe do evento";
pub(crate) const EVENT_PICK: &str =
    "Escolha um evento na tabela para ver quem, onde, com qual regra e a prova na corrente.";
pub(crate) const EVENT_RULE: &str = "Regra que decidiu";
pub(crate) const EVENT_LOGIN: &str = "Login";
pub(crate) const EVENT_DEVICE: &str = "Dispositivo";
pub(crate) const EVENT_ORIGIN: &str = "Origem";
pub(crate) const EVENT_FILE: &str = "Arquivo";
pub(crate) const EVENT_CHAIN: &str = "Conferido na corrente";
pub(crate) const EVENT_SEE_SESSION: &str = "Ver a sessão";
pub(crate) const EVENT_REQUEST_CONTENT: &str = "Pedir conteúdo";
pub(crate) const EVENT_CONTENT_NOTE: &str = "Abrir o conteúdo cifrado precisa da aprovação de outra pessoa, e a consulta também fica no histórico.";
pub(crate) const NO_CERTIFICATE: &str = "—";

/// "Mostrando 8 eventos".
pub(crate) fn history_count(n: usize) -> String {
    format!("Mostrando {}", plural(n, "evento", "eventos"))
}

/// "seq 184.102".
pub(crate) fn chain_seq(seq: u64) -> String {
    format!("seq {}", number(seq))
}

/// "checkpoint 09:20 · TSA".
pub(crate) fn chain_checkpoint(at: &str) -> String {
    format!("checkpoint {at} · TSA")
}

/// "48 KB · sha256 3c9a…71e2".
pub(crate) fn file_fact(size: u64, sha256: &str) -> String {
    format!("{} · sha256 {}", bytes(size), short_hash(sha256))
}

// Periods of the history filter.
pub(crate) const PERIOD_TODAY: &str = "Hoje";
pub(crate) const PERIOD_WEEK: &str = "7 dias";
pub(crate) const PERIOD_MONTH: &str = "30 dias";
pub(crate) const PERIOD_ALL: &str = "Tudo";

// Actions and outcomes.
pub(crate) const ACTION_SIGN: &str = "Assinatura";
pub(crate) const ACTION_PROXY: &str = "Acesso a portal";
pub(crate) const ACTION_POLICY: &str = "Mudança de regra";
pub(crate) const ACTION_LOGIN: &str = "Entrada no console";
pub(crate) const ACTION_AUDIT: &str = "Auditoria";
pub(crate) const OUTCOME_ALLOWED: &str = "Permitido";
pub(crate) const OUTCOME_BLOCKED: &str = "Bloqueado";
pub(crate) const OUTCOME_AUDIT: &str = "Auditoria";
pub(crate) const BLOCK_OUTSIDE_HOURS: &str = "Fora do horário";
pub(crate) const BLOCK_APP: &str = "Site não liberado";
pub(crate) const BLOCK_DEVICE: &str = "Dispositivo não liberado";
pub(crate) const BLOCK_RULE: &str = "Negado por regra";

// Sessions.
pub(crate) const SESSIONS_LEAD: &str = "Sessões de portal gravadas pelo proxy. O conteúdo fica cifrado; só os metadados aparecem aqui.";
pub(crate) const SESSIONS_EMPTY: &str = "Nenhuma sessão gravada ainda.";
pub(crate) const COL_APP: &str = "Aplicação";
pub(crate) const COL_DEVICE: &str = "Dispositivo";
pub(crate) const COL_STARTED: &str = "Início";
pub(crate) const COL_DURATION: &str = "Duração";
pub(crate) const COL_REQUESTS: &str = "Requisições";
pub(crate) const BREADCRUMB: &str = "Caminho";
pub(crate) const REPLAY_REQUESTS: &str = "Requisições";
pub(crate) const REPLAY_FILES: &str = "Arquivos enviados";
pub(crate) const REPLAY_DURATION: &str = "Duração";
pub(crate) const REPLAY_TIMELINE: &str = "Linha do tempo";
pub(crate) const REPLAY_PLAY: &str = "Reproduzir (em breve)";
pub(crate) const REPLAY_ONLY_THIS: &str = "só desta sessão";
pub(crate) const REPLAY_DETAIL: &str = "Detalhe da requisição";
pub(crate) const REPLAY_HEADERS: &str = "Cabeçalhos enviados";
pub(crate) const REPLAY_NEVER_STORED: &str = "valor nunca gravado";
pub(crate) const REPLAY_LOCKED_NOTE: &str = "Para abrir, outra pessoa com papel de auditor precisa aprovar. A abertura também fica registrada.";
pub(crate) const REPLAY_REQUEST_ACCESS: &str = "Pedir acesso";
pub(crate) const REPLAY_NO_BODY: &str = "Esta requisição não enviou conteúdo.";
pub(crate) const REPLAY_PICK: &str = "Escolha uma requisição na lista.";

/// "Sessão `s_8c1e`".
pub(crate) fn session_name(id: &str) -> String {
    format!("Sessão {id}")
}

/// "Maria Souza no e-CAC".
pub(crate) fn session_title(user: &str, app: &str) -> String {
    format!("{user} no {app}")
}

/// "Conteúdo cifrado · DCTFWeb.xml (48 KB)".
pub(crate) fn encrypted_content(name: &str, size: u64) -> String {
    format!("Conteúdo cifrado · {name} ({})", bytes(size))
}

/// "200 · 412 ms".
pub(crate) fn status_line(status: u16, ms: u32) -> String {
    format!("{status} · {ms} ms")
}

/// "17 min".
pub(crate) fn duration(minutes: i64) -> String {
    if minutes < 60 {
        format!("{minutes} min")
    } else {
        format!("{}h {:02}min", minutes / 60, minutes % 60)
    }
}

// Certificates.
pub(crate) const CERTS_IMPORT: &str = "Importar .pfx";
pub(crate) const CERTS_FILTER: &str = "Filtro de certificados";
pub(crate) const CERTS_ALL: &str = "Todos";
pub(crate) const CERTS_ECNPJ: &str = "e-CNPJ";
pub(crate) const CERTS_ECPF: &str = "e-CPF";
pub(crate) const CERTS_EXPIRING: &str = "Vencendo";
pub(crate) const CERT_KIND_ECNPJ: &str = "e-CNPJ A1";
pub(crate) const CERT_KIND_ECPF: &str = "e-CPF A1";
pub(crate) const CERT_ACTIVE: &str = "Ativo";
pub(crate) const CERT_EXPIRED: &str = "Vencido";
pub(crate) const CERT_REVOKED: &str = "Revogado";
pub(crate) const CERT_VALIDITY: &str = "Validade";
pub(crate) const CERT_USES: &str = "Usos em 30 dias";
pub(crate) const CERT_RULES: &str = "Regras";
pub(crate) const CERT_NO_RULES: &str = "nenhuma";
pub(crate) const CERT_REVOKED_AT: &str = "Revogado em";
pub(crate) const CERT_REASON: &str = "Motivo";
pub(crate) const CERT_HISTORY: &str = "Histórico";
pub(crate) const CERT_HISTORY_KEPT: &str = "mantido por 5 anos";
pub(crate) const CERT_RENEW: &str = "Renovar com novo .pfx";
pub(crate) const CERT_NOTIFY: &str = "Avisar cliente";
pub(crate) const CERT_DROP: &str = "Importar um .pfx";
pub(crate) const CERT_DROP_NOTE: &str =
    "A importação precisa da sua passkey e da aprovação de outro administrador.";
pub(crate) const CERTS_EMPTY: &str = "Nenhum certificado neste filtro.";
pub(crate) const CERT_ONLY_HOLDER: &str = "só a titular";

/// Header line of the certificates page.
pub(crate) fn certs_lead(n: usize) -> String {
    format!(
        "{} no cofre. Nenhuma chave pode ser baixada, nem por administradores.",
        plural(n, "certificado A1", "certificados A1")
    )
}

/// "Vence em 9 dias".
pub(crate) fn cert_expires_in(days: i64) -> String {
    format!("Vence em {}", days_phrase(days))
}

/// "14/08/2027 · 260 dias".
pub(crate) fn cert_validity(date: &str, days: i64) -> String {
    format!(
        "{date} · {}",
        plural(to_usize(days.max(0).unsigned_abs()), "dia", "dias")
    )
}

/// "18/11/2026 por Ana Lima".
pub(crate) fn cert_revoked(date: &str, by: &str) -> String {
    format!("{date} por {by}")
}

/// "1.204 · 6 pessoas, 1 sistema".
pub(crate) fn cert_uses(uses: u64, people: u32, services: u32, only_holder: bool) -> String {
    let who = if only_holder {
        CERT_ONLY_HOLDER.to_owned()
    } else {
        let mut who = plural(people as usize, "pessoa", "pessoas");
        if services > 0 {
            who.push_str(", ");
            who.push_str(&plural(services as usize, "sistema", "sistemas"));
        }
        who
    };
    format!("{} · {who}", number(uses))
}

/// Accessible label of the validity meter.
pub(crate) fn cert_meter(percent: u8) -> String {
    format!("{percent}% da validade já passou")
}

// Rules.
pub(crate) const RULES_LEAD: &str =
    "Tudo é negado por padrão. Cada regra libera um uso específico e passa por aprovação.";
pub(crate) const RULES_NEW: &str = "Nova regra";
pub(crate) const COL_CERTIFICATES: &str = "Certificados";
pub(crate) const COL_WHERE: &str = "Onde";
pub(crate) const COL_REQUIRES: &str = "Exige";
pub(crate) const COL_EFFECT: &str = "Efeito";
pub(crate) const EFFECT_PERMIT: &str = "Permite";
pub(crate) const EFFECT_FORBID: &str = "Bloqueia";
pub(crate) const RULE_ANY_APP: &str = "qualquer";
pub(crate) const RULE_ALWAYS: &str = "sempre";
pub(crate) const RULE_NOTHING: &str = "nada além do login";
pub(crate) const RULE_EDITOR: &str = "Editar regra";
pub(crate) const RULE_DAYS: &str = "Dias da semana";
pub(crate) const RULE_DAY_ON: &str = " (liberado)";
pub(crate) const RULE_CEDAR: &str = "Cedar e verificação";
pub(crate) const RULE_CEDAR_TITLE: &str = "Como o cofre lê";
pub(crate) const RULE_VALID: &str = "Válida no esquema";
pub(crate) const RULE_INVALID: &str = "Inválida no esquema";
pub(crate) const RULE_PROPOSE: &str = "Propor mudança";
pub(crate) const RULES_EMPTY: &str = "Nenhuma regra ainda: tudo está negado.";
pub(crate) const WEEKDAYS_SHORT: [&str; 7] = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"];

/// "fiscal-carteira-a · v7".
pub(crate) fn rule_version(id: &str, version: u32) -> String {
    format!("{id} · v{version}")
}

/// "O que muda em relação à v6".
pub(crate) fn rule_change_title(from: u32) -> String {
    format!("O que muda em relação à v{from}")
}

/// "Precisa de 2 aprovações com passkey".
pub(crate) fn rule_quorum(n: u8) -> String {
    format!(
        "Precisa de {} com passkey",
        plural(usize::from(n), "aprovação", "aprovações")
    )
}

/// "08:00 às 19:00 · São Paulo".
pub(crate) fn rule_hours(from: u8, to: u8, tz: &str) -> String {
    format!("{from:02}:00 às {to:02}:00 · {tz}")
}

/// "seg–sex, 08–19h" for the table.
pub(crate) fn rule_when(days: [bool; 7], hours: Option<(u8, u8)>) -> String {
    let all_days = days.iter().all(|d| *d);
    let days_text = if all_days {
        None
    } else {
        Some(day_ranges(days))
    };
    match (days_text, hours) {
        (None, None) => RULE_ALWAYS.to_owned(),
        (None, Some((a, b))) => format!("todo dia, {a:02}–{b:02}h"),
        (Some(d), None) => d,
        (Some(d), Some((a, b))) => format!("{d}, {a:02}–{b:02}h"),
    }
}

fn day_ranges(days: [bool; 7]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < 7 {
        if days[i] {
            let start = i;
            while i + 1 < 7 && days[i + 1] {
                i += 1;
            }
            parts.push(if start == i {
                WEEKDAYS_SHORT[i].to_owned()
            } else {
                format!("{}–{}", WEEKDAYS_SHORT[start], WEEKDAYS_SHORT[i])
            });
        }
        i += 1;
    }
    if parts.is_empty() {
        "nenhum dia".to_owned()
    } else {
        parts.join(", ")
    }
}

// Approvals.
pub(crate) const APPROVALS_LEAD: &str = "Mudanças sensíveis só valem com a passkey de dois administradores. O cofre confere as assinaturas, não o console.";
pub(crate) const APPROVALS_EMPTY: &str = "Nenhuma mudança esperando aprovação.";
pub(crate) const PROPOSAL_RULE: &str = "Regra alterada";
pub(crate) const PROPOSAL_ACCESS: &str = "Acesso novo";
pub(crate) const PROPOSAL_CERTIFICATE: &str = "Certificado novo";
pub(crate) const APPROVE: &str = "Aprovar com passkey";
pub(crate) const REFUSE: &str = "Recusar";
pub(crate) const DIFF_LABEL: &str = "Diferença da regra";
pub(crate) const COMPLETES_QUORUM: &str =
    "Sua aprovação completa o quórum e a mudança entra em vigor na hora.";
pub(crate) const WAITING_OTHER: &str = "Esperando outro administrador";
pub(crate) const OWN_PROPOSAL: &str = "você não pode aprovar a própria proposta";
pub(crate) const ALREADY_APPROVED: &str = "você já aprovou";

/// "Aprovações · 1 de 2".
pub(crate) fn quorum(done: usize, required: u8) -> String {
    format!("Aprovações · {done} de {required}")
}

/// "1 de 2 aprovações".
pub(crate) fn quorum_short(done: usize, required: u8) -> String {
    format!("{done} de {required} aprovações")
}

/// "Faltam 2 aprovações depois da sua."
pub(crate) fn quorum_remaining(after_mine: usize) -> String {
    format!(
        "{} depois da sua.",
        if after_mine == 1 {
            "Falta 1 aprovação".to_owned()
        } else {
            format!("Faltam {after_mine} aprovações")
        }
    )
}

/// "Proposta por Carlos Dias hoje às 08:52".
pub(crate) fn proposed_by(name: &str, when: &str) -> String {
    format!("Proposta por {name} {when}")
}

/// "Carlos Dias aprovou · 08:52".
pub(crate) fn approved_by(name: &str, at: &str) -> String {
    format!("{name} aprovou · {at}")
}

/// "hoje às 08:52", "ontem às 17:03", "em 25/11 às 10:00".
pub(crate) fn relative_day(at: OffsetDateTime, now: OffsetDateTime) -> String {
    let days = (now.date() - at.date()).whole_days();
    let time = hm(at);
    match days {
        0 => format!("hoje às {time}"),
        1 => format!("ontem às {time}"),
        _ => format!("em {} às {time}", day_month(at)),
    }
}

// Formatting helpers.

/// Thousands with a dot: `184223` → `184.223`.
pub(crate) fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn to_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// "1 pessoa", "6 pessoas", "1.204 usos".
pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    let word = if n == 1 { one } else { many };
    format!("{} {word}", number(n as u64))
}

/// "9 dias", "1 dia", "hoje".
pub(crate) fn days_phrase(days: i64) -> String {
    if days <= 0 {
        "hoje".to_owned()
    } else {
        plural(to_usize(days.unsigned_abs()), "dia", "dias")
    }
}

/// "48 KB".
pub(crate) fn bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{} KB", n.div_ceil(1024)),
        _ => format!("{} MB", n.div_ceil(1_048_576)),
    }
}

/// `3c9a5f02…71e2` → `3c9a…71e2`.
pub(crate) fn short_hash(hex: &str) -> String {
    let chars: Vec<char> = hex.chars().collect();
    if chars.len() <= 10 {
        return hex.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// `HH:MM`.
pub(crate) fn hm(t: OffsetDateTime) -> String {
    format!("{:02}:{:02}", t.hour(), t.minute())
}

/// `HH:MM:SS`.
pub(crate) fn hms(t: OffsetDateTime) -> String {
    format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())
}

/// `DD/MM`.
pub(crate) fn day_month(t: OffsetDateTime) -> String {
    format!("{:02}/{:02}", t.day(), u8::from(t.month()))
}

/// `DD/MM/YYYY`.
pub(crate) fn date(t: OffsetDateTime) -> String {
    format!("{:02}/{:02}/{}", t.day(), u8::from(t.month()), t.year())
}

/// "Quinta-feira, 27 de novembro".
pub(crate) fn long_date(t: OffsetDateTime) -> String {
    let weekday = match t.weekday() {
        Weekday::Monday => "Segunda-feira",
        Weekday::Tuesday => "Terça-feira",
        Weekday::Wednesday => "Quarta-feira",
        Weekday::Thursday => "Quinta-feira",
        Weekday::Friday => "Sexta-feira",
        Weekday::Saturday => "Sábado",
        Weekday::Sunday => "Domingo",
    };
    let month = match t.month() {
        Month::January => "janeiro",
        Month::February => "fevereiro",
        Month::March => "março",
        Month::April => "abril",
        Month::May => "maio",
        Month::June => "junho",
        Month::July => "julho",
        Month::August => "agosto",
        Month::September => "setembro",
        Month::October => "outubro",
        Month::November => "novembro",
        Month::December => "dezembro",
    };
    format!("{weekday}, {} de {month}", t.day())
}

/// Time of a history row: `HH:MM:SS` today, `DD/MM HH:MM` before.
pub(crate) fn row_time(at: OffsetDateTime, now: OffsetDateTime) -> String {
    if at.date() == now.to_offset(at.offset()).date() {
        hms(at)
    } else {
        format!("{} {}", day_month(at), hm(at))
    }
}

/// "26/11, 09:14 às 09:31".
pub(crate) fn time_span(start: OffsetDateTime, end: Option<OffsetDateTime>) -> String {
    match end {
        Some(end) => format!("{}, {} às {}", day_month(start), hm(start), hm(end)),
        None => format!("{}, desde {}", day_month(start), hm(start)),
    }
}

// ----- passkeys, SSO and the account -------------------------------------------

pub(crate) const PASSKEY_UNAVAILABLE: &str =
    "Não foi possível usar a passkey neste navegador. Tente de novo ou use outro método.";
pub(crate) const MFA_NONE: &str =
    "Você ainda não tem passkey nem código no Sinete. Peça a um administrador para cadastrar um.";
pub(crate) const SSO_FAILED_TITLE: &str = "Não foi possível entrar com a conta da empresa";
pub(crate) const SSO_FAILED_TEXT: &str = "O login pela conta da empresa não foi aceito. Tente de novo; se continuar, fale com um administrador.";
pub(crate) const SSO_CONTINUE_TITLE: &str = "Entrando no Sinete";
pub(crate) const NAV_ACCOUNT: &str = "Minha conta";
pub(crate) const ACCOUNT_LEAD: &str = "Passkeys, código de verificação e sessões abertas.";
pub(crate) const ACCOUNT_PASSKEYS: &str = "Passkeys";
pub(crate) const ACCOUNT_NO_PASSKEYS: &str =
    "Nenhuma passkey ainda. Administradores precisam de uma para aprovar mudanças.";
pub(crate) const ACCOUNT_ADD_PASSKEY: &str = "Cadastrar passkey";
pub(crate) const PASSKEY_LABEL: &str = "Nome da passkey";
pub(crate) const PASSKEY_DEFAULT_LABEL: &str = "Passkey";
pub(crate) const ACCOUNT_TOTP: &str = "Código de verificação (TOTP)";
pub(crate) const TOTP_ACTIVE: &str = "Ativo";
pub(crate) const TOTP_NONE: &str = "Use um aplicativo autenticador como segundo fator.";
pub(crate) const TOTP_START: &str = "Configurar aplicativo";
pub(crate) const TOTP_ENROLL_LEAD: &str = "Adicione esta chave ao aplicativo autenticador e digite o código que ele mostrar. Ela não será mostrada de novo.";
pub(crate) const TOTP_SECRET: &str = "Chave";
pub(crate) const TOTP_URI: &str = "Endereço otpauth";
pub(crate) const TOTP_EXISTS_TITLE: &str = "Código já configurado";
pub(crate) const TOTP_EXISTS_TEXT: &str = "Este usuário já tem um código de verificação ativo.";
pub(crate) const TOTP_FAILED_TITLE: &str = "Código não aceito";
pub(crate) const TOTP_FAILED_TEXT: &str = "O código não confere. Configure o aplicativo de novo.";
pub(crate) const ACCOUNT_SESSIONS: &str = "Sessões";
pub(crate) const ACCOUNT_SESSIONS_LEAD: &str = "Encerra todas as suas sessões, inclusive esta.";
pub(crate) const ACCOUNT_REVOKE: &str = "Sair de todos os lugares";
pub(crate) const STALE_TITLE: &str = "Entre de novo";
pub(crate) const STALE_TEXT: &str =
    "Para mudar passkeys ou códigos, entre de novo: só sessões abertas há pouco podem fazer isso.";
pub(crate) const PASSKEY_FAILED_TITLE: &str = "Passkey não aceita";
pub(crate) const PASSKEY_FAILED_TEXT: &str = "A passkey não foi aceita. Nada foi alterado.";
pub(crate) const ADMIN_ONLY_TITLE: &str = "Só administradores";
pub(crate) const ADMIN_ONLY_TEXT: &str = "Esta ação é reservada a administradores.";

/// "Cadastrada em 27/11/2026".
pub(crate) fn passkey_added(date: &str) -> String {
    format!("cadastrada em {date}")
}

// ----- proposals ---------------------------------------------------------------

pub(crate) const RULE_EDITOR_LEAD: &str =
    "A mudança vira uma proposta: só vale depois das aprovações com passkey.";
pub(crate) const RULE_ID: &str = "Identificador da regra";
pub(crate) const RULE_CEDAR_FIELD: &str = "Regra (Cedar)";
pub(crate) const RULE_NOTE: &str = "O que muda, em uma frase";
pub(crate) const RULE_NOT_VALID: &str = "A regra não é válida em Cedar para o esquema do Sinete.";
pub(crate) const RULE_ID_INVALID: &str =
    "Use só letras minúsculas, números e hífens no identificador.";

/// "Alterar a regra fiscal-carteira-a".
pub(crate) fn rule_proposal_title(id: &str) -> String {
    format!("Alterar a regra {id}")
}

pub(crate) const IMPORT_LEAD: &str = "O arquivo e a senha seguem cifrados até o cofre, que importa o certificado depois das aprovações.";
pub(crate) const IMPORT_FILE: &str = "Arquivo .pfx";
pub(crate) const IMPORT_SIZE: &str = "Tamanho";
pub(crate) const IMPORT_PASSWORD: &str = "Senha do arquivo";
pub(crate) const IMPORT_SUBMIT: &str = "Propor importação";
pub(crate) const IMPORT_INVALID: &str = "Envie o arquivo .pfx e a senha dele.";
pub(crate) const IMPORT_TOO_LARGE: &str = "O arquivo é grande demais para um certificado A1.";

/// "Até 64 KB".
pub(crate) fn import_limit(max: usize) -> String {
    format!("Até {}", bytes(max as u64))
}

/// "Importar certificado empresa.pfx".
pub(crate) fn import_title(file: &str) -> String {
    format!("Importar certificado {file}")
}

pub(crate) const ACCESS_VALID: &str = "Válido por";
pub(crate) const ACCESS_REQUESTED_TITLE: &str = "Pedido enviado";
pub(crate) const ACCESS_REQUESTED_TEXT: &str =
    "Outra pessoa precisa aprovar o acesso. Quando aprovarem, volte aqui para abrir o conteúdo.";
pub(crate) const ACCESS_WAITING_TITLE: &str = "Aguardando aprovação";
pub(crate) const ACCESS_WAITING_TEXT: &str = "Seu pedido de acesso ainda não foi aprovado.";
pub(crate) const ACCESS_EXPIRED_TITLE: &str = "Acesso expirado";
pub(crate) const ACCESS_EXPIRED_TEXT: &str = "O acesso aprovado expirou. Peça de novo.";
pub(crate) const ACCESS_OPEN_TITLE: &str = "Conteúdo liberado";
pub(crate) const ACCESS_OPEN_TEXT: &str =
    "Esta abertura ficou registrada no histórico. O conteúdo é decifrado pelo arquivo de sessões.";

/// "Acesso ao conteúdo: DCTFWeb.xml".
pub(crate) fn access_title(label: &str) -> String {
    format!("Acesso ao conteúdo: {label}")
}

pub(crate) const ADMINS_APPROVE: &str = "aprovada por administradores";
pub(crate) const APPROVE_NEEDS_PASSKEY: &str = "Cadastre uma passkey para aprovar";
pub(crate) const APPROVE_NOT_ALLOWED_TITLE: &str = "Não é possível aprovar";
pub(crate) const APPROVE_NOT_ALLOWED_TEXT: &str =
    "Esta proposta já foi decidida, é sua, ou você já a aprovou.";
pub(crate) const APPLY_RETRY: &str = "Aplicar no cofre";
pub(crate) const APPLY_FAILED_TITLE: &str = "Mudança não aplicada";
pub(crate) const APPLY_FAILED: &str = "O cofre não aplicou a mudança.";
pub(crate) const APPLY_NOT_READY: &str = "A proposta ainda não tem as aprovações necessárias.";
pub(crate) const APPLY_UNAVAILABLE: &str =
    "O cofre não respondeu. As aprovações estão guardadas; tente aplicar de novo.";
pub(crate) const APPLY_REJECTED: &str =
    "O cofre recusou a mudança. As aprovações não bastam ou a mudança não é válida.";

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn numbers_use_dots() {
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1204), "1.204");
        assert_eq!(number(184_223), "184.223");
        assert_eq!(number(1_000_000), "1.000.000");
    }

    #[test]
    fn plurals_and_sizes() {
        assert_eq!(plural(1, "dia", "dias"), "1 dia");
        assert_eq!(plural(9, "dia", "dias"), "9 dias");
        assert_eq!(bytes(48 * 1024), "48 KB");
        assert_eq!(short_hash("3c9a5f0200000000000071e2"), "3c9a…71e2");
    }

    #[test]
    fn rule_schedules_read_naturally() {
        let weekdays = [true, true, true, true, true, false, false];
        assert_eq!(rule_when(weekdays, Some((8, 19))), "seg–sex, 08–19h");
        assert_eq!(rule_when([true; 7], None), "sempre");
        let odd = [true, false, true, true, false, false, true];
        assert_eq!(rule_when(odd, None), "seg, qua–qui, dom");
    }

    #[test]
    fn dates_in_portuguese() {
        let t = datetime!(2026-11-27 09:20:05 -3);
        assert_eq!(long_date(t), "Sexta-feira, 27 de novembro");
        assert_eq!(hms(t), "09:20:05");
        assert_eq!(date(t), "27/11/2026");
        assert_eq!(
            relative_day(t, datetime!(2026-11-28 10:00 -3)),
            "ontem às 09:20"
        );
        assert_eq!(greeting(9, "Ana"), "Bom dia, Ana");
    }
}
