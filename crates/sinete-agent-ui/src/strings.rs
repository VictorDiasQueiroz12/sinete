//! Every user-visible string, per language.
//!
//! Brazilian Portuguese is the default. To add a language, add a variant to
//! [`Lang`] and a [`Strings`] table; the compiler points at every place that
//! needs it. Templates use `{name}` placeholders filled by [`fill`].

/// Languages the app is translated to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Lang {
    /// Português (Brasil).
    #[default]
    PtBr,
    /// Español.
    Es,
    /// English.
    En,
}

impl Lang {
    /// All languages, in the order shown in the language picker.
    pub(crate) const ALL: [Lang; 3] = [Lang::PtBr, Lang::Es, Lang::En];

    /// Maps a POSIX locale (`pt_BR.UTF-8`, `es_AR`, `en`) to a language,
    /// falling back to Portuguese.
    pub(crate) fn from_locale(locale: &str) -> Self {
        let lower = locale.to_ascii_lowercase();
        if lower.starts_with("es") {
            Lang::Es
        } else if lower.starts_with("en") {
            Lang::En
        } else {
            Lang::PtBr
        }
    }

    /// Language from the environment (`LC_ALL`, `LC_MESSAGES`, `LANG`).
    pub(crate) fn detect() -> Self {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|var| std::env::var(var).ok())
            .find(|value| !value.is_empty() && value != "C" && value != "POSIX")
            .map_or_else(Lang::default, |value| Lang::from_locale(&value))
    }

    /// Name of the language in itself.
    pub(crate) fn native_name(self) -> &'static str {
        match self {
            Lang::PtBr => "Português",
            Lang::Es => "Español",
            Lang::En => "English",
        }
    }

    /// The string table for this language.
    pub(crate) fn strings(self) -> &'static Strings {
        match self {
            Lang::PtBr => &PT_BR,
            Lang::Es => &ES,
            Lang::En => &EN,
        }
    }
}

/// Replaces `{key}` in `template` with `value`.
pub(crate) fn fill(template: &str, key: &str, value: &str) -> String {
    template.replace(&format!("{{{key}}}"), value)
}

/// One language's strings.
#[derive(Debug)]
// The tray entries are unused when the `tray` feature is off.
#[cfg_attr(not(feature = "tray"), allow(dead_code))]
pub(crate) struct Strings {
    pub(crate) app_title: &'static str,
    pub(crate) demo_title: &'static str,
    pub(crate) demo_hint: &'static str,
    pub(crate) demo_service_stopped: &'static str,
    pub(crate) demo_service_stopped_hint: &'static str,
    pub(crate) tab_status: &'static str,
    pub(crate) tab_usage: &'static str,
    pub(crate) tab_notices: &'static str,
    pub(crate) connecting: &'static str,
    pub(crate) service_not_running: &'static str,
    pub(crate) service_not_running_hint: &'static str,
    pub(crate) pill_connected: &'static str,
    pub(crate) pill_paused: &'static str,
    pub(crate) pill_offline: &'static str,
    pub(crate) pill_no_service: &'static str,
    pub(crate) pill_connecting: &'static str,
    pub(crate) not_logged_in: &'static str,
    pub(crate) login_prompt: &'static str,
    pub(crate) sign_in: &'static str,
    pub(crate) check_device: &'static str,
    pub(crate) check_device_missing: &'static str,
    pub(crate) device_tpm: &'static str,
    pub(crate) check_proxy: &'static str,
    pub(crate) check_token: &'static str,
    pub(crate) active: &'static str,
    pub(crate) paused: &'static str,
    pub(crate) edge_disconnected: &'static str,
    pub(crate) today: &'static str,
    pub(crate) recent: &'static str,
    pub(crate) today_empty: &'static str,
    pub(crate) pause_15: &'static str,
    pub(crate) resume: &'static str,
    /// Template with `{minutes}`.
    pub(crate) resume_in: &'static str,
    pub(crate) request_access: &'static str,
    pub(crate) request_access_soon: &'static str,
    pub(crate) agent_version: &'static str,
    pub(crate) language: &'static str,
    pub(crate) login_title: &'static str,
    pub(crate) login_intro: &'static str,
    pub(crate) login_start: &'static str,
    pub(crate) login_starting: &'static str,
    pub(crate) login_code: &'static str,
    pub(crate) login_open_browser: &'static str,
    pub(crate) login_copy: &'static str,
    pub(crate) login_copied: &'static str,
    pub(crate) login_waiting: &'static str,
    pub(crate) login_expired: &'static str,
    pub(crate) back: &'static str,
    /// Template with `{name}`.
    pub(crate) logged_in_as: &'static str,
    pub(crate) picker_eyebrow: &'static str,
    pub(crate) picker_none: &'static str,
    /// Template with `{program}`.
    pub(crate) picker_wants: &'static str,
    /// Template with `{publisher}`.
    pub(crate) picker_signed_by: &'static str,
    pub(crate) picker_unsigned: &'static str,
    pub(crate) picker_question: &'static str,
    /// Template with `{date}`.
    pub(crate) picker_expires: &'static str,
    /// Template with `{program}`.
    pub(crate) picker_remember: &'static str,
    pub(crate) picker_note: &'static str,
    pub(crate) picker_confirm: &'static str,
    pub(crate) picker_cancel: &'static str,
    pub(crate) kind_ecnpj: &'static str,
    pub(crate) kind_ecpf: &'static str,
    pub(crate) kind_other: &'static str,
    pub(crate) notices_empty: &'static str,
    pub(crate) level_info: &'static str,
    pub(crate) level_warning: &'static str,
    pub(crate) level_critical: &'static str,
    /// Template with `{days}`.
    pub(crate) usage_period: &'static str,
    pub(crate) usage_empty: &'static str,
    pub(crate) usage_proxy: &'static str,
    pub(crate) usage_token: &'static str,
    /// Template with `{count}`.
    pub(crate) usage_count: &'static str,
    pub(crate) usage_last: &'static str,
    pub(crate) error: &'static str,
    pub(crate) dismiss: &'static str,
    pub(crate) invalid_url: &'static str,
    pub(crate) browser_failed: &'static str,
    pub(crate) tray_open: &'static str,
    pub(crate) tray_pause: &'static str,
    pub(crate) tray_resume: &'static str,
    pub(crate) tray_quit: &'static str,
}

static PT_BR: Strings = Strings {
    app_title: "Sinete",
    demo_title: "Demonstração",
    demo_hint: "Dados fictícios para testar o aplicativo.",
    demo_service_stopped: "Serviço de demonstração indisponível",
    demo_service_stopped_hint: "Inicie o serviço com sinete-agent --demo.",
    tab_status: "Status",
    tab_usage: "Meu uso",
    tab_notices: "Avisos",
    connecting: "Conectando ao serviço do agente…",
    service_not_running: "O serviço do agente Sinete não está em execução",
    service_not_running_hint: "Os dados abaixo são de demonstração. Inicie o serviço sinete-agent ou fale com o suporte.",
    pill_connected: "Conectado",
    pill_paused: "Pausado",
    pill_offline: "Desconectado",
    pill_no_service: "Sem serviço",
    pill_connecting: "Conectando",
    not_logged_in: "Não conectado",
    login_prompt: "Entre para usar os certificados da empresa",
    sign_in: "Entrar",
    check_device: "Dispositivo atestado",
    check_device_missing: "Dispositivo não atestado",
    device_tpm: "TPM",
    check_proxy: "Proxy dos portais",
    check_token: "Token para programas",
    active: "Ativo",
    paused: "Pausado",
    edge_disconnected: "Desconectado",
    today: "Hoje",
    recent: "Recente",
    today_empty: "Nenhum uso registrado ainda.",
    pause_15: "Pausar por 15 min",
    resume: "Retomar",
    resume_in: "Volta sozinho em {minutes} min",
    request_access: "Pedir acesso",
    request_access_soon: "Em breve. Por enquanto, peça acesso ao administrador.",
    agent_version: "Versão",
    language: "Idioma",
    login_title: "Entre pelo navegador",
    login_intro: "Abra a página e confirme este código. Lá você usa a passkey ou a conta da empresa; o app nunca pede senha.",
    login_start: "Começar",
    login_starting: "Solicitando código…",
    login_code: "Seu código",
    login_open_browser: "Abrir navegador",
    login_copy: "Copiar código",
    login_copied: "Código copiado",
    login_waiting: "Esperando confirmação · expira em",
    login_expired: "O código expirou. Comece de novo.",
    back: "Voltar",
    logged_in_as: "Conectado como {name}",
    picker_eyebrow: "Pedido de assinatura",
    picker_none: "Nenhum programa está pedindo um certificado.",
    picker_wants: "{program} quer assinar",
    picker_signed_by: "Assinado por {publisher}",
    picker_unsigned: "Programa sem assinatura digital",
    picker_question: "Com qual certificado?",
    picker_expires: "vence {date}",
    picker_remember: "Lembrar para o {program} até o fim do dia",
    picker_note: "A chave continua no servidor. Esta assinatura fica no histórico com o programa e este computador.",
    picker_confirm: "Assinar",
    picker_cancel: "Recusar",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificado",
    notices_empty: "Nenhum aviso.",
    level_info: "Informação",
    level_warning: "Atenção",
    level_critical: "Urgente",
    usage_period: "Últimos {days} dias",
    usage_empty: "Nenhum uso registrado no período.",
    usage_proxy: "Navegador",
    usage_token: "Programa",
    usage_count: "{count} uso(s)",
    usage_last: "último",
    error: "Erro",
    dismiss: "Fechar",
    invalid_url: "Endereço de login inválido recebido do serviço.",
    browser_failed: "Não foi possível abrir o navegador.",
    tray_open: "Abrir Sinete",
    tray_pause: "Pausar por 15 min",
    tray_resume: "Retomar",
    tray_quit: "Sair",
};

static ES: Strings = Strings {
    app_title: "Sinete",
    demo_title: "Demostración",
    demo_hint: "Datos ficticios para probar la aplicación.",
    demo_service_stopped: "Servicio de demostración no disponible",
    demo_service_stopped_hint: "Inicia el servicio con sinete-agent --demo.",
    tab_status: "Estado",
    tab_usage: "Mi uso",
    tab_notices: "Avisos",
    connecting: "Conectando con el servicio del agente…",
    service_not_running: "El servicio del agente Sinete no está en ejecución",
    service_not_running_hint: "Los datos a continuación son de demostración. Inicie el servicio sinete-agent o contacte a soporte.",
    pill_connected: "Conectado",
    pill_paused: "En pausa",
    pill_offline: "Desconectado",
    pill_no_service: "Sin servicio",
    pill_connecting: "Conectando",
    not_logged_in: "Sin sesión",
    login_prompt: "Inicie sesión para usar los certificados de la empresa",
    sign_in: "Iniciar sesión",
    check_device: "Dispositivo atestado",
    check_device_missing: "Dispositivo no atestado",
    device_tpm: "TPM",
    check_proxy: "Proxy de portales",
    check_token: "Token para programas",
    active: "Activo",
    paused: "En pausa",
    edge_disconnected: "Desconectado",
    today: "Hoy",
    recent: "Reciente",
    today_empty: "Todavía no hay uso registrado.",
    pause_15: "Pausar 15 min",
    resume: "Reanudar",
    resume_in: "Se reanuda en {minutes} min",
    request_access: "Pedir acceso",
    request_access_soon: "Próximamente. Por ahora, pida acceso al administrador.",
    agent_version: "Versión",
    language: "Idioma",
    login_title: "Inicie sesión en el navegador",
    login_intro: "Abra la página y confirme este código. Allí usa la passkey o la cuenta de la empresa; la app nunca pide contraseña.",
    login_start: "Comenzar",
    login_starting: "Solicitando código…",
    login_code: "Su código",
    login_open_browser: "Abrir navegador",
    login_copy: "Copiar código",
    login_copied: "Código copiado",
    login_waiting: "Esperando confirmación · vence en",
    login_expired: "El código venció. Comience de nuevo.",
    back: "Volver",
    logged_in_as: "Sesión iniciada como {name}",
    picker_eyebrow: "Pedido de firma",
    picker_none: "Ningún programa está pidiendo un certificado.",
    picker_wants: "{program} quiere firmar",
    picker_signed_by: "Firmado por {publisher}",
    picker_unsigned: "Programa sin firma digital",
    picker_question: "¿Con qué certificado?",
    picker_expires: "vence {date}",
    picker_remember: "Recordar para {program} hasta el fin del día",
    picker_note: "La clave sigue en el servidor. Esta firma queda en el historial con el programa y este equipo.",
    picker_confirm: "Firmar",
    picker_cancel: "Rechazar",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificado",
    notices_empty: "No hay avisos.",
    level_info: "Información",
    level_warning: "Atención",
    level_critical: "Urgente",
    usage_period: "Últimos {days} días",
    usage_empty: "No hay uso registrado en el período.",
    usage_proxy: "Navegador",
    usage_token: "Programa",
    usage_count: "{count} uso(s)",
    usage_last: "último",
    error: "Error",
    dismiss: "Cerrar",
    invalid_url: "El servicio envió una dirección de inicio de sesión no válida.",
    browser_failed: "No se pudo abrir el navegador.",
    tray_open: "Abrir Sinete",
    tray_pause: "Pausar 15 min",
    tray_resume: "Reanudar",
    tray_quit: "Salir",
};

static EN: Strings = Strings {
    app_title: "Sinete",
    demo_title: "Demo",
    demo_hint: "Sample data for testing the app.",
    demo_service_stopped: "Demo service unavailable",
    demo_service_stopped_hint: "Start the service with sinete-agent --demo.",
    tab_status: "Status",
    tab_usage: "My usage",
    tab_notices: "Notices",
    connecting: "Connecting to the agent service…",
    service_not_running: "The Sinete agent service is not running",
    service_not_running_hint: "The data below is a demo. Start the sinete-agent service or contact support.",
    pill_connected: "Connected",
    pill_paused: "Paused",
    pill_offline: "Disconnected",
    pill_no_service: "No service",
    pill_connecting: "Connecting",
    not_logged_in: "Not signed in",
    login_prompt: "Sign in to use the company's certificates",
    sign_in: "Sign in",
    check_device: "Device attested",
    check_device_missing: "Device not attested",
    device_tpm: "TPM",
    check_proxy: "Portal proxy",
    check_token: "Token for programs",
    active: "Active",
    paused: "Paused",
    edge_disconnected: "Disconnected",
    today: "Today",
    recent: "Recent",
    today_empty: "No usage recorded yet.",
    pause_15: "Pause for 15 min",
    resume: "Resume",
    resume_in: "Resumes in {minutes} min",
    request_access: "Request access",
    request_access_soon: "Coming soon. For now, ask your administrator.",
    agent_version: "Version",
    language: "Language",
    login_title: "Sign in with your browser",
    login_intro: "Open the page and confirm this code. There you use your passkey or company account; the app never asks for a password.",
    login_start: "Start",
    login_starting: "Requesting a code…",
    login_code: "Your code",
    login_open_browser: "Open browser",
    login_copy: "Copy code",
    login_copied: "Code copied",
    login_waiting: "Waiting for confirmation · expires in",
    login_expired: "The code expired. Start again.",
    back: "Back",
    logged_in_as: "Signed in as {name}",
    picker_eyebrow: "Signature request",
    picker_none: "No program is asking for a certificate.",
    picker_wants: "{program} wants to sign",
    picker_signed_by: "Signed by {publisher}",
    picker_unsigned: "Program is not digitally signed",
    picker_question: "Which certificate?",
    picker_expires: "expires {date}",
    picker_remember: "Remember for {program} until the end of the day",
    picker_note: "The key stays on the server. This signature is logged with the program and this computer.",
    picker_confirm: "Sign",
    picker_cancel: "Decline",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificate",
    notices_empty: "No notices.",
    level_info: "Info",
    level_warning: "Warning",
    level_critical: "Urgent",
    usage_period: "Last {days} days",
    usage_empty: "No usage recorded in this period.",
    usage_proxy: "Browser",
    usage_token: "Program",
    usage_count: "{count} use(s)",
    usage_last: "last",
    error: "Error",
    dismiss: "Dismiss",
    invalid_url: "The service sent an invalid sign-in address.",
    browser_failed: "Could not open the browser.",
    tray_open: "Open Sinete",
    tray_pause: "Pause for 15 min",
    tray_resume: "Resume",
    tray_quit: "Quit",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_brazilian_portuguese() {
        assert_eq!(Lang::default(), Lang::PtBr);
        assert_eq!(Lang::from_locale("C.UTF-8"), Lang::PtBr);
        assert_eq!(Lang::from_locale("pt_BR.UTF-8"), Lang::PtBr);
        assert_eq!(Lang::from_locale("es_AR.UTF-8"), Lang::Es);
        assert_eq!(Lang::from_locale("en_US"), Lang::En);
    }

    #[test]
    fn templates_keep_their_placeholders_in_every_language() {
        for lang in Lang::ALL {
            let s = lang.strings();
            for (template, key) in [
                (s.resume_in, "minutes"),
                (s.logged_in_as, "name"),
                (s.picker_wants, "program"),
                (s.picker_signed_by, "publisher"),
                (s.picker_expires, "date"),
                (s.picker_remember, "program"),
                (s.usage_period, "days"),
                (s.usage_count, "count"),
            ] {
                assert!(
                    template.contains(&format!("{{{key}}}")),
                    "{lang:?}: {template}"
                );
            }
        }
    }

    #[test]
    fn fill_replaces_placeholder() {
        assert_eq!(fill("Last {days} days", "days", "30"), "Last 30 days");
    }
}
