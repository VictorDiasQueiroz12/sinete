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
    pub(crate) nav_status: &'static str,
    pub(crate) nav_login: &'static str,
    pub(crate) nav_picker: &'static str,
    pub(crate) nav_notices: &'static str,
    pub(crate) nav_usage: &'static str,
    pub(crate) connecting: &'static str,
    pub(crate) service_not_running: &'static str,
    pub(crate) service_not_running_hint: &'static str,
    pub(crate) status_title: &'static str,
    pub(crate) agent_version: &'static str,
    pub(crate) user: &'static str,
    pub(crate) not_logged_in: &'static str,
    pub(crate) device: &'static str,
    pub(crate) device_attested: &'static str,
    pub(crate) device_not_attested: &'static str,
    pub(crate) server: &'static str,
    pub(crate) edge_connected: &'static str,
    pub(crate) edge_disconnected: &'static str,
    pub(crate) state: &'static str,
    pub(crate) active: &'static str,
    pub(crate) paused: &'static str,
    pub(crate) pause: &'static str,
    pub(crate) resume: &'static str,
    pub(crate) language: &'static str,
    pub(crate) login_title: &'static str,
    pub(crate) login_intro: &'static str,
    pub(crate) login_start: &'static str,
    pub(crate) login_starting: &'static str,
    pub(crate) login_code: &'static str,
    /// Template with `{uri}`.
    pub(crate) login_go_to: &'static str,
    /// Template with `{minutes}`.
    pub(crate) login_expires: &'static str,
    pub(crate) login_open_browser: &'static str,
    /// Template with `{name}`.
    pub(crate) logged_in_as: &'static str,
    pub(crate) picker_title: &'static str,
    pub(crate) picker_none: &'static str,
    /// Template with `{program}`.
    pub(crate) picker_intro: &'static str,
    pub(crate) picker_publisher: &'static str,
    pub(crate) picker_unsigned: &'static str,
    pub(crate) picker_document: &'static str,
    pub(crate) picker_expires: &'static str,
    pub(crate) picker_confirm: &'static str,
    pub(crate) picker_cancel: &'static str,
    pub(crate) kind_ecnpj: &'static str,
    pub(crate) kind_ecpf: &'static str,
    pub(crate) kind_other: &'static str,
    pub(crate) notices_title: &'static str,
    pub(crate) notices_empty: &'static str,
    pub(crate) level_info: &'static str,
    pub(crate) level_warning: &'static str,
    pub(crate) level_critical: &'static str,
    pub(crate) usage_title: &'static str,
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
    nav_status: "Status",
    nav_login: "Entrar",
    nav_picker: "Escolher certificado",
    nav_notices: "Avisos",
    nav_usage: "Meu uso",
    connecting: "Conectando ao serviço do agente…",
    service_not_running: "O serviço do agente Sinete não está em execução",
    service_not_running_hint: "Os dados abaixo são de demonstração. Inicie o serviço sinete-agent ou fale com o suporte.",
    status_title: "Status do agente",
    agent_version: "Versão",
    user: "Usuário",
    not_logged_in: "Não conectado",
    device: "Dispositivo",
    device_attested: "Chave no TPM, atestada",
    device_not_attested: "Não atestado",
    server: "Servidor",
    edge_connected: "Conectado",
    edge_disconnected: "Desconectado",
    state: "Estado",
    active: "Ativo",
    paused: "Pausado",
    pause: "Pausar",
    resume: "Retomar",
    language: "Idioma",
    login_title: "Entrar no Sinete",
    login_intro: "O login é feito no navegador do sistema. Nenhuma senha é digitada neste aplicativo.",
    login_start: "Começar login",
    login_starting: "Solicitando código…",
    login_code: "Seu código",
    login_go_to: "Abra {uri} e digite o código acima.",
    login_expires: "O código expira em {minutes} minutos.",
    login_open_browser: "Abrir navegador",
    logged_in_as: "Conectado como {name}",
    picker_title: "Escolher certificado",
    picker_none: "Nenhum programa está pedindo um certificado.",
    picker_intro: "{program} pediu um certificado. Escolha qual usar:",
    picker_publisher: "Editor",
    picker_unsigned: "Programa sem assinatura digital",
    picker_document: "Documento",
    picker_expires: "Validade",
    picker_confirm: "Usar este certificado",
    picker_cancel: "Recusar",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificado",
    notices_title: "Avisos",
    notices_empty: "Nenhum aviso.",
    level_info: "Informação",
    level_warning: "Atenção",
    level_critical: "Urgente",
    usage_title: "Meu uso",
    usage_period: "Últimos {days} dias",
    usage_empty: "Nenhum uso registrado no período.",
    usage_proxy: "Navegador",
    usage_token: "Programa",
    usage_count: "{count} uso(s)",
    usage_last: "Último uso",
    error: "Erro",
    dismiss: "Fechar",
    invalid_url: "Endereço de login inválido recebido do serviço.",
    browser_failed: "Não foi possível abrir o navegador.",
    tray_open: "Abrir Sinete",
    tray_pause: "Pausar",
    tray_resume: "Retomar",
    tray_quit: "Sair",
};

static ES: Strings = Strings {
    app_title: "Sinete",
    nav_status: "Estado",
    nav_login: "Iniciar sesión",
    nav_picker: "Elegir certificado",
    nav_notices: "Avisos",
    nav_usage: "Mi uso",
    connecting: "Conectando con el servicio del agente…",
    service_not_running: "El servicio del agente Sinete no está en ejecución",
    service_not_running_hint: "Los datos a continuación son de demostración. Inicie el servicio sinete-agent o contacte a soporte.",
    status_title: "Estado del agente",
    agent_version: "Versión",
    user: "Usuario",
    not_logged_in: "Sin sesión",
    device: "Dispositivo",
    device_attested: "Clave en el TPM, atestada",
    device_not_attested: "No atestado",
    server: "Servidor",
    edge_connected: "Conectado",
    edge_disconnected: "Desconectado",
    state: "Estado",
    active: "Activo",
    paused: "En pausa",
    pause: "Pausar",
    resume: "Reanudar",
    language: "Idioma",
    login_title: "Iniciar sesión en Sinete",
    login_intro: "El inicio de sesión se hace en el navegador del sistema. No se escribe ninguna contraseña en esta aplicación.",
    login_start: "Iniciar sesión",
    login_starting: "Solicitando código…",
    login_code: "Su código",
    login_go_to: "Abra {uri} e ingrese el código de arriba.",
    login_expires: "El código vence en {minutes} minutos.",
    login_open_browser: "Abrir navegador",
    logged_in_as: "Sesión iniciada como {name}",
    picker_title: "Elegir certificado",
    picker_none: "Ningún programa está pidiendo un certificado.",
    picker_intro: "{program} pidió un certificado. Elija cuál usar:",
    picker_publisher: "Editor",
    picker_unsigned: "Programa sin firma digital",
    picker_document: "Documento",
    picker_expires: "Vigencia",
    picker_confirm: "Usar este certificado",
    picker_cancel: "Rechazar",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificado",
    notices_title: "Avisos",
    notices_empty: "No hay avisos.",
    level_info: "Información",
    level_warning: "Atención",
    level_critical: "Urgente",
    usage_title: "Mi uso",
    usage_period: "Últimos {days} días",
    usage_empty: "No hay uso registrado en el período.",
    usage_proxy: "Navegador",
    usage_token: "Programa",
    usage_count: "{count} uso(s)",
    usage_last: "Último uso",
    error: "Error",
    dismiss: "Cerrar",
    invalid_url: "El servicio envió una dirección de inicio de sesión no válida.",
    browser_failed: "No se pudo abrir el navegador.",
    tray_open: "Abrir Sinete",
    tray_pause: "Pausar",
    tray_resume: "Reanudar",
    tray_quit: "Salir",
};

static EN: Strings = Strings {
    app_title: "Sinete",
    nav_status: "Status",
    nav_login: "Sign in",
    nav_picker: "Choose certificate",
    nav_notices: "Notices",
    nav_usage: "My usage",
    connecting: "Connecting to the agent service…",
    service_not_running: "The Sinete agent service is not running",
    service_not_running_hint: "The data below is a demo. Start the sinete-agent service or contact support.",
    status_title: "Agent status",
    agent_version: "Version",
    user: "User",
    not_logged_in: "Not signed in",
    device: "Device",
    device_attested: "Key in TPM, attested",
    device_not_attested: "Not attested",
    server: "Server",
    edge_connected: "Connected",
    edge_disconnected: "Disconnected",
    state: "State",
    active: "Active",
    paused: "Paused",
    pause: "Pause",
    resume: "Resume",
    language: "Language",
    login_title: "Sign in to Sinete",
    login_intro: "Sign-in happens in the system browser. No password is typed into this app.",
    login_start: "Start sign-in",
    login_starting: "Requesting a code…",
    login_code: "Your code",
    login_go_to: "Open {uri} and enter the code above.",
    login_expires: "The code expires in {minutes} minutes.",
    login_open_browser: "Open browser",
    logged_in_as: "Signed in as {name}",
    picker_title: "Choose certificate",
    picker_none: "No program is asking for a certificate.",
    picker_intro: "{program} asked for a certificate. Choose which one to use:",
    picker_publisher: "Publisher",
    picker_unsigned: "Program is not digitally signed",
    picker_document: "Document",
    picker_expires: "Valid until",
    picker_confirm: "Use this certificate",
    picker_cancel: "Decline",
    kind_ecnpj: "e-CNPJ",
    kind_ecpf: "e-CPF",
    kind_other: "Certificate",
    notices_title: "Notices",
    notices_empty: "No notices.",
    level_info: "Info",
    level_warning: "Warning",
    level_critical: "Urgent",
    usage_title: "My usage",
    usage_period: "Last {days} days",
    usage_empty: "No usage recorded in this period.",
    usage_proxy: "Browser",
    usage_token: "Program",
    usage_count: "{count} use(s)",
    usage_last: "Last used",
    error: "Error",
    dismiss: "Dismiss",
    invalid_url: "The service sent an invalid sign-in address.",
    browser_failed: "Could not open the browser.",
    tray_open: "Open Sinete",
    tray_pause: "Pause",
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
                (s.login_go_to, "uri"),
                (s.login_expires, "minutes"),
                (s.logged_in_as, "name"),
                (s.picker_intro, "program"),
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
