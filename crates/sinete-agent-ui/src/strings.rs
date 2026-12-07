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
    pub(crate) pill_connected: &'static str,
    pub(crate) pill_paused: &'static str,
    pub(crate) pill_offline: &'static str,
    pub(crate) pill_no_service: &'static str,
    pub(crate) pill_connecting: &'static str,
    pub(crate) pill_unpaired: &'static str,
    pub(crate) pill_paired: &'static str,
    pub(crate) pill_portal_open: &'static str,
    pub(crate) pill_setup: &'static str,
    pub(crate) not_paired: &'static str,
    pub(crate) pair_prompt: &'static str,
    pub(crate) setup_title: &'static str,
    pub(crate) setup_hint: &'static str,
    pub(crate) setup_first_run: &'static str,
    pub(crate) setup_failed: &'static str,
    pub(crate) setup_profile_label: &'static str,
    pub(crate) setup_no_location: &'static str,
    pub(crate) setup_profile_unreadable: &'static str,
    pub(crate) setup_profile_invalid: &'static str,
    pub(crate) setup_certificate: &'static str,
    pub(crate) setup_browser_ca: &'static str,
    pub(crate) setup_identity: &'static str,
    /// Template with `{path}`.
    pub(crate) setup_browser_missing: &'static str,
    pub(crate) setup_no_browser: &'static str,
    pub(crate) setup_engine: &'static str,
    pub(crate) setup_retry: &'static str,
    pub(crate) pair_title: &'static str,
    pub(crate) pair_hint: &'static str,
    pub(crate) pair_start: &'static str,
    pub(crate) pair_again: &'static str,
    pub(crate) welcome_title: &'static str,
    pub(crate) welcome_body: &'static str,
    pub(crate) welcome_hint: &'static str,
    pub(crate) address_placeholder: &'static str,
    pub(crate) address_continue: &'static str,
    pub(crate) address_not_a_sinete: &'static str,
    pub(crate) address_no_network: &'static str,
    pub(crate) availability_checking: &'static str,
    pub(crate) waiting_title: &'static str,
    pub(crate) waiting_body: &'static str,
    pub(crate) ready_title: &'static str,
    pub(crate) portals_title: &'static str,
    pub(crate) ended_security: &'static str,
    pub(crate) portal_no_access: &'static str,
    pub(crate) paired_title: &'static str,
    /// Template with `{device}`.
    pub(crate) device: &'static str,
    pub(crate) session_label: &'static str,
    /// Template with `{time}`.
    pub(crate) session_expires: &'static str,
    pub(crate) portal_title: &'static str,
    pub(crate) portal_open: &'static str,
    pub(crate) portal_opening: &'static str,
    pub(crate) ended_pairing: &'static str,
    pub(crate) ended_expired: &'static str,
    pub(crate) ended_invalid: &'static str,
    pub(crate) ended_browser: &'static str,
    pub(crate) assurance_title: &'static str,
    pub(crate) assurance_body: &'static str,
    pub(crate) assurance_open: &'static str,
    pub(crate) pair_failed: &'static str,
    pub(crate) portal_failed: &'static str,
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
    connecting: "Conectando ao agente…",
    pill_connected: "Conectado",
    pill_paused: "Pausado",
    pill_offline: "Desconectado",
    pill_no_service: "Sem serviço",
    pill_connecting: "Conectando",
    pill_unpaired: "Não pareado",
    pill_paired: "Pareado",
    pill_portal_open: "Portal aberto",
    pill_setup: "Configurar",
    not_paired: "Computador não pareado",
    pair_prompt: "Pareie este computador para abrir o portal",
    setup_title: "Agente não configurado",
    setup_hint: "Veja abaixo o que falta",
    setup_first_run: "Primeiro uso neste computador",
    setup_failed: "Não foi possível iniciar o agente",
    setup_profile_label: "Pasta",
    setup_no_location: "Não foi possível achar a pasta de dados do agente (falta HOME ou APPDATA). Abra o app com --data-dir <pasta>.",
    setup_profile_unreadable: "Não foi possível ler a pasta de dados do agente. Confira se a sua conta pode ler e gravar nela.",
    setup_profile_invalid: "Os dados guardados para este Sinete são inválidos. Apague a pasta dele, indicada abaixo, e pareie de novo.",
    setup_certificate: "Não foi possível preparar a conexão segura com o Sinete.",
    setup_browser_ca: "Não foi possível usar a autoridade certificadora do portal no navegador.",
    setup_identity: "A identidade deste computador é inválida. Apague os arquivos de chave e certificado na pasta do Sinete, indicada abaixo, e pareie de novo.",
    setup_browser_missing: "O navegador não existe: {path}",
    setup_no_browser: "Nenhum navegador compatível foi encontrado. Instale o Google Chrome.",
    setup_engine: "Erro do agente",
    setup_retry: "Tentar de novo",
    pair_title: "Pareie este computador",
    pair_hint: "O Sinete confirma este computador com a sua conta da empresa. Depois disso, você abre o portal por aqui.",
    pair_start: "Parear computador",
    pair_again: "Parear de novo",
    welcome_title: "Bem-vindo ao Sinete",
    welcome_body: "Digite o endereço do Sinete da sua empresa. É só isso: o app descobre o resto.",
    welcome_hint: "Digite o endereço do seu Sinete para começar",
    address_placeholder: "sinete.suaempresa.com.br",
    address_continue: "Continuar",
    address_not_a_sinete: "Este endereço não responde como um Sinete. Confira a digitação.",
    address_no_network: "Sem conexão. Verifique a internet e tente de novo.",
    availability_checking: "Verificando o que está liberado para você…",
    waiting_title: "Aguardando o administrador",
    waiting_body: "Este computador está pareado, mas ainda não há nada disponível para você nele. Peça a um administrador do Sinete. O app confere de novo a cada 15 segundos.",
    ready_title: "Este computador está pronto.",
    portals_title: "Qual portal?",
    ended_security: "Este Sinete mudou as configurações de segurança. Pareie este computador de novo.",
    portal_no_access: "Sua empresa ainda não liberou o acesso a este portal para você.",
    paired_title: "Computador pareado",
    device: "Dispositivo {device}",
    session_label: "Sessão",
    session_expires: "expira em {time}",
    portal_title: "Portal",
    portal_open: "Abrir portal",
    portal_opening: "Abrindo o navegador…",
    ended_pairing: "O pareamento expirou ou foi recusado. Comece de novo.",
    ended_expired: "A sessão expirou. Pareie este computador de novo.",
    ended_invalid: "O Sinete não aceita mais este computador ou esta sessão (por exemplo, um administrador o removeu). Pareie este computador de novo.",
    ended_browser: "O navegador foi fechado. A sessão continua; você pode abrir o portal de novo.",
    assurance_title: "Confirme sua identidade",
    assurance_body: "Este certificado exige uma confirmação recente (MFA). Confirme no seu navegador de costume e recarregue o portal.",
    assurance_open: "Confirmar identidade",
    pair_failed: "Não foi possível parear",
    portal_failed: "Não foi possível abrir o portal",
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
    login_title: "Parear este computador",
    login_intro: "Abra o Sinete, entre com a conta da empresa, escolha Computadores, digite este código e confirme. O app nunca pede a sua senha.",
    login_start: "Começar",
    login_starting: "Solicitando código…",
    login_code: "Seu código",
    login_open_browser: "Abrir Sinete",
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
    connecting: "Conectando con el agente…",
    pill_connected: "Conectado",
    pill_paused: "En pausa",
    pill_offline: "Desconectado",
    pill_no_service: "Sin servicio",
    pill_connecting: "Conectando",
    pill_unpaired: "Sin vincular",
    pill_paired: "Vinculado",
    pill_portal_open: "Portal abierto",
    pill_setup: "Configurar",
    not_paired: "Equipo sin vincular",
    pair_prompt: "Vincule este equipo para abrir el portal",
    setup_title: "Agente sin configurar",
    setup_hint: "Vea abajo lo que falta",
    setup_first_run: "Primer uso en este equipo",
    setup_failed: "No se pudo iniciar el agente",
    setup_profile_label: "Carpeta",
    setup_no_location: "No se encontró la carpeta de datos del agente (falta HOME o APPDATA). Abra la app con --data-dir <carpeta>.",
    setup_profile_unreadable: "No se pudo leer la carpeta de datos del agente. Verifique que su cuenta pueda leerla y escribir en ella.",
    setup_profile_invalid: "Los datos guardados para este Sinete no son válidos. Borre su carpeta, indicada abajo, y vincule de nuevo.",
    setup_certificate: "No se pudo preparar la conexión segura con Sinete.",
    setup_browser_ca: "No se pudo usar la autoridad certificadora del portal en el navegador.",
    setup_identity: "La identidad de este equipo no es válida. Borre los archivos de clave y certificado de la carpeta del Sinete, indicada abajo, y vincule de nuevo.",
    setup_browser_missing: "El navegador no existe: {path}",
    setup_no_browser: "No se encontró un navegador compatible. Instale Google Chrome.",
    setup_engine: "Error del agente",
    setup_retry: "Reintentar",
    pair_title: "Vincule este equipo",
    pair_hint: "Sinete confirma este equipo con su cuenta de la empresa. Después, abre el portal desde aquí.",
    pair_start: "Vincular equipo",
    pair_again: "Vincular de nuevo",
    welcome_title: "Bienvenido a Sinete",
    welcome_body: "Escriba la dirección del Sinete de su empresa. Es todo: la app descubre el resto.",
    welcome_hint: "Escriba la dirección de su Sinete para comenzar",
    address_placeholder: "sinete.suempresa.com",
    address_continue: "Continuar",
    address_not_a_sinete: "Esta dirección no responde como un Sinete. Revise cómo la escribió.",
    address_no_network: "Sin conexión. Verifique internet e intente de nuevo.",
    availability_checking: "Verificando qué está habilitado para usted…",
    waiting_title: "Esperando al administrador",
    waiting_body: "Este equipo está vinculado, pero todavía no hay nada disponible para usted en él. Pídaselo a un administrador de Sinete. La app vuelve a comprobar cada 15 segundos.",
    ready_title: "Este equipo está listo.",
    portals_title: "¿Qué portal?",
    ended_security: "Este Sinete cambió su configuración de seguridad. Vincule este equipo de nuevo.",
    portal_no_access: "Su empresa todavía no le dio acceso a este portal.",
    paired_title: "Equipo vinculado",
    device: "Dispositivo {device}",
    session_label: "Sesión",
    session_expires: "vence en {time}",
    portal_title: "Portal",
    portal_open: "Abrir portal",
    portal_opening: "Abriendo el navegador…",
    ended_pairing: "La vinculación venció o fue rechazada. Comience de nuevo.",
    ended_expired: "La sesión venció. Vincule este equipo de nuevo.",
    ended_invalid: "Sinete ya no acepta este equipo ni esta sesión (por ejemplo, un administrador lo quitó). Vincule este equipo de nuevo.",
    ended_browser: "Se cerró el navegador. La sesión sigue; puede abrir el portal de nuevo.",
    assurance_title: "Confirme su identidad",
    assurance_body: "Este certificado exige una confirmación reciente (MFA). Confirme en su navegador habitual y recargue el portal.",
    assurance_open: "Confirmar identidad",
    pair_failed: "No se pudo vincular",
    portal_failed: "No se pudo abrir el portal",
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
    login_title: "Vincular este equipo",
    login_intro: "Abra Sinete, inicie sesión con la cuenta de la empresa, elija Computadores, escriba este código y confirme. La app nunca pide su contraseña.",
    login_start: "Comenzar",
    login_starting: "Solicitando código…",
    login_code: "Su código",
    login_open_browser: "Abrir Sinete",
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
    connecting: "Connecting to the agent…",
    pill_connected: "Connected",
    pill_paused: "Paused",
    pill_offline: "Disconnected",
    pill_no_service: "No service",
    pill_connecting: "Connecting",
    pill_unpaired: "Not paired",
    pill_paired: "Paired",
    pill_portal_open: "Portal open",
    pill_setup: "Set up",
    not_paired: "Computer not paired",
    pair_prompt: "Pair this computer to open the portal",
    setup_title: "Agent not set up",
    setup_hint: "See below what is missing",
    setup_first_run: "First use on this computer",
    setup_failed: "The agent could not start",
    setup_profile_label: "Folder",
    setup_no_location: "Could not find the agent's data folder (HOME or APPDATA is not set). Start the app with --data-dir <folder>.",
    setup_profile_unreadable: "Could not read the agent's data folder. Check that your account can read and write it.",
    setup_profile_invalid: "The data stored for this Sinete is not valid. Remove its folder, shown below, and pair again.",
    setup_certificate: "Could not set up the secure connection to the Sinete.",
    setup_browser_ca: "Could not use the portal's certificate authority in the browser.",
    setup_identity: "This computer's identity is invalid. Remove the key and certificate files in the Sinete's folder, shown below, and pair again.",
    setup_browser_missing: "The browser does not exist: {path}",
    setup_no_browser: "No compatible browser was found. Install Google Chrome.",
    setup_engine: "Agent error",
    setup_retry: "Try again",
    pair_title: "Pair this computer",
    pair_hint: "Sinete confirms this computer with your company account. After that, you open the portal from here.",
    pair_start: "Pair computer",
    pair_again: "Pair again",
    welcome_title: "Welcome to Sinete",
    welcome_body: "Type the address of your company's Sinete. That is all: the app finds out the rest.",
    welcome_hint: "Type your Sinete's address to begin",
    address_placeholder: "sinete.yourcompany.com",
    address_continue: "Continue",
    address_not_a_sinete: "This address does not answer as a Sinete. Check the spelling.",
    address_no_network: "No connection. Check the internet and try again.",
    availability_checking: "Checking what is available for you…",
    waiting_title: "Waiting for your administrator",
    waiting_body: "This computer is paired, but nothing is available for you on it yet. Ask a Sinete administrator. The app checks again every 15 seconds.",
    ready_title: "This computer is ready.",
    portals_title: "Which portal?",
    ended_security: "This Sinete changed its security settings. Pair this computer again.",
    portal_no_access: "Your company has not given you access to this portal yet.",
    paired_title: "Computer paired",
    device: "Device {device}",
    session_label: "Session",
    session_expires: "expires in {time}",
    portal_title: "Portal",
    portal_open: "Open portal",
    portal_opening: "Opening the browser…",
    ended_pairing: "The pairing expired or was refused. Start again.",
    ended_expired: "The session expired. Pair this computer again.",
    ended_invalid: "Sinete no longer accepts this computer or session (for example, an administrator removed it). Pair this computer again.",
    ended_browser: "The browser was closed. The session continues; you can open the portal again.",
    assurance_title: "Confirm your identity",
    assurance_body: "This certificate requires a recent confirmation (MFA). Confirm in your usual browser, then reload the portal.",
    assurance_open: "Confirm identity",
    pair_failed: "Could not pair",
    portal_failed: "Could not open the portal",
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
    login_title: "Pair this computer",
    login_intro: "Open Sinete, sign in with your company account, choose Computadores, type this code and confirm. The app never asks for your password.",
    login_start: "Start",
    login_starting: "Requesting a code…",
    login_code: "Your code",
    login_open_browser: "Open Sinete",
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
                (s.setup_browser_missing, "path"),
                (s.device, "device"),
                (s.session_expires, "time"),
            ] {
                assert!(
                    template.contains(&format!("{{{key}}}")),
                    "{lang:?}: {template}"
                );
            }
        }
    }

    /// The moments of the first run (plan 0005, section 2) that need text.
    fn first_run_texts(s: &Strings) -> [&'static str; 22] {
        [
            s.welcome_title,
            s.welcome_body,
            s.welcome_hint,
            s.address_placeholder,
            s.address_continue,
            s.address_not_a_sinete,
            s.address_no_network,
            s.setup_retry,
            s.login_code,
            s.login_open_browser,
            s.login_copy,
            s.login_expired,
            s.availability_checking,
            s.waiting_title,
            s.waiting_body,
            s.ready_title,
            s.portals_title,
            s.portal_open,
            s.portal_no_access,
            s.ended_security,
            s.ended_invalid,
            s.pair_again,
        ]
    }

    #[test]
    fn every_message_of_the_first_run_has_a_string_in_the_three_languages() {
        for lang in Lang::ALL {
            let shown = format!("{:?}", lang.strings());
            assert!(!shown.contains(": \"\","), "{lang:?} has an empty string");
            for text in first_run_texts(lang.strings()) {
                assert!(!text.trim().is_empty(), "{lang:?}");
            }
        }
        // The Portuguese, Spanish and English texts are three texts, not one
        // text copied (the placeholder address and the name of the page may
        // coincide).
        let [pt, es, en] = Lang::ALL.map(|lang| first_run_texts(lang.strings()));
        let same = |a: &[&str; 22], b: &[&str; 22]| a.iter().zip(b).filter(|(x, y)| x == y).count();
        // Only a few words are the same in Portuguese and Spanish
        // ("Continuar", "Abrir Sinete", "Copiar código", "Abrir portal");
        // English shares nothing.
        assert!(
            same(&pt, &es) <= 4,
            "{:?}",
            pt.iter()
                .zip(&es)
                .filter(|(x, y)| x == y)
                .collect::<Vec<_>>()
        );
        assert_eq!(same(&pt, &en), 0);
        assert_eq!(same(&es, &en), 0);
    }

    #[test]
    fn nothing_the_app_says_about_the_first_run_names_a_file_or_a_password() {
        for lang in Lang::ALL {
            let s = lang.strings();
            for text in first_run_texts(s).into_iter().chain([
                s.setup_no_location,
                s.setup_profile_unreadable,
                s.setup_profile_invalid,
            ]) {
                let lower = text.to_lowercase();
                for word in ["agent.toml", "--config", "password", "contraseña", "senha"] {
                    assert!(!lower.contains(word), "{lang:?}: {text}");
                }
            }
        }
    }

    #[test]
    fn fill_replaces_placeholder() {
        assert_eq!(fill("Last {days} days", "days", "30"), "Last 30 days");
    }
}
