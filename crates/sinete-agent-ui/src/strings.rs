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

/// Replaces every `{key}` of `template` in one pass, so a value that itself
/// contains a placeholder (a program or certificate name) is never filled in
/// again.
pub(crate) fn fill_all(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let found = values.iter().find(|(key, _)| {
            tail.strip_prefix(*key)
                .is_some_and(|after| after.starts_with('}'))
        });
        if let Some((key, value)) = found {
            out.push_str(value);
            rest = &tail[key.len() + 1..];
        } else {
            out.push('{');
            rest = tail;
        }
    }
    out.push_str(rest);
    out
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
    pub(crate) setup_identity: &'static str,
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
    pub(crate) paired_title: &'static str,
    /// Template with `{device}`.
    pub(crate) device: &'static str,
    pub(crate) session_label: &'static str,
    /// Template with `{time}`.
    pub(crate) session_expires: &'static str,
    pub(crate) ended_pairing: &'static str,
    pub(crate) ended_expired: &'static str,
    pub(crate) ended_invalid: &'static str,
    pub(crate) pair_failed: &'static str,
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
    pub(crate) native_org: &'static str,
    pub(crate) native_address: &'static str,
    pub(crate) native_computer: &'static str,
    pub(crate) native_state_ready: &'static str,
    pub(crate) native_state_waiting: &'static str,
    pub(crate) native_state_unreachable: &'static str,
    pub(crate) native_state_off: &'static str,
    pub(crate) native_state_macos_extension_disabled: &'static str,
    pub(crate) native_macos_extension_hint: &'static str,
    pub(crate) native_waiting_hint: &'static str,
    pub(crate) native_unreachable_hint: &'static str,
    pub(crate) native_state_component: &'static str,
    pub(crate) native_component_hint: &'static str,
    pub(crate) native_off_hint: &'static str,
    pub(crate) native_certs: &'static str,
    pub(crate) native_certs_none: &'static str,
    /// Template with `{date}`.
    pub(crate) native_cert_expires: &'static str,
    pub(crate) native_cert_installed: &'static str,
    pub(crate) native_cert_installing: &'static str,
    pub(crate) native_cert_confirm: &'static str,
    pub(crate) native_sign_out: &'static str,
    pub(crate) confirm_eyebrow: &'static str,
    /// Template with `{program}`, `{certificate}` and `{minutes}`.
    pub(crate) confirm_question: &'static str,
    pub(crate) confirm_unknown_program: &'static str,
    pub(crate) confirm_allow: &'static str,
    pub(crate) confirm_deny: &'static str,
    pub(crate) confirm_note: &'static str,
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
    pill_setup: "Configurar",
    not_paired: "Computador não pareado",
    pair_prompt: "Pareie este computador com o Sinete",
    setup_title: "Agente não configurado",
    setup_hint: "Veja abaixo o que falta",
    setup_first_run: "Primeiro uso neste computador",
    setup_failed: "Não foi possível iniciar o agente",
    setup_profile_label: "Pasta",
    setup_no_location: "Não foi possível achar a pasta de dados do agente (falta HOME ou APPDATA). Abra o app com --data-dir <pasta>.",
    setup_profile_unreadable: "Não foi possível ler a pasta de dados do agente. Confira se a sua conta pode ler e gravar nela.",
    setup_profile_invalid: "Os dados guardados para este Sinete são inválidos. Apague a pasta dele, indicada abaixo, e pareie de novo.",
    setup_certificate: "Não foi possível preparar a conexão segura com o Sinete.",
    setup_identity: "A identidade deste computador é inválida. Apague os arquivos de chave e certificado na pasta do Sinete, indicada abaixo, e pareie de novo.",
    setup_engine: "Erro do agente",
    setup_retry: "Tentar de novo",
    pair_title: "Pareie este computador",
    pair_hint: "O Sinete confirma este computador com a sua conta da empresa.",
    pair_start: "Parear computador",
    pair_again: "Parear de novo",
    welcome_title: "Bem-vindo ao Sinete",
    welcome_body: "Digite o endereço do Sinete da sua empresa. É só isso: o app descobre o resto.",
    welcome_hint: "Digite o endereço do seu Sinete para começar",
    address_placeholder: "sinete.suaempresa.com.br",
    address_continue: "Continuar",
    address_not_a_sinete: "Este endereço não responde como um Sinete. Confira a digitação.",
    address_no_network: "Sem conexão. Verifique a internet e tente de novo.",
    paired_title: "Computador pareado",
    device: "Dispositivo {device}",
    session_label: "Sessão",
    session_expires: "expira em {time}",
    ended_pairing: "O pareamento expirou ou foi recusado. Comece de novo.",
    ended_expired: "A sessão expirou. Pareie este computador de novo.",
    ended_invalid: "O Sinete não aceita mais este computador ou esta sessão (por exemplo, um administrador o removeu). Os certificados já foram retirados deste computador. Pareie de novo.",
    pair_failed: "Não foi possível parear",
    check_device: "Dispositivo atestado",
    check_device_missing: "Dispositivo não atestado",
    device_tpm: "TPM",
    check_proxy: "Proxy de acesso",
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
    native_org: "Organização",
    native_address: "Endereço do Sinete",
    native_computer: "Este computador",
    native_state_ready: "Liberado",
    native_state_waiting: "Aguardando um administrador",
    native_state_unreachable: "Sem contato com o Sinete",
    native_state_off: "Certificados desligados",
    native_state_macos_extension_disabled: "A extensão do Sinete não está ativada",
    native_macos_extension_hint: "Ative a extensão do Sinete em Ajustes do Sistema → Geral → Itens de Início e Extensões → Extensões de Cartão Inteligente.",
    native_waiting_hint: "Um administrador precisa liberar este computador. Os certificados aparecem aqui quando isso acontecer.",
    native_unreachable_hint: "O que já está instalado continua até a conexão voltar.",
    native_state_component: "Falta o componente de certificados",
    native_component_hint: "Instale o Sinete de novo (falta o componente de certificados deste sistema).",
    native_off_hint: "O uso dos certificados neste computador não está ligado.",
    native_certs: "Certificados",
    native_certs_none: "Nenhum certificado está disponível para você.",
    native_cert_expires: "válido até {date}",
    native_cert_installed: "Instalado neste computador",
    native_cert_installing: "Instalando…",
    native_cert_confirm: "Confirme sua identidade no Sinete para usar",
    native_sign_out: "Sair",
    confirm_eyebrow: "Pedido de uso",
    confirm_question: "Permitir que {program} use o certificado {certificate} pelos próximos {minutes} minutos?",
    confirm_unknown_program: "um programa deste computador",
    confirm_allow: "Permitir",
    confirm_deny: "Recusar",
    confirm_note: "A chave continua no servidor. Fica registrado quem usou e quando.",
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
    pill_setup: "Configurar",
    not_paired: "Equipo sin vincular",
    pair_prompt: "Vincule este equipo con Sinete",
    setup_title: "Agente sin configurar",
    setup_hint: "Vea abajo lo que falta",
    setup_first_run: "Primer uso en este equipo",
    setup_failed: "No se pudo iniciar el agente",
    setup_profile_label: "Carpeta",
    setup_no_location: "No se encontró la carpeta de datos del agente (falta HOME o APPDATA). Abra la app con --data-dir <carpeta>.",
    setup_profile_unreadable: "No se pudo leer la carpeta de datos del agente. Verifique que su cuenta pueda leerla y escribir en ella.",
    setup_profile_invalid: "Los datos guardados para este Sinete no son válidos. Borre su carpeta, indicada abajo, y vincule de nuevo.",
    setup_certificate: "No se pudo preparar la conexión segura con Sinete.",
    setup_identity: "La identidad de este equipo no es válida. Borre los archivos de clave y certificado de la carpeta del Sinete, indicada abajo, y vincule de nuevo.",
    setup_engine: "Error del agente",
    setup_retry: "Reintentar",
    pair_title: "Vincule este equipo",
    pair_hint: "Sinete confirma este equipo con su cuenta de la empresa.",
    pair_start: "Vincular equipo",
    pair_again: "Vincular de nuevo",
    welcome_title: "Bienvenido a Sinete",
    welcome_body: "Escriba la dirección del Sinete de su empresa. Es todo: la app descubre el resto.",
    welcome_hint: "Escriba la dirección de su Sinete para comenzar",
    address_placeholder: "sinete.suempresa.com",
    address_continue: "Continuar",
    address_not_a_sinete: "Esta dirección no responde como un Sinete. Revise cómo la escribió.",
    address_no_network: "Sin conexión. Verifique internet e intente de nuevo.",
    paired_title: "Equipo vinculado",
    device: "Dispositivo {device}",
    session_label: "Sesión",
    session_expires: "vence en {time}",
    ended_pairing: "La vinculación venció o fue rechazada. Comience de nuevo.",
    ended_expired: "La sesión venció. Vincule este equipo de nuevo.",
    ended_invalid: "Sinete ya no acepta este equipo ni esta sesión (por ejemplo, un administrador lo quitó). Los certificados ya se retiraron de este equipo. Vincule de nuevo.",
    pair_failed: "No se pudo vincular",
    check_device: "Dispositivo atestado",
    check_device_missing: "Dispositivo no atestado",
    device_tpm: "TPM",
    check_proxy: "Proxy de acceso",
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
    native_org: "Organización",
    native_address: "Dirección de Sinete",
    native_computer: "Este equipo",
    native_state_ready: "Liberado",
    native_state_waiting: "Esperando a un administrador",
    native_state_unreachable: "Sin contacto con Sinete",
    native_state_off: "Certificados desactivados",
    native_state_macos_extension_disabled: "La extensión de Sinete no está habilitada",
    native_macos_extension_hint: "Activa la extensión de Sinete en Ajustes del Sistema → General → Ítems de inicio y extensiones → Extensiones de tarjetas inteligentes.",
    native_waiting_hint: "Un administrador debe liberar este equipo. Los certificados aparecen aquí cuando eso ocurra.",
    native_unreachable_hint: "Lo que ya está instalado sigue hasta que vuelva la conexión.",
    native_state_component: "Falta el componente de certificados",
    native_component_hint: "Instale Sinete de nuevo (falta el componente de certificados de este sistema).",
    native_off_hint: "El uso de los certificados en este equipo no está activado.",
    native_certs: "Certificados",
    native_certs_none: "Ningún certificado está disponible para usted.",
    native_cert_expires: "válido hasta {date}",
    native_cert_installed: "Instalado en este equipo",
    native_cert_installing: "Instalando…",
    native_cert_confirm: "Confirme su identidad en Sinete para usarlo",
    native_sign_out: "Salir",
    confirm_eyebrow: "Solicitud de uso",
    confirm_question: "¿Permitir que {program} use el certificado {certificate} durante los próximos {minutes} minutos?",
    confirm_unknown_program: "un programa de este equipo",
    confirm_allow: "Permitir",
    confirm_deny: "Rechazar",
    confirm_note: "La clave sigue en el servidor. Queda registrado quién la usó y cuándo.",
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
    pill_setup: "Set up",
    not_paired: "Computer not paired",
    pair_prompt: "Pair this computer with Sinete",
    setup_title: "Agent not set up",
    setup_hint: "See below what is missing",
    setup_first_run: "First use on this computer",
    setup_failed: "The agent could not start",
    setup_profile_label: "Folder",
    setup_no_location: "Could not find the agent's data folder (HOME or APPDATA is not set). Start the app with --data-dir <folder>.",
    setup_profile_unreadable: "Could not read the agent's data folder. Check that your account can read and write it.",
    setup_profile_invalid: "The data stored for this Sinete is not valid. Remove its folder, shown below, and pair again.",
    setup_certificate: "Could not set up the secure connection to the Sinete.",
    setup_identity: "This computer's identity is invalid. Remove the key and certificate files in the Sinete's folder, shown below, and pair again.",
    setup_engine: "Agent error",
    setup_retry: "Try again",
    pair_title: "Pair this computer",
    pair_hint: "Sinete confirms this computer with your company account.",
    pair_start: "Pair computer",
    pair_again: "Pair again",
    welcome_title: "Welcome to Sinete",
    welcome_body: "Type the address of your company's Sinete. That is all: the app finds out the rest.",
    welcome_hint: "Type your Sinete's address to begin",
    address_placeholder: "sinete.yourcompany.com",
    address_continue: "Continue",
    address_not_a_sinete: "This address does not answer as a Sinete. Check the spelling.",
    address_no_network: "No connection. Check the internet and try again.",
    paired_title: "Computer paired",
    device: "Device {device}",
    session_label: "Session",
    session_expires: "expires in {time}",
    ended_pairing: "The pairing expired or was refused. Start again.",
    ended_expired: "The session expired. Pair this computer again.",
    ended_invalid: "Sinete no longer accepts this computer or session (for example, an administrator removed it). The certificates were already removed from this computer. Pair again.",
    pair_failed: "Could not pair",
    check_device: "Device attested",
    check_device_missing: "Device not attested",
    device_tpm: "TPM",
    check_proxy: "Access proxy",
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
    native_org: "Organization",
    native_address: "Sinete address",
    native_computer: "This computer",
    native_state_ready: "Released",
    native_state_waiting: "Waiting for an administrator",
    native_state_unreachable: "Cannot reach Sinete",
    native_state_off: "Certificates off",
    native_state_macos_extension_disabled: "The Sinete extension is not enabled",
    native_macos_extension_hint: "Enable the Sinete extension in System Settings → General → Login Items & Extensions → Smart Card Extensions.",
    native_waiting_hint: "An administrator has to release this computer. The certificates show up here when that happens.",
    native_unreachable_hint: "What is already installed stays until the connection is back.",
    native_state_component: "The certificate component is missing",
    native_component_hint: "Install Sinete again (this system's certificate component is missing).",
    native_off_hint: "Using certificates on this computer is not turned on.",
    native_certs: "Certificates",
    native_certs_none: "No certificate is available to you.",
    native_cert_expires: "valid until {date}",
    native_cert_installed: "Installed on this computer",
    native_cert_installing: "Installing…",
    native_cert_confirm: "Confirm your identity in Sinete to use it",
    native_sign_out: "Sign out",
    confirm_eyebrow: "Use request",
    confirm_question: "Allow {program} to use the certificate {certificate} for the next {minutes} minutes?",
    confirm_unknown_program: "a program on this computer",
    confirm_allow: "Allow",
    confirm_deny: "Deny",
    confirm_note: "The key stays on the server. Who used it, and when, is recorded.",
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
    fn first_run_texts(s: &Strings) -> [&'static str; 14] {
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
        let same = |a: &[&str; 14], b: &[&str; 14]| a.iter().zip(b).filter(|(x, y)| x == y).count();
        // Only a few words are the same in Portuguese and Spanish
        // ("Continuar", "Abrir Sinete", "Copiar código");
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
    fn fill_all_fills_once_and_never_refills_a_value() {
        assert_eq!(
            fill_all(
                "{a} usa {b} por {c}",
                &[("a", "{b}"), ("b", "x"), ("c", "10")]
            ),
            "{b} usa x por 10"
        );
        assert_eq!(fill_all("sem {chave} {", &[]), "sem {chave} {");
    }

    #[test]
    fn the_confirmation_question_has_its_three_placeholders_in_every_language() {
        for lang in Lang::ALL {
            let s = lang.strings();
            for key in ["program", "certificate", "minutes"] {
                assert!(
                    s.confirm_question.contains(&format!("{{{key}}}")),
                    "{lang:?}"
                );
            }
            assert!(s.native_cert_expires.contains("{date}"), "{lang:?}");
        }
    }

    #[test]
    fn no_portal_text_in_any_language() {
        for lang in Lang::ALL {
            let shown = format!("{:?}", lang.strings()).to_lowercase();
            for word in ["portal", "portais", "portales"] {
                assert!(!shown.contains(word), "{lang:?} says {word}");
            }
        }
    }

    #[test]
    fn fill_replaces_placeholder() {
        assert_eq!(fill("Last {days} days", "days", "30"), "Last 30 days");
    }
}
