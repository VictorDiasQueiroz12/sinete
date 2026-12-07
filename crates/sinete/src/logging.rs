use anyhow::{Result, bail};

/// How the processes write their logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// The format `SINETE_LOG_FORMAT` names: `text` or `json`, `text` when the
    /// variable is not set. Anything else is an error.
    fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("text") => Ok(Self::Text),
            Some("json") => Ok(Self::Json),
            Some(_) => bail!("SINETE_LOG_FORMAT must be text or json"),
        }
    }
}

/// Logs go to stderr. `SINETE_LOG_FORMAT=json` for containers, `RUST_LOG`
/// to filter. Audit events never go through here: see `sinete_core::audit`.
pub(super) fn init_tracing() -> Result<()> {
    use tracing_subscriber::EnvFilter;
    let format = match std::env::var("SINETE_LOG_FORMAT") {
        Ok(value) => LogFormat::parse(Some(&value))?,
        Err(std::env::VarError::NotPresent) => LogFormat::Text,
        Err(std::env::VarError::NotUnicode(_)) => LogFormat::parse(Some(""))?,
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Text => builder.init(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_format_is_text_or_json_and_nothing_else() {
        assert_eq!(LogFormat::parse(None).unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("text")).unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("json")).unwrap(), LogFormat::Json);
        for bad in ["", "JSON", "Text", "yaml", "json ", "1"] {
            let error = LogFormat::parse(Some(bad)).unwrap_err().to_string();
            assert_eq!(error, "SINETE_LOG_FORMAT must be text or json", "{bad:?}");
        }
    }
}
