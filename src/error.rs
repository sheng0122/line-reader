use thiserror::Error;

pub type Result<T> = std::result::Result<T, ReaderError>;

#[derive(Debug, Error)]
pub enum ReaderError {
    #[error("{0}")]
    Message(String),
    #[error("{message}")]
    Actionable { message: String, hint: String },
    #[error("{0}")]
    Retryable(String),
    #[error("Chat name is ambiguous; use one of: {0}")]
    AmbiguousChat(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid UTF-8 data")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

impl ReaderError {
    pub fn message(value: impl Into<String>) -> Self {
        Self::Message(value.into())
    }

    pub fn actionable(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::Actionable {
            message: message.into(),
            hint: hint.into(),
        }
    }

    pub fn hint(&self) -> Option<String> {
        match self {
            Self::Actionable { hint, .. } => Some(hint.clone()),
            Self::AmbiguousChat(_) => {
                Some("Use a stable chatId instead of a display name".to_owned())
            }
            Self::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Some(
                "Grant the host app Full Disk Access in System Settings → Privacy & Security"
                    .to_owned(),
            ),
            _ => None,
        }
    }
}

pub fn sqlite_error(context: &str, error: impl std::fmt::Display) -> ReaderError {
    ReaderError::Message(format!("{context}: {error}"))
}
