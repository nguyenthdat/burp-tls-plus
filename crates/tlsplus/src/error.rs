/// Shared error type exposed over UniFFI.
#[derive(Debug, Clone, uniffi::Error, thiserror::Error)]
pub enum TlsPlusError {
    #[error("{0}")]
    Message(String),
}

impl TlsPlusError {
    pub fn new(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

impl From<anyhow::Error> for TlsPlusError {
    fn from(err: anyhow::Error) -> Self {
        Self::new(err.to_string())
    }
}
