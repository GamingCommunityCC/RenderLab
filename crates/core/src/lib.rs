pub mod analysis;
pub mod architecture;
pub mod binary;
pub mod capture;
pub mod export;
pub mod live_capture;
pub mod project;
pub mod review;
pub mod sample;
pub mod settings;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary: {0}")]
    Object(#[from] object::Error),
    #[error("capture payload: {0}")]
    Payload(#[from] postcard::Error),
    #[error("project database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}
