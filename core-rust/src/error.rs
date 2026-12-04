use thiserror::Error;

/// The two failure modes this crate has: the user's input is wrong, or the underlying
/// cryptography refused (which, for a fixed algorithm, means the input was out of range).
#[derive(Debug, Error)]
pub enum Error {
    /// Something the caller passed in is not usable (word count, word, path, entropy length).
    #[error("{0}")]
    Invalid(String),

    /// `nour`/`secp256k1` returned an error for otherwise well-formed input.
    #[error("cryptography error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Error::Invalid(message.into())
    }
}
