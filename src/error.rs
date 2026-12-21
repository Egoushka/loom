use std::fmt::{Display, Formatter};

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    Weft(weft::Error),
    Invalid(String),
    MissingAction(String),
    MissingCapability {
        action: String,
        missing: Vec<String>,
    },
    Remote {
        kind: String,
        message: String,
    },
    Manifest(String),
    Tree(String),
    Proof(String),
    Adapter(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(error) => write!(f, "io error: {error}"),
            Error::Json(error) => write!(f, "json error: {error}"),
            Error::Weft(error) => write!(f, "weft: {error}"),
            Error::Invalid(message) => write!(f, "invalid input: {message}"),
            Error::MissingAction(name) => write!(f, "manifest has no action {name:?}"),
            Error::MissingCapability { action, missing } => write!(
                f,
                "action {action} is missing capability grants: {} (run `loom grant {action}` or pass `--grant`)",
                missing.join(", ")
            ),
            Error::Remote { message, .. } => write!(f, "{message}"),
            Error::Manifest(message) => write!(f, "manifest: {message}"),
            Error::Tree(message) => write!(f, "tree: {message}"),
            Error::Proof(message) => write!(f, "proof: {message}"),
            Error::Adapter(message) => write!(f, "adapter: {message}"),
        }
    }
}

impl Error {
    /// Stable short kind used in protocol error responses.
    pub fn kind(&self) -> &str {
        match self {
            Error::Io(_) => "io",
            Error::Json(_) => "json",
            Error::Weft(error) => error.kind(),
            Error::Invalid(_) => "invalid_input",
            Error::MissingAction(_) => "unknown_action",
            Error::MissingCapability { .. } => "missing_capability",
            Error::Remote { kind, .. } => kind.as_str(),
            Error::Manifest(_) => "manifest",
            Error::Tree(_) => "tree",
            Error::Proof(_) => "proof",
            Error::Adapter(_) => "adapter",
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Json(value)
    }
}

impl From<weft::Error> for Error {
    fn from(value: weft::Error) -> Self {
        Error::Weft(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
