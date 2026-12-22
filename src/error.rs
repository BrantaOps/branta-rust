//! Errors returned by fallible SDK operations.
//!
//! A tampered destination and an unfinished lookup are [`crate::VerifyStatus`] values.
//! `verify` does not return them as errors. A logo URL on the wrong origin still
//! returns [`BrantaError::LogoUrlDomainMismatch`].

use thiserror::Error;

use crate::enums::BrantaEnvironment;

/// [`BrantaError::reason`] for [`BrantaError::ApiKeyWrongEnvironment`].
pub const REASON_API_KEY_WRONG_ENVIRONMENT: &str = "api_key_wrong_environment";

#[derive(Debug, Error)]
pub enum BrantaError {
    #[error("Unauthorized")]
    Unauthorized,

    #[error("request failed with status {status}")]
    RequestFailed { status: u16 },

    #[error("No payment returned from server")]
    NoPaymentReturned,

    #[error("destination type {0} cannot be encrypted")]
    UnsupportedDestinationType(String),

    /// The API key was issued for a different environment than the one the SDK is set to.
    /// Nothing was sent. The message never contains the key.
    #[error(
        "This API key was issued for {} but the SDK is set to {}. Use a {} key, or change the environment.",
        key_environment.label(), environment.label(), environment.label()
    )]
    ApiKeyWrongEnvironment {
        /// The environment the key was issued for, from its prefix.
        key_environment: BrantaEnvironment,
        /// The environment the call was going to.
        environment: BrantaEnvironment,
    },

    #[error("{0} domain does not match the configured base URL")]
    LogoUrlDomainMismatch(String),

    #[error("invalid encrypted data: too short")]
    EncryptedDataTooShort,

    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    /// A lookup did not finish. `verify` turns this into [`crate::VerifyStatus::Incomplete`].
    #[error("lookup did not finish")]
    Incomplete,

    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl BrantaError {
    /// A stable machine-readable reason for the cases a caller can act on, otherwise `None`.
    /// Today that is `"api_key_wrong_environment"` ([`REASON_API_KEY_WRONG_ENVIRONMENT`]).
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::ApiKeyWrongEnvironment { .. } => Some(REASON_API_KEY_WRONG_ENVIRONMENT),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_environment_message_and_reason() {
        let error = BrantaError::ApiKeyWrongEnvironment {
            key_environment: BrantaEnvironment::Production,
            environment: BrantaEnvironment::Staging,
        };
        assert_eq!(
            error.to_string(),
            "This API key was issued for Production but the SDK is set to Staging. \
             Use a Staging key, or change the environment."
        );
        assert_eq!(error.reason(), Some("api_key_wrong_environment"));
    }

    #[test]
    fn other_errors_have_no_reason() {
        assert_eq!(BrantaError::Unauthorized.reason(), None);
        assert_eq!(BrantaError::Incomplete.reason(), None);
    }
}
