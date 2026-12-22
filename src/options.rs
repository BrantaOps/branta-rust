//! Service configuration, overridable per call.

use std::time::Duration;

use crate::enums::BrantaEnvironment;

/// Wall-clock limit for each HTTP call when [`BrantaApiOptions::timeout`] is not set.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Constructor argument and per-call override.
///
/// A per-call `environment` of `None` leaves the service default in place.
#[derive(Debug, Clone, Default)]
pub struct BrantaApiOptions {
    pub environment: Option<BrantaEnvironment>,
    pub api_key: Option<String>,
    /// Secret from the Secrets tab in Guardrail. Signs `POST /v2/payments` with
    /// `X-HMAC-Signature` and `X-HMAC-Timestamp`. Needed when your platform has Require HMAC on.
    /// Server-side only. See <https://developer.branta.pro/setup/receive/hmac-signing>.
    pub hmac_secret: Option<String>,
    /// Wall-clock limit for each HTTP call (`verify`, `add_payment`, `is_api_key_valid`). `None`
    /// or zero means 30 seconds. A lookup that times out is `Incomplete`. A post that times out
    /// returns [`crate::BrantaError::Transport`]. Read from the constructor options only. It
    /// has no effect as a per-call override.
    pub timeout: Option<Duration>,
}

impl BrantaApiOptions {
    pub fn new(environment: BrantaEnvironment) -> Self {
        Self {
            environment: Some(environment),
            api_key: None,
            hmac_secret: None,
            timeout: None,
        }
    }

    /// The HTTP timeout in effect: [`Self::timeout`] if set and non-zero, otherwise 30 seconds.
    pub fn effective_timeout(&self) -> Duration {
        self.timeout
            .filter(|timeout| !timeout.is_zero())
            .unwrap_or(DEFAULT_TIMEOUT)
    }

    /// The environment a call goes to. A per-call `environment` wins, then the default, then staging.
    pub(crate) fn get_environment(
        &self,
        overrides: Option<&BrantaApiOptions>,
    ) -> BrantaEnvironment {
        overrides
            .and_then(|options| options.environment)
            .or(self.environment)
            .unwrap_or(BrantaEnvironment::Staging)
    }

    pub fn get_base_url(&self, overrides: Option<&BrantaApiOptions>) -> &'static str {
        self.get_environment(overrides).url()
    }

    pub fn get_api_key<'a>(&'a self, overrides: Option<&'a BrantaApiOptions>) -> Option<&'a str> {
        overrides
            .and_then(|options| options.api_key.as_deref())
            .or(self.api_key.as_deref())
    }

    pub fn get_hmac_secret<'a>(
        &'a self,
        overrides: Option<&'a BrantaApiOptions>,
    ) -> Option<&'a str> {
        overrides
            .and_then(|options| options.hmac_secret.as_deref())
            .or(self.hmac_secret.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins_over_default_field_by_field() {
        let default = BrantaApiOptions {
            api_key: Some("default-key".into()),
            hmac_secret: Some("default-hmac".into()),
            ..BrantaApiOptions::new(BrantaEnvironment::Staging)
        };
        let over = BrantaApiOptions {
            api_key: Some("child-key".into()),
            ..BrantaApiOptions::new(BrantaEnvironment::Production)
        };

        assert_eq!(default.get_base_url(Some(&over)), "https://api.branta.pro");
        assert_eq!(default.get_api_key(Some(&over)), Some("child-key"));
        assert_eq!(default.get_hmac_secret(Some(&over)), Some("default-hmac"));
    }

    #[test]
    fn timeout_defaults_to_30_seconds_and_zero_means_default() {
        assert_eq!(
            BrantaApiOptions::default().effective_timeout(),
            Duration::from_secs(30)
        );
        let zero = BrantaApiOptions {
            timeout: Some(Duration::ZERO),
            ..Default::default()
        };
        assert_eq!(zero.effective_timeout(), DEFAULT_TIMEOUT);
        let set = BrantaApiOptions {
            timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        assert_eq!(set.effective_timeout(), Duration::from_secs(5));
    }

    #[test]
    fn unset_environment_is_staging() {
        assert_eq!(
            BrantaApiOptions::default().get_environment(None),
            BrantaEnvironment::Staging
        );
    }

    #[test]
    fn missing_environment_does_not_override() {
        let default = BrantaApiOptions::new(BrantaEnvironment::Production);
        let over = BrantaApiOptions::default();
        assert_eq!(default.get_base_url(Some(&over)), "https://api.branta.pro");
    }
}
