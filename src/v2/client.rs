//! Raw HTTP layer. Consumers should never call this directly -- go through [`crate::BrantaService`].
//!
//! Historical note: several earlier SDK releases had a bug in the logo-domain-check loop where an
//! early `return` (instead of `continue`) meant only the first payment in a GET response list was
//! actually domain-checked; this crate never had that bug (it always used `continue`). Every SDK
//! now checks every payment, and every logo-bearing field, as of the 2026-09 logo-URL validation
//! hardening -- see `CLAUDE.md`.

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::Sha256;

use crate::error::BrantaError;
use crate::extensions::api_key_environment;
use crate::models::Payment;
use crate::options::BrantaApiOptions;

type HmacSha256 = Hmac<Sha256>;

/// Value of the `X-Branta-SDK` header sent on `POST /v2/payments` only. The version comes from
/// this crate's `Cargo.toml` at compile time, so it cannot drift.
const SDK_HEADER_VALUE: &str = concat!("rust/", env!("CARGO_PKG_VERSION"));

/// Percent-encode everything except RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`). Crucially this encodes `+`, `/`, and `=`, which
/// routinely appear in base64 ciphertext lookup values -- `application/x-www-form-urlencoded`
/// escaping (e.g. `url::form_urlencoded`) is the wrong tool here and would corrupt those values.
pub(crate) const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait BrantaClientTrait: Send + Sync {
    async fn get_payments<'a>(
        &'a self,
        destination_value: &'a str,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<Vec<Payment>, BrantaError>;

    async fn post_payment<'a>(
        &'a self,
        payment: Payment,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<Option<Payment>, BrantaError>;

    async fn is_api_key_valid<'a>(
        &'a self,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<bool, BrantaError>;
}

pub(crate) struct BrantaClient {
    http: reqwest::Client,
    default_options: BrantaApiOptions,
    /// Sent on payment lookups when set. Live integration tests pass
    /// `BRANTA_INTEGRATION_METRICS_TOKEN` so Guardrail can leave that traffic out of GET metrics.
    integration_metrics_token: Option<String>,
    /// Test-only escape hatch: `BrantaApiOptions::environment` is a fixed enum of real Branta
    /// servers, so integration tests against an ephemeral `wiremock` port need a way to point
    /// this client elsewhere without touching the enum or any production code path.
    #[cfg(test)]
    base_url_override: Option<String>,
}

impl BrantaClient {
    /// Constructs a client with an HTTP timeout (30s unless `default_options.timeout` is set)
    /// so hung networks become [`BrantaError::Incomplete`] on verify.
    pub fn new(default_options: BrantaApiOptions) -> Self {
        let http = reqwest::Client::builder()
            .timeout(default_options.effective_timeout())
            .build()
            .expect("reqwest client with timeout");
        Self {
            http,
            default_options,
            integration_metrics_token: None,
            #[cfg(test)]
            base_url_override: None,
        }
    }

    /// Attach the secret live integration tests send so Guardrail can omit those lookups
    /// from GET metrics. An empty token sends no header.
    pub fn with_integration_metrics_token(mut self, token: impl Into<String>) -> Self {
        self.integration_metrics_token = Some(token.into());
        self
    }

    #[cfg(test)]
    fn with_base_url_override(mut self, base_url: impl Into<String>) -> Self {
        self.base_url_override = Some(base_url.into());
        self
    }

    fn base_url(&self, options: Option<&BrantaApiOptions>) -> String {
        #[cfg(test)]
        if let Some(ref override_url) = self.base_url_override {
            return override_url.clone();
        }
        self.default_options.get_base_url(options).to_string()
    }

    fn resolve_api_key<'a>(
        &'a self,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<&'a str, BrantaError> {
        self.default_options
            .get_api_key(options)
            .ok_or(BrantaError::Unauthorized)
    }

    /// Fails when `api_key` was issued for an environment other than the one this call goes to.
    fn check_api_key_environment(
        &self,
        api_key: &str,
        options: Option<&BrantaApiOptions>,
    ) -> Result<(), BrantaError> {
        let environment = self.default_options.get_environment(options);
        match api_key_environment(api_key) {
            Some(key_environment) if key_environment != environment => {
                Err(BrantaError::ApiKeyWrongEnvironment {
                    key_environment,
                    environment,
                })
            }
            _ => Ok(()),
        }
    }

    fn hmac_headers(
        &self,
        base_url: &str,
        json: &str,
        options: Option<&BrantaApiOptions>,
    ) -> Option<(String, String)> {
        let hmac_secret = self.default_options.get_hmac_secret(options)?;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after the Unix epoch")
            .as_secs();
        let message = format!(
            "POST|{}/v2/payments|{json}|{timestamp}",
            base_url.trim_end_matches('/')
        );

        let mut mac = HmacSha256::new_from_slice(hmac_secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(message.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());

        Some((signature, timestamp.to_string()))
    }

    fn verify_logo_urls(&self, base_url: &str, payments: &[Payment]) -> Result<(), BrantaError> {
        let Ok(base) = url::Url::parse(base_url) else {
            return Ok(());
        };
        let base_origin = base.origin();

        let check = |url: Option<&str>, field: &'static str| -> Result<(), BrantaError> {
            let Some(logo_url) = url.filter(|s| !s.is_empty()) else {
                return Ok(());
            };
            let matches = url::Url::parse(logo_url)
                .map(|u| u.origin() == base_origin)
                .unwrap_or(false);
            if matches {
                Ok(())
            } else {
                Err(BrantaError::LogoUrlDomainMismatch(field.to_string()))
            }
        };

        for payment in payments {
            check(payment.platform_logo_url.as_deref(), "platform_logo_url")?;
            check(
                payment.platform_logo_light_url.as_deref(),
                "platform_logo_light_url",
            )?;
            check(
                payment
                    .parent_platform
                    .as_ref()
                    .and_then(|p| p.logo_url.as_deref()),
                "parent_platform.logo_url",
            )?;
            check(
                payment
                    .parent_platform
                    .as_ref()
                    .and_then(|p| p.logo_light_url.as_deref()),
                "parent_platform.logo_light_url",
            )?;
            check(
                payment.brand.as_ref().and_then(|p| p.logo_url.as_deref()),
                "brand.logo_url",
            )?;
            check(
                payment
                    .brand
                    .as_ref()
                    .and_then(|p| p.logo_light_url.as_deref()),
                "brand.logo_light_url",
            )?;
        }
        Ok(())
    }
}

#[async_trait]
impl BrantaClientTrait for BrantaClient {
    async fn get_payments<'a>(
        &'a self,
        destination_value: &'a str,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<Vec<Payment>, BrantaError> {
        let base_url = self.base_url(options);
        let encoded = utf8_percent_encode(destination_value, PATH_SEGMENT).to_string();

        let mut request = self.http.get(format!("{base_url}/v2/payments/{encoded}"));
        if let Some(token) = self
            .integration_metrics_token
            .as_deref()
            .filter(|token| !token.is_empty())
        {
            request = request.header("X-Branta-Integration-Token", token);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(_) => return Err(BrantaError::Incomplete),
        };

        if response.status().as_u16() == 404 {
            return Ok(Vec::new());
        }
        if !response.status().is_success() {
            return Err(BrantaError::Incomplete);
        }

        let bytes = match response.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => return Err(BrantaError::Incomplete),
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }

        let value: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            // Malformed JSON — unfinished lookup, not a crash.
            Err(_) => return Err(BrantaError::Incomplete),
        };
        if !value.is_array() {
            // Match the other SDKs: non-array 200 bodies decode as an empty list.
            return Ok(Vec::new());
        }
        let payments: Vec<Payment> = match serde_json::from_value(value) {
            Ok(payments) => payments,
            // Bad row shape — unfinished lookup, not a crash.
            Err(_) => return Err(BrantaError::Incomplete),
        };

        self.verify_logo_urls(&base_url, &payments)?;

        Ok(payments)
    }

    async fn post_payment<'a>(
        &'a self,
        payment: Payment,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<Option<Payment>, BrantaError> {
        let base_url = self.base_url(options);
        let api_key = self.resolve_api_key(options)?;
        self.check_api_key_environment(api_key, options)?;
        let json = serde_json::to_string(&payment)?;

        let mut request = self
            .http
            .post(format!("{base_url}/v2/payments"))
            .bearer_auth(api_key)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("X-Branta-SDK", SDK_HEADER_VALUE)
            .body(json.clone());

        if let Some((signature, timestamp)) = self.hmac_headers(&base_url, &json, options) {
            request = request
                .header("X-HMAC-Signature", signature)
                .header("X-HMAC-Timestamp", timestamp);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            return Err(BrantaError::RequestFailed {
                status: response.status().as_u16(),
            });
        }

        let text = response.text().await?;
        if text.is_empty() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&text)?))
    }

    async fn is_api_key_valid<'a>(
        &'a self,
        options: Option<&'a BrantaApiOptions>,
    ) -> Result<bool, BrantaError> {
        let base_url = self.base_url(options);
        let api_key = self.resolve_api_key(options)?;
        // A key issued for another environment is not valid here. Skip the request.
        if self.check_api_key_environment(api_key, options).is_err() {
            return Ok(false);
        }

        let response = self
            .http
            .get(format!("{base_url}/v2/api-keys/health-check"))
            .bearer_auth(api_key)
            .send()
            .await?;

        Ok(response.status().is_success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::BrantaEnvironment;
    use crate::models::Platform;
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn options() -> BrantaApiOptions {
        BrantaApiOptions::new(BrantaEnvironment::Localhost)
    }

    fn client_for(server: &MockServer) -> BrantaClient {
        BrantaClient::new(options()).with_base_url_override(server.uri())
    }

    #[tokio::test]
    async fn get_payments_percent_encodes_path_segment_including_plus_slash_equals() {
        let server = MockServer::start().await;
        let ciphertext = "abc+def/ghi="; // characters that must be percent-encoded, not form-encoded
        let encoded = "abc%2Bdef%2Fghi%3D";

        Mock::given(method("GET"))
            .and(path(format!("/v2/payments/{encoded}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(Vec::<Payment>::new()))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments(ciphertext, None).await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn get_payments_returns_empty_on_non_2xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let err = client.get_payments("value", None).await.unwrap_err();
        assert!(matches!(err, BrantaError::Incomplete));
    }

    #[tokio::test]
    async fn get_payments_returns_empty_on_404() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let client = client_for(&server);
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_payments_returns_empty_on_empty_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = client_for(&server);
        assert_eq!(
            client.get_payments("value", None).await.unwrap(),
            Vec::new()
        );
    }

    #[tokio::test]
    async fn get_payments_malformed_json_is_incomplete() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let err = client.get_payments("value", None).await.unwrap_err();
        assert!(matches!(err, BrantaError::Incomplete));
    }

    #[tokio::test]
    async fn get_payments_bad_row_shape_is_incomplete() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[1]"))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let err = client.get_payments("value", None).await.unwrap_err();
        assert!(matches!(err, BrantaError::Incomplete));
    }

    #[tokio::test]
    async fn get_payments_non_array_body_is_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"payments":[]}"#))
            .mount(&server)
            .await;

        let client = client_for(&server);
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_payments_checks_every_payments_logo_not_just_the_first() {
        let server = MockServer::start().await;
        let payments = vec![
            Payment::default(), // no logo url -- must `continue`, not `return`
            Payment {
                platform_logo_url: Some("https://evil.example.com/logo.png".to_string()),
                ..Default::default()
            },
        ];
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payments))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_platform_logo_light_url() {
        let server = MockServer::start().await;
        let payments = vec![Payment {
            platform_logo_light_url: Some("https://evil.example.com/logo-light.png".to_string()),
            ..Default::default()
        }];
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payments))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_parent_platform_logo_url() {
        let server = MockServer::start().await;
        let body = serde_json::json!([
            { "parent_platform": { "logo_url": "https://evil.example.com/logo.png" } }
        ]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_parent_platform_logo_light_url() {
        let server = MockServer::start().await;
        let body = serde_json::json!([
            { "parent_platform": { "logo_light_url": "https://evil.example.com/logo-light.png" } }
        ]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_brand_logo_url() {
        let server = MockServer::start().await;
        let payments = vec![Payment {
            brand: Some(Platform {
                logo_url: Some("https://evil.example.com/logo.png".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }];
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payments))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_brand_logo_light_url() {
        let server = MockServer::start().await;
        let payments = vec![Payment {
            brand: Some(Platform {
                logo_light_url: Some("https://evil.example.com/logo-light.png".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }];
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payments))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn get_payments_ignores_child_platform_removed_in_5() {
        let server = MockServer::start().await;
        let body = serde_json::json!([
            { "child_platform": { "logo_url": "https://evil.example.com/logo.png" } }
        ]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let payments = client.get_payments("value", None).await.unwrap();
        assert_eq!(payments.len(), 1);
        assert!(payments[0].brand.is_none());
    }

    #[tokio::test]
    async fn get_payments_catches_mismatched_logo_in_raw_brand_payload() {
        let server = MockServer::start().await;
        let body = serde_json::json!([
            { "brand": { "logo_light_url": "https://evil.example.com/logo.png" } }
        ]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::LogoUrlDomainMismatch(_))));
    }

    #[tokio::test]
    async fn post_payment_body_sends_brand_and_never_child_platform() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v2/payments"))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(
                    body["brand"],
                    serde_json::json!({
                        "name": "Acme",
                        "logo_url": "https://example.com/logo.png",
                        "logo_light_url": "https://example.com/logo-light.png",
                    })
                );
                assert!(body.get("child_platform").is_none());
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "brand": { "name": "Acme" }
                }))
            })
            .expect(1)
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        let platform = Platform {
            name: Some("Acme".into()),
            logo_url: Some("https://example.com/logo.png".into()),
            logo_light_url: Some("https://example.com/logo-light.png".into()),
        };

        let via_brand = Payment {
            brand: Some(platform.clone()),
            ..Default::default()
        };
        let response = client.post_payment(via_brand, None).await.unwrap().unwrap();
        assert_eq!(
            response.brand.as_ref().unwrap().name.as_deref(),
            Some("Acme")
        );
    }

    #[tokio::test]
    async fn get_payments_passes_when_logos_match_or_are_absent() {
        let server = MockServer::start().await;
        let matching_logo = format!("{}/logo.png", server.uri());
        let matching_logo_light = format!("{}/logo-light.png", server.uri());
        let body = serde_json::json!([
            {},
            {
                "platform_logo_url": matching_logo,
                "platform_logo_light_url": matching_logo_light,
                "parent_platform": { "logo_url": matching_logo, "logo_light_url": matching_logo_light },
            },
            {
                "brand": { "logo_url": matching_logo, "logo_light_url": matching_logo_light },
            },
        ]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let client = client_for(&server);
        assert_eq!(client.get_payments("value", None).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn get_payments_sends_integration_metrics_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(move |req: &wiremock::Request| {
                assert_eq!(
                    req.headers
                        .get("X-Branta-Integration-Token")
                        .and_then(|value| value.to_str().ok()),
                    Some("secret")
                );
                ResponseTemplate::new(200).set_body_json(serde_json::json!([]))
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = client_for(&server).with_integration_metrics_token("secret");
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_payments_omits_integration_metrics_token_when_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(move |req: &wiremock::Request| {
                assert!(!req.headers.contains_key("X-Branta-Integration-Token"));
                ResponseTemplate::new(200).set_body_json(serde_json::json!([]))
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = client_for(&server).with_integration_metrics_token("");
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn post_payment_sends_bearer_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v2/payments"))
            .respond_with(move |req: &wiremock::Request| {
                assert_eq!(req.headers.get("Authorization").unwrap(), "Bearer test-key");
                ResponseTemplate::new(200).set_body_json(Payment::default())
            })
            .expect(1)
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        client.post_payment(Payment::default(), None).await.unwrap();
    }

    #[tokio::test]
    async fn post_payment_sends_sdk_header_with_crate_version() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v2/payments"))
            .respond_with(move |req: &wiremock::Request| {
                assert_eq!(
                    req.headers
                        .get("X-Branta-SDK")
                        .and_then(|value| value.to_str().ok()),
                    Some(concat!("rust/", env!("CARGO_PKG_VERSION")))
                );
                ResponseTemplate::new(200).set_body_json(Payment::default())
            })
            .expect(1)
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        client.post_payment(Payment::default(), None).await.unwrap();
    }

    #[tokio::test]
    async fn get_requests_do_not_send_sdk_header() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(move |req: &wiremock::Request| {
                assert!(!req.headers.contains_key("X-Branta-SDK"));
                ResponseTemplate::new(200).set_body_json(serde_json::json!([]))
            })
            .expect(2)
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        client.get_payments("value", None).await.unwrap();
        client.is_api_key_valid(None).await.unwrap();
    }

    #[tokio::test]
    async fn post_payment_unauthorized_without_making_any_request() {
        let server = MockServer::start().await;
        // No mock registered at all; `.expect(0)` makes wiremock fail the test if any request
        // reaches the server, proving the Unauthorized check short-circuits before the network call.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_for(&server); // no api key configured
        let result = client.post_payment(Payment::default(), None).await;
        assert!(matches!(result, Err(BrantaError::Unauthorized)));
    }

    #[tokio::test]
    async fn post_payment_includes_hmac_headers_when_configured() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v2/payments"))
            .respond_with(move |req: &wiremock::Request| {
                assert!(req.headers.contains_key("X-HMAC-Signature"));
                assert!(req.headers.contains_key("X-HMAC-Timestamp"));
                ResponseTemplate::new(200).set_body_json(Payment::default())
            })
            .expect(1)
            .mount(&server)
            .await;

        let opts = {
            let mut opts = options();
            opts.api_key = Some("test-key".to_string());
            opts.hmac_secret = Some("shared-secret".to_string());
            opts
        };
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        client.post_payment(Payment::default(), None).await.unwrap();
    }

    #[tokio::test]
    async fn post_payment_omits_hmac_headers_when_not_configured() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v2/payments"))
            .respond_with(move |req: &wiremock::Request| {
                assert!(!req.headers.contains_key("X-HMAC-Signature"));
                ResponseTemplate::new(200).set_body_json(Payment::default())
            })
            .expect(1)
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        client.post_payment(Payment::default(), None).await.unwrap();
    }

    #[tokio::test]
    async fn post_payment_non_2xx_returns_request_failed_with_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        let result = client.post_payment(Payment::default(), None).await;
        assert!(matches!(
            result,
            Err(BrantaError::RequestFailed { status: 401 })
        ));
    }

    #[tokio::test]
    async fn is_api_key_valid_true_on_success() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/api-keys/health-check"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        assert!(client.is_api_key_valid(None).await.unwrap());
    }

    #[tokio::test]
    async fn is_api_key_valid_false_on_failure_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/api-keys/health-check"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let mut opts = options();
        opts.api_key = Some("test-key".to_string());
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        assert!(!client.is_api_key_valid(None).await.unwrap());
    }

    #[tokio::test]
    async fn is_api_key_valid_unauthorized_without_api_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_for(&server);
        let result = client.is_api_key_valid(None).await;
        assert!(matches!(result, Err(BrantaError::Unauthorized)));
    }

    const HEX: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

    fn key(prefix: &str) -> String {
        format!("{prefix}{HEX}")
    }

    fn keyed_client(
        server: &MockServer,
        environment: Option<BrantaEnvironment>,
        api_key: &str,
    ) -> BrantaClient {
        let opts = BrantaApiOptions {
            environment,
            api_key: Some(api_key.to_string()),
            ..Default::default()
        };
        BrantaClient::new(opts).with_base_url_override(server.uri())
    }

    async fn no_requests(server: &MockServer) {
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn api_key_prefix_names_the_environment() {
        assert_eq!(
            api_key_environment(&key("branta_live_")),
            Some(BrantaEnvironment::Production)
        );
        assert_eq!(
            api_key_environment(&key("branta_staging_")),
            Some(BrantaEnvironment::Staging)
        );
        assert_eq!(
            api_key_environment(&key("branta_dev_")),
            Some(BrantaEnvironment::Localhost)
        );
        assert_eq!(api_key_environment(HEX), None);
        assert_eq!(api_key_environment(""), None);
    }

    #[tokio::test]
    async fn post_payment_sends_when_key_matches_environment() {
        for (environment, prefix) in [
            (BrantaEnvironment::Production, "branta_live_"),
            (BrantaEnvironment::Staging, "branta_staging_"),
            (BrantaEnvironment::Localhost, "branta_dev_"),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v2/payments"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(1)
                .mount(&server)
                .await;
            let client = keyed_client(&server, Some(environment), &key(prefix));
            client
                .post_payment(Payment::default(), None)
                .await
                .unwrap_or_else(|e| panic!("{environment:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn post_payment_wrong_environment_errors_before_any_request() {
        let server = MockServer::start().await;
        let live = key("branta_live_");
        let client = keyed_client(&server, Some(BrantaEnvironment::Staging), &live);
        let error = client
            .post_payment(Payment::default(), None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            BrantaError::ApiKeyWrongEnvironment {
                key_environment: BrantaEnvironment::Production,
                environment: BrantaEnvironment::Staging,
            }
        ));
        assert_eq!(error.reason(), Some("api_key_wrong_environment"));
        assert!(!error.to_string().contains(&live));
        assert!(!error.to_string().contains(HEX));
        no_requests(&server).await;
    }

    #[tokio::test]
    async fn unset_environment_is_staging_for_the_check() {
        let server = MockServer::start().await;
        let client = keyed_client(&server, None, &key("branta_live_"));
        let error = client
            .post_payment(Payment::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.reason(), Some("api_key_wrong_environment"));
        no_requests(&server).await;

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let staging = keyed_client(&server, None, &key("branta_staging_"));
        staging
            .post_payment(Payment::default(), None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn per_call_environment_override_is_checked() {
        let server = MockServer::start().await;
        let client = keyed_client(
            &server,
            Some(BrantaEnvironment::Production),
            &key("branta_live_"),
        );
        let over = BrantaApiOptions::new(BrantaEnvironment::Localhost);
        let error = client
            .post_payment(Payment::default(), Some(&over))
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("issued for Production but the SDK is set to Localhost"));
        no_requests(&server).await;
    }

    #[tokio::test]
    async fn unprefixed_key_is_not_checked() {
        for environment in [
            BrantaEnvironment::Production,
            BrantaEnvironment::Staging,
            BrantaEnvironment::Localhost,
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(1)
                .mount(&server)
                .await;
            let client = keyed_client(&server, Some(environment), HEX);
            client.post_payment(Payment::default(), None).await.unwrap();
        }
    }

    #[tokio::test]
    async fn is_api_key_valid_is_false_without_a_request_on_mismatch() {
        let server = MockServer::start().await;
        let client = keyed_client(
            &server,
            Some(BrantaEnvironment::Production),
            &key("branta_staging_"),
        );
        assert!(!client.is_api_key_valid(None).await.unwrap());
        no_requests(&server).await;
    }

    #[tokio::test]
    async fn is_api_key_valid_requests_when_key_matches() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/api-keys/health-check"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let client = keyed_client(
            &server,
            Some(BrantaEnvironment::Production),
            &key("branta_live_"),
        );
        assert!(client.is_api_key_valid(None).await.unwrap());
    }

    #[tokio::test]
    async fn missing_key_is_still_unauthorized() {
        let server = MockServer::start().await;
        let client = client_for(&server);
        let error = client
            .post_payment(Payment::default(), None)
            .await
            .unwrap_err();
        assert!(matches!(error, BrantaError::Unauthorized));
        assert_eq!(error.reason(), None);
        no_requests(&server).await;
    }

    #[tokio::test]
    async fn get_payments_needs_no_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;
        let client = BrantaClient::new(BrantaApiOptions::new(BrantaEnvironment::Production))
            .with_base_url_override(server.uri());
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }

    fn slow_server_options() -> BrantaApiOptions {
        BrantaApiOptions {
            timeout: Some(Duration::from_millis(50)),
            api_key: Some("legacy".to_string()),
            ..options()
        }
    }

    async fn slow_server() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(Duration::from_millis(800)),
            )
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn timeout_option_makes_a_lookup_incomplete() {
        let server = slow_server().await;
        let client = BrantaClient::new(slow_server_options()).with_base_url_override(server.uri());
        let started = std::time::Instant::now();
        let result = client.get_payments("value", None).await;
        assert!(matches!(result, Err(BrantaError::Incomplete)));
        assert!(started.elapsed() < Duration::from_millis(700));
    }

    #[tokio::test]
    async fn timeout_option_makes_a_post_fail() {
        let server = slow_server().await;
        let client = BrantaClient::new(slow_server_options()).with_base_url_override(server.uri());
        let result = client.post_payment(Payment::default(), None).await;
        assert!(matches!(result, Err(BrantaError::Transport(_))));
    }

    #[tokio::test]
    async fn zero_timeout_uses_the_default() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(Duration::from_millis(150)),
            )
            .mount(&server)
            .await;
        let opts = BrantaApiOptions {
            timeout: Some(Duration::ZERO),
            ..options()
        };
        let client = BrantaClient::new(opts).with_base_url_override(server.uri());
        assert!(client.get_payments("value", None).await.unwrap().is_empty());
    }
}
