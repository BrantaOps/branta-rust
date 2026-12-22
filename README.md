# Branta Rust SDK

Rust SDK for [Branta](https://developer.branta.pro).

Status handling and parent platforms are in the [developer docs](https://developer.branta.pro).

## Install

```bash
cargo add branta
```

## Send

```rust
use branta::{BrantaApiOptions, BrantaEnvironment, BrantaService};

let service = BrantaService::new(
    BrantaApiOptions::new(BrantaEnvironment::Production),
);

let result = service.verify(input, None).await?; // scanned QR or pasted text

match result.status {
    branta::VerifyStatus::Match => {
        // verified: result.payments, result.matched_destinations, result.verify_url
    }
    branta::VerifyStatus::Unknown => {}
    branta::VerifyStatus::Tampered => {}
    branta::VerifyStatus::Incomplete => {}
}
```

What to show for each status: [Send](https://developer.branta.pro/setup/send). What produces each status: [Status rules](https://developer.branta.pro/setup/send/status-rules).

## Receive

```rust
use branta::{
    BrantaApiOptions, BrantaEnvironment, BrantaService, DestinationType, PaymentBuilder,
};

let mut options = BrantaApiOptions::new(BrantaEnvironment::Production);
options.api_key = Some("<api-key>".into());
let service = BrantaService::new(options);

let payment = PaymentBuilder::new()
    .set_description("Invoice #12345")
    .add_destination("bc1q…", Some(DestinationType::BitcoinAddress))
    .set_ttl(600) // seconds
    .build();

let added = service.add_payment(&payment, None).await?;
// Store added.secret with the invoice. Put branta_id and branta_secret on the QR.
// Link the sender to added.verify_url.
```

`add_payment` accepts the types on [Destination types](https://developer.branta.pro/destination-types).

### Brand

A platform that signs with a shared `api_key` can tag a payment with the brand (payee) it is for: a name plus optional logo source URLs. The SDK sends it as `brand`.

```rust
let payment = PaymentBuilder::new()
    .set_brand("Acme Coffee", Some("https://…/logo.png".into()), None)
    .add_destination("bc1q…", Some(DestinationType::BitcoinAddress))
    .build();
```

### API key and environment

A key starts with the environment that issued it: `branta_live_` (Production), `branta_staging_` (Staging), `branta_dev_` (Localhost). If it does not match `environment`, `add_payment` returns an error before sending anything, and `is_api_key_valid` returns `Ok(false)`.

```rust
match service.add_payment(&payment, None).await {
    Err(error) if error.reason() == Some("api_key_wrong_environment") => {
        // "This API key was issued for Production but the SDK is set to Staging. ..."
    }
    other => { /* … */ }
}
```

A key with no prefix is not checked. An unset `environment` is staging.

### Timeout

Each HTTP call times out after 30 seconds. Set another limit on the constructor options:

```rust
let mut options = BrantaApiOptions::new(BrantaEnvironment::Production);
options.timeout = Some(std::time::Duration::from_secs(10));
let service = BrantaService::new(options);
```

A lookup that times out is `Incomplete`. A post that times out returns `BrantaError::Transport`.

### Upgrading from 4.x

- Use a key that matches the environment.
- Replace `set_child_platform` with `set_brand`, and `payment.child_platform` with `payment.brand`.
- Hosts are now `api.branta.pro` and `api.staging.branta.pro`. Set `environment` and do not hard-code a host.

### HMAC signing

Create a Secret in Guardrail and set it as `hmac_secret`. The service signs each `add_payment`. Keep it server-side. See [HMAC signing](https://developer.branta.pro/setup/receive/hmac-signing).

```rust
let mut options = BrantaApiOptions::new(BrantaEnvironment::Production);
options.api_key = Some("<api-key>".into());
options.hmac_secret = Some("<secret>".into());
let service = BrantaService::new(options);
```