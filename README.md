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

### HMAC signing

Create a Secret in Guardrail and set it as `hmac_secret`. The service signs each `add_payment`. Keep it server-side. See [HMAC signing](https://developer.branta.pro/setup/receive/hmac-signing).

```rust
let mut options = BrantaApiOptions::new(BrantaEnvironment::Production);
options.api_key = Some("<api-key>".into());
options.hmac_secret = Some("<secret>".into());
let service = BrantaService::new(options);
```