# Branta Rust SDK

Rust SDK published on crates.io as `branta`. Consumers (wallets, platforms, parent platforms) call `BrantaService` to look up or post payments to Branta. `README.md` is the install, constructor, samples, and crypto guide.

## Behavior contract

What `verify` returns and how native ETH, ERC-681, Solana Pay, `tron:`, and `ton://transfer` URIs and Spark invoices are parsed: [Status rules](https://developer.branta.pro/setup/send/status-rules). Which rails encrypt with what key: [Encryption](https://developer.branta.pro/setup/receive/encryption). Send handling is on [Send](https://developer.branta.pro/setup/send), and the type list on [Destination types](https://developer.branta.pro/destination-types). Do not restate them here. Change the docs first, then the SDK.

Invariants that break silently. Check them before you change `verify` or `addPayment`:

- A raw on-chain address (including `tb1` / `bcrt1` / bare `0x`) is `unknown` and does not GET.
- A swapped address is `tampered`. `unknown`, `tampered`, and `incomplete` are returned, never thrown.
- The token is `matchedDestinations[].type`, never the URI scheme.
- A logo-domain mismatch throws. Every other lookup failure is a status.
- `addPayment` encrypts a copy and leaves the caller's `Payment` unchanged.
- The payment POST sends `X-Branta-SDK: <language>/<version>`. A GET never does. [SDK header](https://developer.branta.pro/tech/api/receive#sdk-header)
- `tests/fixtures/native-eth-uris.json` is the native ETH URI vector list shared by every Branta SDK. Change a vector in all of them together.
- `tests/fixtures/spark-invoices.json` is the Spark invoice list shared by every Branta SDK: parse vectors (what is and is not an invoice) and the derived-key vector (secret and ciphertext). Change a vector in all of them together.
- `tests/fixtures/brand-lookups.json` is the shared-key brand lookup list shared by every Branta SDK: the raw GET body and what `verify` must expose. Change a case in all of them together.
- Keep parity with every 5.x Branta SDK. A public method added or changed here is mirrored in each of them.

## Rust specifics

- The contract's names are snake_case here: `add_payment`, `matched_destinations[].r#type`, `verify_url`. "Throws" means the call returns a `BrantaError`. `BrantaError::LogoUrlDomainMismatch(field)` is returned, and `verify` does not map it to a status.
- `add_payment` returns `UnsupportedDestinationType` for a type it cannot encrypt.
- `Destination.id` is sent as `zk_id`. Wire `zk` is always `true`. An unset TTL (`0`) is omitted.
- `verify` parses first. Multi-value payloads go through `QrParser` whether they came from a scan or a paste.
- `DestinationType` is only what `add_payment` accepts. There is no `usdc_ton`. It waits on a named TON USDC jetton master.
- `BrantaApiOptions` is the constructor argument and the per-call override. A missing environment uses staging. `hmac_secret` signs `POST /v2/payments` for platforms with Require HMAC on and is not deprecated. For parent platforms, a shared `api_key` plus `set_brand` replaces the deprecated per-client HMAC flow.
- `set_brand` is the method and the wire field is `brand` (`{name, logo_url, logo_light_url}`). `set_child_platform`, `Payment.child_platform`, and `effective_brand` were removed in 5.0. Only `brand` is read and sent. Parsing ignores `child_platform`.
- Hosts: production `https://api.branta.pro`, staging `https://api.staging.branta.pro`, localhost `http://localhost:3000`. An unset environment is staging.
- A prefixed key (`branta_live_` Production, `branta_staging_` Staging, `branta_dev_` Localhost) that does not match the environment makes `add_payment` return `BrantaError::ApiKeyWrongEnvironment` (`reason()` is `api_key_wrong_environment`), and `is_api_key_valid` return `Ok(false)`, before any request. Unprefixed keys are not checked. The message never contains the key. `verify` uses no key.
- Crypto output must match every sibling SDK byte for byte. The test vector is on the Encryption page. See `src/v2/encryption.rs`.
- Default HTTP timeout is 30s. `BrantaApiOptions::timeout` sets it from the constructor options (`None` or zero means 30s). A lookup that times out is `Incomplete`. A post that times out is `BrantaError::Transport`. No retry logic.
- Do not reintroduce `PrivacyMode`, `BrantaClientOptions`, `BrantaServerBaseUrl`, or `set_zk`.

## Crate layout

- `src/lib.rs` — public exports: `BrantaService`, `PaymentBuilder`, `BrantaApiOptions`, `BrantaEnvironment`, `DestinationType`, `VerifyStatus`, `VerifyResult`, `AddPaymentResult`, `Payment`, `Destination`, `Platform`, `BrantaError`.
- `src/v2/` is private. `service.rs` orchestrates encrypt/decrypt. `client.rs` is the raw HTTP layer. Do not export `BrantaClient`, `QrParser`, AES types, `GuidSecretGenerator`, or the rail tables and helpers (`EVM_TOKEN_RAILS`, `evm_token_type`, `SOLANA_TOKEN_RAILS`, `solana_token_type`, `is_solana_type`, `TRON_TOKEN_RAILS`, `tron_token_type`, `is_tron_type`, `TON_TOKEN_RAILS`, `ton_token_type`, `is_ton_type`, `is_secret_key_address_type`).
- `examples/branta_example.rs` — runnable demo.
- `tests/integration_test.rs` — live staging and production lookups, skipped unless `BRANTA_RUN_INTEGRATION=1`. Write tests (multi-rail round-trips / combos) also need `BRANTA_API_KEY`.
- `tests/public_api_test.rs` — locks the consumer surface.

## Build / test / release

- Build: `cargo build`
- Test: `cargo test`
- Live integration tests: `BRANTA_RUN_INTEGRATION=1 cargo test --test integration_test`
- Live staging write tests: `BRANTA_RUN_INTEGRATION=1 BRANTA_API_KEY=… cargo test --test integration_test staging_`. This runs `staging_bitcoin_round_trip`, `staging_evm_round_trip`, `staging_solana_round_trip`, `staging_tron_round_trip`, `staging_ton_round_trip`, `staging_eth_round_trip`, `staging_spark_round_trip`, and `staging_live_combos`, plus the read-only `staging_example_qr_codes` and `staging_spark_invoice`.
- Lint: `cargo clippy --all-targets -- -D warnings`
- Format: `cargo fmt --check`
- Release: bump `version` in `Cargo.toml`, add a `CHANGELOG.md` entry, `cargo publish`, then tag the release commit `vX.Y.Z` and push the tag. Do not publish until asked.

## Conventions

- `BrantaService::new` for production. `BrantaService::new_with_token` attaches `BRANTA_INTEGRATION_METRICS_TOKEN` for live tests. `with_deps` injects the HTTP client, AES, and secret generator.
- `QrParser::new` is infallible. Unrecognized input is an untyped destination.
