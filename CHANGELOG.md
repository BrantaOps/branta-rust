# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [5.0.1] - 2026-12-25

### Fixed
- `verify_url` no longer carries a readable destination. Opening the link sends its path to Branta. A bolt11, Ark, silent payment, or Spark invoice now links its encrypted value instead of the readable one, including on `incomplete`. An `ethereum:`, `solana:`, `tron:`, or `ton:` URI that the SDK cannot bind used to put the whole URI in the link, including any `branta_secret` in it. A result with nothing safe to link, such as a raw on-chain address, now has an empty `verify_url`, so show no link for it.

## [5.0.0] - 2026-12-22

### Changed
- **Breaking:** `BrantaEnvironment::url()` hosts. Production is `https://api.branta.pro` and staging is `https://api.staging.branta.pro`. They were `https://guardrail.branta.pro` and `https://staging.guardrail.branta.pro`. Localhost is unchanged. An unset environment is still staging.
- **Breaking:** an API key issued for one environment is rejected in another, before any request. A key is `branta_live_…` (Production), `branta_staging_…` (Staging), or `branta_dev_…` (Localhost). If the prefix does not match the environment, `add_payment` returns `BrantaError::ApiKeyWrongEnvironment` (reason `api_key_wrong_environment`), and `is_api_key_valid` returns `Ok(false)`. The message never contains the key. A key with no prefix, issued before prefixes existed, is not checked. `verify` sends no key and is unchanged.
- **Breaking:** `BrantaApiOptions` and `BrantaError` gain a field and a variant. Code that builds `BrantaApiOptions` with a struct literal and no `..` rest, or that matches `BrantaError` exhaustively, needs an update.

### Added
- `BrantaError::ApiKeyWrongEnvironment { key_environment, environment }`, `BrantaError::reason()` (`Some("api_key_wrong_environment")` for it, otherwise `None`), and the constant `REASON_API_KEY_WRONG_ENVIRONMENT`.
- `BrantaApiOptions::timeout: Option<Duration>`, the wall-clock limit for each HTTP call. `None` or zero means 30 seconds (`DEFAULT_TIMEOUT`, and `BrantaApiOptions::effective_timeout()`). A lookup that times out is `Incomplete`. A post that times out returns `BrantaError::Transport`. It is read from the constructor options only.

### Removed
- `Payment.child_platform` and `PaymentBuilder::set_child_platform`. Use `brand` and `set_brand`. The SDK ignores `child_platform` in a response.

### Upgrading from 4.x
- Use a key that matches the environment, or change the environment. Match on `BrantaError::ApiKeyWrongEnvironment`, or call `error.reason()`, to tell this apart from other failures.
- Replace `set_child_platform(..)` with `set_brand(..)`, and `payment.child_platform` with `payment.brand`.
- Stop pinning the old `guardrail.branta.pro` hosts. Set `environment` and the SDK picks the host.
- Build options with `BrantaApiOptions::new(env)` or add `..Default::default()` to a struct literal.

## [4.8.0] - 2026-12-07

### Added
- `DestinationType::SparkInvoice` (`spark_invoice`) for Spark invoices, for sats or a Spark token such as USDB. It is a derived-key type like bolt11: `add_payment` encrypts it with the SHA-256 of the lowercased invoice, and `verify` looks it up from the invoice alone. The invoice is not decoded, so the asset and amount are not read.
- `verify` accepts a bare Spark invoice: one of `spark1`, `sparkrt1`, `sparkt1`, `sparks1`, or `sparkl1`, then only Bech32 characters, in any letter case, and more than 100 characters.
  - `unknown`, with no lookup: a Spark address (68 to 70 characters, an identity key with no signature), a `spark:` URI, or any string that is not a bare invoice.
  - `add_payment` returns `UnsupportedDestinationType` for a `spark_invoice` destination that is not an invoice.

## [4.7.0] - 2026-12-05

### Added
- `DestinationType::EthEthereum` (`eth_ethereum`) for native ETH on Ethereum mainnet. `add_payment` encrypts it with a random secret like every other secret-key type.
- `verify` accepts native ETH transfer URIs: `ethereum:<0x address>@1?value=<wei>&branta_id=<id>&branta_secret=<secret>`.
  - The URI selects only `eth_ethereum`. The recipient is the path, matched with case ignored, like a token recipient. `value`, `gas`, `gasLimit`, and `gasPrice` are not bound.
  - `unknown`, with no lookup: no chain id, any chain id other than exactly `@1` (including `@01`), a function or any other path segment (`/transfer`, `;key=value`), an ENS name or `pay-` form, a recipient that is not a lowercase `0x` plus 40 hex characters (`0X…` and percent-encoded forms are `unknown`), or an `address` query key in any letter case. A bare `0x…` address is still `unknown`.
- `verify` accepts `ton://transfer` jetton transfer URIs for USDT on TON (`usdt_ton`): `ton://transfer/<recipient>?jetton=<master>&branta_id=<id>&branta_secret=<secret>`.
  - The `jetton` master selects the type. The recipient is the bound value, matched as the exact string. Both are case-sensitive, so another form of the same wallet (`UQ…` for `EQ…`) is `tampered`. `amount`, `text`, `bin`, and `exp` are not bound.
  - `unknown`, with no lookup: no `jetton` (native Toncoin), an unlisted master, a host other than lowercase `transfer`, userinfo or a port before the path (`ton://x@transfer/…`, `ton://transfer:80/…`), a `..` or `.` segment, or a recipient that is not a 48-character base64url address.

## [4.6.0] - 2026-12-02

### Added
- `verify` accepts `tron:` transfer URIs for USDT on Tron (`usdt_tron`): `tron:<recipient>?token=<contract>&branta_id=<id>&branta_secret=<secret>`.
  - The `token` contract selects the type. The recipient is the bound value. Both are case-sensitive. `amount` is not bound.
  - `unknown`, with no lookup: no `token` (native TRX), an unlisted contract, or a recipient that is not a 34-character Tron address.

## [4.5.0] - 2026-12-01

### Added
- `verify` accepts Solana Pay transfer URIs for USDT and USDC on Solana (`usdt_solana`, `usdc_solana`): `solana:<recipient>?spl-token=<mint>&amount=<decimal>&branta_id=<id>&branta_secret=<secret>`.
  - The `spl-token` mint selects the type. The recipient is the bound value. Both are case-sensitive. `amount` is not bound.
  - `unknown`, with no lookup: no `spl-token` (native SOL), an unlisted mint, or a transaction-request URL.
- `PaymentBuilder::set_brand(name, logo_url, logo_light_url)` and `Payment.brand`. A brand is the payee a shared-key platform tags a payment with.

### Deprecated
- `PaymentBuilder::set_child_platform` and `Payment.child_platform`. Use `set_brand` and `brand`. The old names still work: `set_child_platform` calls `set_brand`, and a payload with only `child_platform` still parses into `brand`.

### Changed
- `POST /v2/payments` now sends `brand` and never `child_platform`.
- A GET response may carry `brand` or `child_platform` (`brand` wins). Both `Payment.brand` and the deprecated `Payment.child_platform` are filled. A logo-domain mismatch on it reports the field as `brand.logo_url` / `brand.logo_light_url`.
- `POST /v2/payments` now sends an `X-Branta-SDK` header (language and SDK version). GETs are unchanged.
- `hmac_secret` on `BrantaApiOptions` is no longer `#[deprecated]`. Platforms with Require HMAC on need it to sign `add_payment`. Only the per-client parent-platform flow is deprecated; a shared `api_key` with `set_child_platform` replaces it.

### Documentation
- README documents HMAC signing and links the developer docs.

## [4.4.0] - 2026-11-17

### Added
- `DestinationType::UsdtBase`, `UsdcBase`, `UsdtArbitrum`, and `UsdcArbitrum`. `add_payment` encrypts them with a random secret.
- `verify` accepts an ERC-681 token transfer, `ethereum:<contract>@<chainId>/transfer?address=<deposit>`, with `branta_id` / `branta_secret`, for USDT and USDC on Ethereum, Polygon, BNB Smart Chain, Base, and Arbitrum. The chain id and token contract select exactly one destination type. `uint256` is not bound. The contract matches case-insensitively and the deposit compares case-insensitively.
- Live staging coverage for all ten EVM rails, plus the fifteen ERC-681 example QR codes from the developer docs.

### Changed
- **Breaking:** `pol:`, `eth:`, `bsc:`, `tron:`, `ton:`, and `sol:` URIs no longer verify. They are `unknown` and do not GET. Use the ERC-681 form for EVM stablecoins. `add_payment` still encrypts `usdt_tron`, `usdt_ton`, `usdt_solana`, and `usdc_solana`, but they have no verify URI yet.
- A scan binds only the destination type named by its chain id and contract. It no longer binds any sibling in a family. A USDC scan against a USDT-only payment is `unknown`.
- `ethereum://` authority forms, `/approve`, `/transferFrom`, path parameters, ENS names, a missing chain id, hex or signed chain ids, and a missing or malformed `address` are untyped and `unknown`. A chain id of more than 15 digits is rejected.

### Fixed
- A `#fragment` after the query is no longer read into the last query parameter or the last destination value. `bitcoin:…?branta_id=…&branta_secret=…#frag` used to read the secret as `…#frag`, fail to decrypt, and return `unknown`. An Ark or silent-payment value followed by `#frag` was read with the fragment attached, so its derived key did not match. Both now read the clean value.
- A `?` after a `#` belongs to the fragment, not the query, for `bitcoin:` and `ethereum:` URIs alike.

## [4.3.0] - 2026-11-12

### Added
- Multi-rail stablecoin destination types `UsdtEthereum`, `UsdcEthereum`, `UsdtBsc`, `UsdcBsc`, `UsdtTron`, `UsdtTon`, `UsdtSolana`, `UsdcSolana`. `add_payment` encrypts them with a random secret. `verify` parses `eth:`, `bsc:`, `tron:`, `ton:`, and `sol:` URIs with `branta_id` / `branta_secret`, match-if-any within the scheme's family. A bare address is `unknown`. Token is on `matched_destinations[].r#type`, not the URI scheme.
- Gated `staging_secret_key_round_trip` live coverage for every secret-key rail.
- `tests/public_api_test.rs` locks the consumer surface.

### Changed
- **Breaking for 4.2.0 callers:** rail-family lists / `SECRET_KEY_URI_FAMILIES` / `is_secret_key_address_type` / `is_polygon_evm_destination_type` are crate-private.
- Malformed GET JSON / bad payment rows map to `incomplete` (not a thrown decode error). Non-array 200 bodies decode as an empty list.
- Default HTTP client uses a 30s timeout so hung networks become `incomplete` on verify.
- `hmac_secret` on `BrantaApiOptions` is deprecated; prefer a shared `api_key` with `PaymentBuilder::set_child_platform`.

### Notes
- `usdc_ton` is deferred until a platform names a concrete TON USDC jetton.

## [4.2.0] - 2026-11-10

### Added
- `DestinationType::UsdtPolygon` for Polygon USDT. `add_payment` encrypts the recipient with a random secret (same pattern as bitcoin). `verify` parses `pol:` URIs with `branta_id` / `branta_secret`; other query params (`value`, `currency`, `user`) are ignored for binding. A bare `0x` address is `unknown`. EVM address compare is case-insensitive.
- `DestinationType::UsdcPolygon` for Polygon USDC. Same secret-key encrypt / `pol:` verify path as `usdt_polygon`. Token is the destination type on the payment; `pol:` remains the Polygon EVM scheme for both.
- `POLYGON_EVM_DESTINATION_TYPES`, `is_polygon_evm_destination_type`, and `is_secret_key_address_type`.
- `VerifyResult.matched_destinations` on `match` — decrypted rails that bound the scan (token for `pol:` is on `type`).

### Changed
- `verify` of a `pol:` URI binds any Polygon EVM family member whose decrypted address matches (match-if-any).
- `pol:` parsing does not stamp a token `DestinationType` on the QR address. The scheme maps to the Polygon EVM family for verify; the token still comes from the matched payment destination.
- `verify` swap-checks only the secret-key rail family that matches the QR scheme, so a payment with both bitcoin and `usdt_polygon` no longer returns `tampered` for a valid single-rail QR.

## [4.0.0] - 2026-11-02

### Changed
- **Breaking:** `verify` replaces `get_payments` and `get_payments_by_qr_code`. It returns `match`, `unknown`, `tampered`, or `incomplete`. A match includes payments and a verify URL. The other statuses include only the verify URL. A swapped address is `tampered`. A 404 is `unknown`. A 5xx, a 429, or no network is `incomplete`.
- **Breaking:** `DestinationType` is `bitcoin_address`, `bolt11`, `ark_address`, and `silent_payment`. `bolt12`, LNURL, lightning addresses, and tether are not destination types. A BIP21 extra this SDK cannot encrypt makes `verify` return `unknown`.
- **Breaking:** `PrivacyMode`, `BrantaClientOptions`, `BrantaServerBaseUrl`, `PaymentsResult`, and `PaymentBuilder::set_zk` are removed. Configure `BrantaApiOptions` with `environment`, `api_key`, and `hmac_secret`. A missing environment uses staging.
- **Breaking:** `add_payment` encrypts a copy of every destination and leaves the caller's `Payment` plaintext. Bitcoin addresses use a caller-supplied UUID secret. bolt11, Ark, and silent payments use a key derived from the normalized value. Description is stored inside encrypted metadata. An unset TTL is omitted so Guardrail applies the 7-day default.
- The public crate root exports `BrantaService`, `PaymentBuilder`, `BrantaApiOptions`, `BrantaEnvironment`, `DestinationType`, `VerifyStatus`, `VerifyResult`, and `AddPaymentResult`.

## [3.2.4] - 2026-10-29

### Security
- `get_payments_by_qr_code` now requires every payment instruction in a QR code to match a decrypted destination before returning a payment. A swapped address with a rewritten `branta_secret`, an added `lightning`/`ark`/`sp` leg, or a conflicting `bc=`/`tb=` no longer comes back as verified. Conflicting on-chain addresses (path, `bc=`, `tb=`) return `Err(BrantaError::Tampered)`. `bolt12`, `lno=`, `pay=`, and LNURL instructions cannot be bound and return no payments without a lookup. `QrParser` gains `has_unverifiable_instruction` and now parses `bc`, `tb`, `sp`, and `lno` params (ported from `branta-js` #78).

## [3.2.3] - 2026-10-28

### Added
- Recognize signet and regtest Ark addresses (`tark1`) as `ark_address`, alongside mainnet `ark1`. Strict-mode hash-ZK lookup and registration treat them the same way as `ark1`.

## [3.2.2] - 2026-09-30

### Changed
- **Breaking:** `BrantaError::LogoUrlDomainMismatch` changed from a unit variant to `LogoUrlDomainMismatch(String)`, carrying the name of the field that failed the origin check (e.g. `platform_logo_url`, `parent_platform.logo_url`). Code matching `BrantaError::LogoUrlDomainMismatch` must change to `BrantaError::LogoUrlDomainMismatch(_)` (or bind the field name). Released as a patch version alongside the rest of the sextet; despite being source-breaking for exhaustive matches, treat this as a breaking change when upgrading.

### Fixed
- Fixed a same-origin validation gap: if the first payment in a `get_payments` response had no `platform_logo_url`, validation silently stopped checking every later payment's logo URLs entirely. `BrantaClient::verify_logo_urls` now runs independently per payment, and now also checks `platform_logo_light_url` and `parent_platform`/`child_platform`'s `logo_url`/`logo_light_url` against the configured base URL's origin, not just `platform_logo_url`.

## [3.2.1] - 2026-08-29

### Fixed
- `get_payments_by_qr_code` now verifies that the plaintext Bitcoin address parsed from a scanned QR code matches the address decrypted via `branta_id`/`branta_secret`, returning `Err(BrantaError::Tampered)` on mismatch. Closes a gap where an attacker could swap the visible address in a `bitcoin:` URI while leaving a legitimate, verified `branta_id`/`branta_secret` pair untouched (ported from `branta-js` 3.2.1). This is the one deliberate exception to `decrypt_destinations`'s otherwise-total swallow-all-decrypt-errors rule.

## [3.2.0] - 2026-07-25

### Added
- Initial release of the Branta Rust SDK.
- Feature-parity port of `branta-dotnet` 3.2.0 (and `branta-js`, `branta-dart`, `branta-python`, `branta-kotlin`).
- `BrantaService` with `get_payments`, `get_payments_by_qr_code`, `add_payment`, and `is_api_key_valid`.
- `PaymentBuilder` fluent builder with ZK support, metadata encryption, and child platform tagging.
- `QrParser` handles `bitcoin:`/`lightning:` URIs and plain-text values, with full query-string decoding.
- AES-256-GCM encryption with deterministic and random nonce modes.
- Zero-knowledge (ZK) destination support for Bitcoin addresses, BOLT-11, Ark, and silent payments.
- Metadata DEK-envelope encryption.
- `PrivacyMode::Strict` (default) and `PrivacyMode::Loose` enforcement.
- HMAC-SHA256 request signing support for parent platform flows.
- Full unit test coverage via mocked client/AES/secret-generator dependencies (`mockall`, `wiremock`).
- Integration tests against staging and production, reusing the same example QR-code fixtures as `branta-python`.
