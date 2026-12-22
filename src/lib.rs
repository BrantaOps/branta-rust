//! Rust SDK for Branta.
//!
//! Use [`BrantaService::verify`] on send and [`BrantaService::add_payment`] on receive.
//! Status handling and parent platforms are in the [developer docs](https://developer.branta.pro).

mod enums;
mod error;
mod extensions;
mod models;
mod options;
mod v2;

pub use enums::{BrantaEnvironment, DestinationType, VerifyStatus};
pub use error::{BrantaError, REASON_API_KEY_WRONG_ENVIRONMENT};
pub use models::{AddPaymentResult, Destination, Payment, Platform, VerifyResult};
pub use options::{BrantaApiOptions, DEFAULT_TIMEOUT};
pub use v2::{BrantaService, PaymentBuilder};
