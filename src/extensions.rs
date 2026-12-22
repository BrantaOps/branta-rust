//! Derived-key detection, the normalized hash, and verify-URL fragments.

use indexmap::IndexMap;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

use crate::enums::{BrantaEnvironment, DestinationType};

/// encodeURIComponent's safe set: ALPHA / DIGIT / "-" / "_" / "." / "!" / "~" / "*" / "'" / "(" / ")".
const FRAGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

// Keys are issued as <prefix><64 hex>. The prefix names the environment that issued the key. Keys
// issued before prefixes existed have none, and are not checked.
const API_KEY_PREFIXES: [(&str, BrantaEnvironment); 3] = [
    ("branta_live_", BrantaEnvironment::Production),
    ("branta_staging_", BrantaEnvironment::Staging),
    ("branta_dev_", BrantaEnvironment::Localhost),
];

/// The environment a key was issued for, or `None` for a key with no recognized prefix.
pub(crate) fn api_key_environment(api_key: &str) -> Option<BrantaEnvironment> {
    API_KEY_PREFIXES
        .iter()
        .find(|(prefix, _)| api_key.starts_with(prefix))
        .map(|(_, environment)| *environment)
}

pub(crate) fn is_bolt11(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("lnbc") || lower.starts_with("lntb") || lower.starts_with("lnbcrt")
}

pub(crate) fn is_ark(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("ark1") || lower.starts_with("tark1")
}

pub(crate) fn is_silent_payment(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("sp1") || lower.starts_with("tsp1")
}

// One of the five Spark network prefixes, then only Bech32 characters. Letter case is ignored.
// Checksum and signature are the wallet's job, so they are not checked here.
const SPARK_INVOICE_MIN_LENGTH: usize = 101;
const SPARK_BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// A signed Spark invoice (sats or a Spark token). A Spark address, which is only an identity key, is not one.
pub(crate) fn is_spark_invoice(value: &str) -> bool {
    if value.len() < SPARK_INVOICE_MIN_LENGTH {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    let rest = ["sparkrt1", "sparkt1", "sparks1", "sparkl1", "spark1"]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix));
    match rest {
        Some(rest) if !rest.is_empty() => rest.bytes().all(|byte| SPARK_BECH32.contains(&byte)),
        _ => false,
    }
}

/// bolt11, Ark, silent payment, or Spark invoice. Other BIP21 extras are `None`. They are not destination types.
pub(crate) fn derived_key_type(value: &str) -> Option<DestinationType> {
    if is_bolt11(value) {
        Some(DestinationType::Bolt11)
    } else if is_ark(value) {
        Some(DestinationType::ArkAddress)
    } else if is_silent_payment(value) {
        Some(DestinationType::SilentPayment)
    } else if is_spark_invoice(value) {
        Some(DestinationType::SparkInvoice)
    } else {
        None
    }
}

/// SHA-256 of the lowercased value as 64-char uppercase hex.
///
/// This is the AES secret for a derived-key destination.
pub(crate) fn to_normalized_hash(value: &str) -> String {
    let digest = Sha256::digest(value.to_lowercase().as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// `#k-{id}={key}&...` in insertion order. Names and values are percent-encoded.
/// An empty map returns `""`.
pub(crate) fn to_url_fragment(keys: &IndexMap<String, String>) -> String {
    if keys.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = keys
        .iter()
        .map(|(key, value)| {
            format!(
                "k-{}={}",
                utf8_percent_encode(key, FRAGMENT),
                utf8_percent_encode(value, FRAGMENT)
            )
        })
        .collect();
    format!("#{}", parts.join("&"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_key_type_covers_bolt11_ark_silent_payment_and_spark_invoice() {
        assert_eq!(derived_key_type("lnbc1..."), Some(DestinationType::Bolt11));
        assert_eq!(
            derived_key_type("ark1..."),
            Some(DestinationType::ArkAddress)
        );
        assert_eq!(
            derived_key_type("tark1..."),
            Some(DestinationType::ArkAddress)
        );
        assert_eq!(
            derived_key_type("sp1..."),
            Some(DestinationType::SilentPayment)
        );
        let invoice = format!("spark1{}", "q".repeat(120));
        assert_eq!(
            derived_key_type(&invoice),
            Some(DestinationType::SparkInvoice)
        );
        assert_eq!(
            derived_key_type(&invoice.to_ascii_uppercase()),
            Some(DestinationType::SparkInvoice)
        );
        for value in [
            "lno1...",
            "LNURL1...",
            "user@example.com",
            "0x00000000000000000000000000000000000000",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "spark1pgssyuuuhnrrdjswal5c3s3rafw9w3y5dd4cjy3duxlf7hjzkp0rqx6dj6mrhu",
        ] {
            assert_eq!(derived_key_type(value), None, "{value}");
        }
    }

    #[test]
    fn is_spark_invoice_accepts_all_five_network_prefixes() {
        for prefix in ["spark1", "sparkrt1", "sparkt1", "sparks1", "sparkl1"] {
            assert!(is_spark_invoice(&format!("{prefix}{}", "q".repeat(120))));
        }
    }

    #[test]
    fn is_spark_invoice_needs_more_than_100_characters() {
        assert!(!is_spark_invoice(&format!("spark1{}", "q".repeat(94))));
        assert!(is_spark_invoice(&format!("spark1{}", "q".repeat(95))));
    }

    #[test]
    fn is_spark_invoice_rejects_characters_outside_bech32_and_unlisted_prefixes() {
        assert!(!is_spark_invoice(&format!("spark1{}b", "q".repeat(120))));
        assert!(!is_spark_invoice(&format!("sparkx1{}", "q".repeat(120))));
        assert!(!is_spark_invoice(&format!("spark{}", "q".repeat(120))));
        assert!(!is_spark_invoice(""));
    }

    #[test]
    fn to_normalized_hash_is_uppercase_hex_of_lowercased_value() {
        assert_eq!(
            to_normalized_hash("test"),
            "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08"
        );
        assert_eq!(to_normalized_hash("TEST"), to_normalized_hash("test"));
    }

    /// Fixed vectors, asserted by every Branta SDK.
    #[test]
    fn to_normalized_hash_fixed_vector_matches_every_sdk() {
        assert_eq!(
            to_normalized_hash("TEST"),
            "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08"
        );
        assert_eq!(
            to_normalized_hash("LNBC10U1PTestInvoice"),
            "261D7974DC0541402A222AC17973D3FF412878C1C179FCD4D866094D610B4496"
        );
    }

    #[test]
    fn fragment_encodes_reserved_characters_and_empty_is_blank() {
        let keys = IndexMap::new();
        assert_eq!(to_url_fragment(&keys), "");
        let mut keys = IndexMap::new();
        keys.insert("k a".into(), "x&y".into());
        assert_eq!(to_url_fragment(&keys), "#k-k%20a=x%26y");
    }
}
