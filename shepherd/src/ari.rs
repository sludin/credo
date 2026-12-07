//! ACME Renewal Information (RFC 9773) support: computing a certificate's
//! `certID`, fetching its suggested renewal window, and deciding when a
//! managed cert should actually be renewed.
//!
//! <https://datatracker.ietf.org/doc/html/rfc9773>

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::types::AriWindow;

/// Computes the ACME Renewal Information (RFC 9773) `certID` for a leaf certificate:
/// `base64url(AKI keyIdentifier) + "." + base64url(serial number)`.
///
/// <https://datatracker.ietf.org/doc/html/rfc9773#section-4.1>
pub fn compute_cert_id(leaf_der: &[u8]) -> Result<String> {
    let (_, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| anyhow!("failed to parse leaf certificate: {e}"))?;

    let aki = cert
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => Some(aki),
            _ => None,
        })
        .context("leaf certificate has no Authority Key Identifier extension")?;

    let key_id = aki
        .key_identifier
        .as_ref()
        .context("Authority Key Identifier extension has no keyIdentifier field")?;

    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(key_id.0),
        URL_SAFE_NO_PAD.encode(cert.raw_serial()),
    ))
}

/// How long a fetched ARI window is trusted before it is fetched again. RFC 9773 says to
/// honor the server's `Retry-After`, which instant-acme does not expose, so use a fixed
/// interval that is well under the typical 6-hour guidance of public CAs.
pub const ARI_REFRESH_INTERVAL: Duration = Duration::hours(6);

/// Whether the cached window is old enough to ask the CA again.
pub fn ari_needs_refresh(window: Option<&AriWindow>, now: DateTime<Utc>) -> bool {
    match window {
        None => true,
        Some(w) => now - w.fetched_at >= ARI_REFRESH_INTERVAL,
    }
}

/// Fetches the suggested renewal window for `leaf_der` from the CA behind `account`.
/// `Ok(None)` means the CA does not advertise ARI or has no information for this cert.
pub async fn fetch_ari_window(
    account: &instant_acme::Account,
    leaf_der: &[u8],
) -> Result<Option<AriWindow>> {
    if !account.supports_ari() {
        return Ok(None);
    }
    let cert_id = compute_cert_id(leaf_der)?;
    let Some(info) = account.renewal_info(&cert_id).await.context("fetching ARI")? else {
        return Ok(None);
    };
    Ok(Some(window_from_info(&info, Utc::now())?))
}

fn window_from_info(info: &instant_acme::RenewalInfo, fetched_at: DateTime<Utc>) -> Result<AriWindow> {
    let parse = |label: &str, v: &str| -> Result<DateTime<Utc>> {
        Ok(DateTime::parse_from_rfc3339(v)
            .with_context(|| format!("ARI suggestedWindow.{label} is not RFC 3339: {v:?}"))?
            .with_timezone(&Utc))
    };
    let start = parse("start", &info.suggested_window.start)?;
    let end = parse("end", &info.suggested_window.end)?;
    anyhow::ensure!(end >= start, "ARI suggestedWindow ends before it starts");
    Ok(AriWindow {
        start,
        end,
        explanation_url: info.explanation_url.clone(),
        fetched_at,
    })
}

/// Why a certificate should be renewed now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalReason {
    /// The CA's ARI window has opened.
    AriWindow,
    /// The remaining fraction of the cert's lifetime fell to the configured percentage.
    PercentRemaining,
    /// Fewer than `renew_before_days` days remain.
    DaysThreshold,
}

impl RenewalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AriWindow => "ARI window open",
            Self::PercentRemaining => "percent-remaining threshold reached",
            Self::DaysThreshold => "expiry threshold reached",
        }
    }
}

/// Renewal settings for one cert, already resolved across assignment, CA and global config.
#[derive(Debug, Clone, Copy)]
pub struct RenewalPolicy {
    /// `renew_before_days` fallback, always present.
    pub renew_before_days: f64,
    /// Renew once this fraction (0..1) of the lifetime remains. Used when there is no ARI.
    pub renew_at_percent_remaining: Option<f64>,
}

/// Picks the instant inside the window at which to renew. RFC 9773 asks clients to choose
/// a point in the window rather than always its start, so that many certs on one CA do
/// not all renew at once. The point is derived from the cert name, so it is stable across
/// sweeps (a random draw each time would make renewal fire at the first lucky draw).
pub fn ari_renew_at(window: &AriWindow, cert_name: &str) -> DateTime<Utc> {
    let digest = Sha256::digest(cert_name.as_bytes());
    let n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    let fraction = n as f64 / u64::MAX as f64;
    let span_ms = (window.end - window.start).num_milliseconds().max(0);
    window.start + Duration::milliseconds((span_ms as f64 * fraction) as i64)
}

/// The ARI renewal instant for a cert, or `None` when the window cannot be used. A window
/// that opens after the cert has already expired is nonsense; ignoring it keeps an expiring
/// cert from being left in service. This is the single place that rule lives: the renewal
/// decision and the cert store listing (what the dashboard shows) both call it.
pub fn usable_ari_renew_at(
    window: &AriWindow,
    cert_name: &str,
    valid_to: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    (window.start < valid_to).then(|| ari_renew_at(window, cert_name))
}

/// Decides whether to renew. Precedence: a plausible ARI window wins; otherwise the
/// percent-remaining setting; otherwise the days threshold.
///
/// `None` means "not yet".
pub fn renewal_reason(
    now: DateTime<Utc>,
    cert_name: &str,
    valid_from: Option<DateTime<Utc>>,
    valid_to: DateTime<Utc>,
    ari: Option<&AriWindow>,
    policy: RenewalPolicy,
) -> Option<RenewalReason> {
    if let Some(at) = ari.and_then(|w| usable_ari_renew_at(w, cert_name, valid_to)) {
        return (now >= at).then_some(RenewalReason::AriWindow);
    }

    if let (Some(pct), Some(from)) = (policy.renew_at_percent_remaining, valid_from) {
        let lifetime = (valid_to - from).num_seconds();
        if lifetime > 0 {
            let remaining = (valid_to - now).num_seconds() as f64 / lifetime as f64;
            return (remaining <= pct).then_some(RenewalReason::PercentRemaining);
        }
    }

    let days_left = (valid_to - now).num_days();
    (days_left <= policy.renew_before_days as i64).then_some(RenewalReason::DaysThreshold)
}

/// Resolves the percent-remaining setting. Precedence: the assignment's percent, then its
/// explicit `renew_before_days` (which switches percent off), then the CA's percent.
pub fn resolve_percent_remaining(
    assignment_percent: Option<f64>,
    assignment_has_days: bool,
    ca_percent: Option<f64>,
) -> Option<f64> {
    let valid = |p: f64| (p > 0.0 && p < 1.0).then_some(p);
    if let Some(p) = assignment_percent.and_then(valid) {
        return Some(p);
    }
    if assignment_has_days {
        return None;
    }
    ca_percent.and_then(valid)
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
        KeyIdMethod, SerialNumber,
    };

    fn make_dn(cn: &str) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    }

    fn issue_leaf(aki_bytes: Vec<u8>, serial_bytes: &[u8]) -> Vec<u8> {
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = make_dn("Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(aki_bytes);
        let ca = Certificate::from_params(ca_params).expect("generating CA");

        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = make_dn("leaf.example.com");
        leaf_params.serial_number = Some(SerialNumber::from_slice(serial_bytes));
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = Certificate::from_params(leaf_params).expect("generating leaf");

        leaf.serialize_der_with_signer(&ca).expect("signing leaf")
    }

    #[test]
    fn compute_cert_id_encodes_aki_and_serial_as_base64url() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

        let aki_bytes = vec![0xAAu8; 20];
        let serial_bytes = [0x01u8, 0x02, 0x03, 0x04, 0x05];
        let leaf_der = issue_leaf(aki_bytes.clone(), &serial_bytes);

        let cert_id = super::compute_cert_id(&leaf_der).expect("compute_cert_id should succeed");

        let expected = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&aki_bytes),
            URL_SAFE_NO_PAD.encode(serial_bytes),
        );
        assert_eq!(cert_id, expected);
    }

    #[test]
    fn compute_cert_id_fails_without_authority_key_identifier() {
        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = make_dn("no-aki.example.com");
        let leaf = Certificate::from_params(leaf_params).expect("generating leaf");
        let leaf_der = leaf.serialize_der().expect("self-signing leaf");

        assert!(super::compute_cert_id(&leaf_der).is_err());
    }

    // --- renewal decision -------------------------------------------------

    use super::*;
    use chrono::TimeZone;

    fn t(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, day, 0, 0, 0).unwrap()
    }

    fn window(start: u32, end: u32, fetched: u32) -> AriWindow {
        AriWindow { start: t(start), end: t(end), explanation_url: None, fetched_at: t(fetched) }
    }

    const DAYS30: RenewalPolicy =
        RenewalPolicy { renew_before_days: 30.0, renew_at_percent_remaining: None };

    #[test]
    fn ari_window_beats_days_threshold_in_both_directions() {
        // Cert valid Nov 1 → Dec 30.
        let (from, to) = (Some(t(1)), Utc.with_ymd_and_hms(2026, 12, 30, 0, 0, 0).unwrap());
        // Window opens in late December: not yet. (25 days left is inside the 30-day days
        // threshold, which would have renewed; ARI says wait.)
        let late = AriWindow {
            start: Utc.with_ymd_and_hms(2026, 12, 20, 0, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 12, 22, 0, 0, 0).unwrap(),
            explanation_url: None,
            fetched_at: t(1),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 0, 0, 0).unwrap(); // 25 days left
        assert_eq!(renewal_reason(now, "c", from, to, Some(&late), DAYS30), None);
        // Window already open on Nov 2-3 (e.g. the CA wants an early renewal): renew now,
        // even with ~55 days left.
        let early = window(2, 3, 1);
        assert_eq!(
            renewal_reason(t(5), "c", from, to, Some(&early), DAYS30),
            Some(RenewalReason::AriWindow)
        );
    }

    #[test]
    fn ari_renewal_time_is_inside_window_and_stable() {
        let w = window(10, 13, 9);
        let at = ari_renew_at(&w, "example.com");
        assert!(at >= w.start && at <= w.end);
        assert_eq!(at, ari_renew_at(&w, "example.com"));
        assert_ne!(ari_renew_at(&w, "example.com"), ari_renew_at(&w, "other.example.org"));
    }

    #[test]
    fn implausible_ari_window_after_expiry_is_ignored() {
        let to = t(20);
        let bogus = window(25, 26, 1);
        // Falls back to the days threshold: 5 days left <= 30.
        assert_eq!(
            renewal_reason(t(15), "c", Some(t(1)), to, Some(&bogus), DAYS30),
            Some(RenewalReason::DaysThreshold)
        );
    }

    #[test]
    fn usable_ari_renew_at_matches_the_decision_and_rejects_bogus_windows() {
        let to = t(20);
        let w = window(10, 12, 1);
        let at = usable_ari_renew_at(&w, "c", to).expect("usable");
        assert!(at >= w.start && at <= w.end);
        assert_eq!(at, ari_renew_at(&w, "c"));
        assert!(usable_ari_renew_at(&window(25, 26, 1), "c", to).is_none());
    }

    #[test]
    fn percent_remaining_used_without_ari() {
        let policy = RenewalPolicy { renew_before_days: 30.0, renew_at_percent_remaining: Some(0.3) };
        // 10-day cert Nov 1→11: 30% remaining = 3 days left, i.e. from Nov 8.
        assert_eq!(renewal_reason(t(7), "c", Some(t(1)), t(11), None, policy), None);
        assert_eq!(
            renewal_reason(t(8), "c", Some(t(1)), t(11), None, policy),
            Some(RenewalReason::PercentRemaining)
        );
    }

    #[test]
    fn percent_without_valid_from_falls_back_to_days() {
        let policy = RenewalPolicy { renew_before_days: 30.0, renew_at_percent_remaining: Some(0.3) };
        assert_eq!(
            renewal_reason(t(1), "c", None, t(20), None, policy),
            Some(RenewalReason::DaysThreshold)
        );
    }

    #[test]
    fn days_threshold_is_the_default() {
        let now = t(1);
        let in_days = |d: i64| now + Duration::days(d);
        assert_eq!(renewal_reason(now, "c", Some(now), in_days(20), None, DAYS30), Some(RenewalReason::DaysThreshold));
        assert_eq!(renewal_reason(now, "c", Some(now), in_days(40), None, DAYS30), None);
    }

    #[test]
    fn percent_precedence_assignment_then_days_then_ca() {
        assert_eq!(resolve_percent_remaining(Some(0.2), true, Some(0.3)), Some(0.2));
        assert_eq!(resolve_percent_remaining(None, true, Some(0.3)), None);
        assert_eq!(resolve_percent_remaining(None, false, Some(0.3)), Some(0.3));
        assert_eq!(resolve_percent_remaining(None, false, Some(1.5)), None);
        assert_eq!(resolve_percent_remaining(Some(0.0), false, None), None);
    }

    #[test]
    fn refresh_when_missing_or_stale() {
        assert!(ari_needs_refresh(None, t(1)));
        let w = window(10, 13, 5);
        assert!(!ari_needs_refresh(Some(&w), t(5) + Duration::hours(5)));
        assert!(ari_needs_refresh(Some(&w), t(5) + Duration::hours(6)));
    }

    #[test]
    fn parses_server_window() {
        let info: instant_acme::RenewalInfo = serde_json::from_str(
            r#"{"suggestedWindow":{"start":"2026-11-10T00:00:00Z","end":"2026-11-13T00:00:00+00:00"},"explanationURL":"https://x/y"}"#,
        ).unwrap();
        let w = window_from_info(&info, t(1)).unwrap();
        assert_eq!((w.start, w.end), (t(10), t(13)));
    }
}
