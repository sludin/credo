use anyhow::{Context, Result};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::path::Path;

use crate::types::{AriWindow, CertStoreEntry};

/// Sidecar holding the last ARI window fetched for the live cert, next to its PEMs.
const ARI_SIDECAR: &str = "ari.json";

// ---------------------------------------------------------------------------
// Full cert material (PEM strings + parsed metadata)
// ---------------------------------------------------------------------------

pub struct CertMaterial {
    pub cert_pem: String,
    pub chain_pem: Option<String>,
    pub fullchain_pem: Option<String>,
    pub key_pem: Option<String>,
    pub fingerprint256: String,
    pub expires_in_days: i64,
    pub ca: Option<String>,
}

/// True iff `name` is safe to use as a single path segment under the
/// certstore's `live/`/`archive/` directories — no directory traversal, no
/// path separators. Real cert/assignment names are simple identifiers and
/// never legitimately need to escape a single directory level.
pub fn is_safe_cert_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\'])
}

pub fn read_cert_material(store_dir: &Path, cert_name: &str) -> Option<CertMaterial> {
    if !is_safe_cert_name(cert_name) {
        return None;
    }
    let live_dir = store_dir.join("live").join(cert_name);
    let cert_pem = std::fs::read_to_string(live_dir.join("cert.pem")).ok()?;
    let chain_pem = std::fs::read_to_string(live_dir.join("chain.pem")).ok();
    let fullchain_pem = std::fs::read_to_string(live_dir.join("fullchain.pem")).ok();
    let key_pem = std::fs::read_to_string(live_dir.join("privkey.pem")).ok();

    let der = pem_der(&cert_pem)?;
    let fingerprint256 = hex::encode(Sha256::digest(&der)).to_uppercase();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    let ts = cert.validity().not_after.timestamp();
    let expires_in_days = (ts - Utc::now().timestamp()) / 86400;

    Some(CertMaterial {
        cert_pem,
        chain_pem,
        fullchain_pem,
        key_pem,
        fingerprint256,
        expires_in_days,
        ca: None,
    })
}

// ---------------------------------------------------------------------------
// Layout:  <certStoreDir>/live/<certName>/cert.pem  (symlink → archive)
//          <certStoreDir>/archive/<certName>/cert-0001.pem  (actual file)
// ---------------------------------------------------------------------------

pub fn read_cert_store_entry(store_dir: &Path, cert_name: &str) -> Option<CertStoreEntry> {
    if !is_safe_cert_name(cert_name) {
        return None;
    }
    let cert_path = store_dir.join("live").join(cert_name).join("cert.pem");
    let pem_str = std::fs::read_to_string(&cert_path).ok()?;

    let der = pem_der(&pem_str)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;

    let fingerprint256 = hex::encode(Sha256::digest(&der)).to_uppercase();

    let not_after = cert.validity().not_after.timestamp();
    let valid_to = chrono::DateTime::from_timestamp(not_after, 0)?;
    let expires_in_days = (valid_to - Utc::now()).num_days();
    let valid_from = chrono::DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0);
    let ari = read_ari_window(store_dir, cert_name);

    Some(CertStoreEntry {
        name: cert_name.to_string(),
        fingerprint256: Some(fingerprint256),
        valid_to: Some(valid_to),
        expires_in_days: Some(expires_in_days),
        subject: Some(cert.subject().to_string()),
        valid_from,
        ari_renew_at: ari
            .as_ref()
            .and_then(|w| crate::ari::usable_ari_renew_at(w, cert_name, valid_to)),
        ari,
    })
}

/// DER bytes of the live leaf certificate, for ARI certID computation.
pub fn read_leaf_der(store_dir: &Path, cert_name: &str) -> Option<Vec<u8>> {
    if !is_safe_cert_name(cert_name) {
        return None;
    }
    let pem = std::fs::read_to_string(store_dir.join("live").join(cert_name).join("cert.pem")).ok()?;
    pem_der(&pem)
}

/// Reads the cached ARI window for the live cert, if one was persisted and still parses.
pub fn read_ari_window(store_dir: &Path, cert_name: &str) -> Option<AriWindow> {
    if !is_safe_cert_name(cert_name) {
        return None;
    }
    let path = store_dir.join("live").join(cert_name).join(ARI_SIDECAR);
    let json = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&json).ok()
}

/// Persists the ARI window for the live cert. It is tied to the cert currently live, so
/// `persist_issued_material` removes it when a new cert is installed.
pub fn persist_ari_window(store_dir: &Path, cert_name: &str, window: &AriWindow) -> Result<()> {
    anyhow::ensure!(is_safe_cert_name(cert_name), "unsafe cert name: {cert_name:?}");
    let live_dir = store_dir.join("live").join(cert_name);
    std::fs::create_dir_all(&live_dir).context("Creating live dir")?;
    let path = live_dir.join(ARI_SIDECAR);
    let json = serde_json::to_string_pretty(window).context("Serializing ARI window")?;
    // Write-then-rename so a crash never leaves a truncated sidecar.
    let tmp = live_dir.join(format!("{ARI_SIDECAR}.tmp"));
    std::fs::write(&tmp, json).with_context(|| format!("Writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("Writing {}", path.display()))?;
    Ok(())
}

pub fn list_cert_store_entries(store_dir: &Path) -> Vec<String> {
    let live_dir = store_dir.join("live");
    std::fs::read_dir(&live_dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

pub fn persist_issued_material(
    store_dir: &Path,
    cert_name: &str,
    cert_pem: &str,
    chain_pem: &str,
    fullchain_pem: &str,
    key_pem: Option<&str>,
) -> Result<()> {
    let archive_dir = store_dir.join("archive").join(cert_name);
    let live_dir = store_dir.join("live").join(cert_name);
    std::fs::create_dir_all(&archive_dir).context("Creating archive dir")?;
    std::fs::create_dir_all(&live_dir).context("Creating live dir")?;

    let ordinal = next_ordinal(&archive_dir);

    let write = |name: &str, content: &str| -> Result<std::path::PathBuf> {
        let p = archive_dir.join(name);
        std::fs::write(&p, content).with_context(|| format!("Writing {}", p.display()))?;
        Ok(p)
    };

    let cert_arc = write(&format!("cert-{ordinal:04}.pem"), cert_pem)?;
    let chain_arc = write(&format!("chain-{ordinal:04}.pem"), chain_pem)?;
    let full_arc = write(&format!("fullchain-{ordinal:04}.pem"), fullchain_pem)?;

    replace_symlink(&cert_arc, &live_dir.join("cert.pem"))?;
    replace_symlink(&chain_arc, &live_dir.join("chain.pem"))?;
    replace_symlink(&full_arc, &live_dir.join("fullchain.pem"))?;

    // Any cached ARI window described the previous cert.
    let _ = std::fs::remove_file(live_dir.join(ARI_SIDECAR));

    if let Some(key) = key_pem {
        let key_arc = write(&format!("privkey-{ordinal:04}.pem"), key)?;
        replace_symlink(&key_arc, &live_dir.join("privkey.pem"))?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    use rustls_pemfile::Item;
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    rustls_pemfile::read_one(&mut reader)
        .ok()?
        .and_then(|item| match item {
            Item::X509Certificate(der) => Some(der.to_vec()),
            _ => None,
        })
}

fn next_ordinal(archive_dir: &Path) -> u32 {
    std::fs::read_dir(archive_dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            // match cert-NNNN.pem
            let stem = name.strip_prefix("cert-")?.strip_suffix(".pem")?;
            stem.parse::<u32>().ok()
        })
        .max()
        .map(|n| n + 1)
        .unwrap_or(1)
}

fn replace_symlink(target: &Path, link: &Path) -> Result<()> {
    if link.exists() || link.is_symlink() {
        std::fs::remove_file(link)
            .with_context(|| format!("Removing existing symlink {}", link.display()))?;
    }
    std::os::unix::fs::symlink(target, link)
        .with_context(|| format!("Creating symlink {} → {}", link.display(), target.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};

    #[test]
    fn ari_window_round_trips_through_the_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let window = AriWindow {
            start: Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 11, 13, 0, 0, 0).unwrap(),
            explanation_url: Some("https://example.org/ari-explanation".to_string()),
            fetched_at: Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap(),
        };

        assert!(read_ari_window(dir.path(), "example.com").is_none());

        persist_ari_window(dir.path(), "example.com", &window).expect("persisting ari window");

        let read_back = read_ari_window(dir.path(), "example.com").expect("ari window present");
        assert_eq!(read_back.start, window.start);
        assert_eq!(read_back.end, window.end);
        assert_eq!(read_back.explanation_url, window.explanation_url);
        assert_eq!(read_back.fetched_at, window.fetched_at);
    }

    #[test]
    fn persist_ari_window_rejects_unsafe_cert_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let window = AriWindow {
            start: Utc::now(),
            end: Utc::now() + Duration::days(1),
            explanation_url: None,
            fetched_at: Utc::now(),
        };

        assert!(persist_ari_window(dir.path(), "../escape", &window).is_err());
    }
}
