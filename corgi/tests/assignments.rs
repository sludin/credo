/// Assignment merge tests — direct function calls, no HTTP.
/// Ports deprecated assignments.test.ts and covers production merge behavior.
use corgi::assignments::merge_assignments;
use corgi::config::{
    AuthConfig, AuthMode, FilePolicyConfig, FlockEntry, HttpChallengeConfig, MtlsConfig,
    ProxyAuthConfig, ShepherdSyncConfig, TlsConfig,
};
use corgi::types::ManagedAssignment;
use credo_lib::LogLevel;
use std::collections::HashMap;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_config(dir: &TempDir) -> corgi::config::CorgiConfig {
    corgi::config::CorgiConfig {
        node_id: "corgi-01".to_string(),
        common_name: "corgi-01.credo.test".to_string(),
        identity_uri: Some("vigil://credo/node/corgi-01".to_string()),
        shepherd_url: "http://127.0.0.1:0".to_string(),
        dns_override: HashMap::new(),
        tls: TlsConfig {
            cert_path: dir.path().join("tls.pem"),
            key_path: dir.path().join("tls.key"),
        },
        mtls: MtlsConfig {
            cert_path: dir.path().join("mtls.pem"),
            key_path: dir.path().join("mtls.key"),
            ca_path: None,
        },
        cert_store_dir: dir.path().join("certstore"),
        flock: vec![],
        http_challenge: HttpChallengeConfig {
            enabled: false,
            port: 0,
            bind: "127.0.0.1".to_string(),
        },
        mtls_port: 0,
        bind: "127.0.0.1".to_string(),
        service_hooks: HashMap::new(),
        default_hooks: vec![],
        log_hook_output: false,
        log_level: LogLevel::Warn,
        pqc_mode: credo_lib::pqc::PqcMode::default(),
        logging: credo_lib::LoggingConfig::default(),
        auth: AuthConfig {
            mode: AuthMode::Mtls,
        },
        rbac_identities: vec![],
        proxy_auth: ProxyAuthConfig {
            client_cert_header: "X-Client-Cert".to_string(),
            client_fingerprint_header: "X-Client-Fingerprint".to_string(),
            client_subject_header: "X-Client-Subject".to_string(),
            client_san_uri_header: "X-Client-San-Uri".to_string(),
        },
        shepherd_sync: ShepherdSyncConfig {
            enabled: false,
            interval_seconds: 60,
            stale_warning_seconds: 300,
            assignments_cache_path: dir.path().join("assignments.json"),
        },
        monitor_interval_seconds: 900,
        config_path: dir.path().join("corgi.config.json"),
        accounts_path: dir.path().join("corgi.accounts.json"),
        chain_path: None,
        fullchain_path: None,
        csr_path: None,
        file_policy: FilePolicyConfig {
            owner: None,
            group: None,
            cert_mode: None,
            key_mode: None,
        },
    }
}

fn base_entry(name: &str, dir: &TempDir) -> FlockEntry {
    FlockEntry {
        name: name.to_string(),
        path: dir.path().join(format!("{name}.cert.pem")),
        key_path: dir.path().join(format!("{name}.key.pem")),
        chain_path: None,
        fullchain_path: None,
        csr_path: None,
        domain: Some(format!("{name}.credo.test")),
        monitor: None,
        hooks: None,
        csr_subject: None,
        identity_uri: None,
        sans: vec![],
        cert_mode: None,
        key_mode: None,
        cert_owner: None,
        cert_group: None,
        key_owner: None,
        key_group: None,
    }
}

fn assignment(cert_name: &str) -> ManagedAssignment {
    ManagedAssignment {
        corgi: "corgi-01".to_string(),
        cert_name: cert_name.to_string(),
        fingerprint256: None,
        ca: None,
        issuer: None,
        renew_before_days: None,
        days: None,
        domain: None,
        identity_uri: None,
        monitor: None,
        hooks: None,
        csr_subject: None,
        sans: vec![],
        restart: None,
        cert_mode: None,
        key_mode: None,
        cert_owner: None,
        cert_group: None,
        key_owner: None,
        key_group: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// An assignment matching a config entry overrides domain but preserves config paths.
#[test]
fn assignment_overrides_domain_preserves_paths() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("webapp", &dir)];

    let mut a = assignment("webapp");
    a.domain = Some("override.credo.test".to_string());

    let merged = merge_assignments(&config_flock, &[a], &config);

    assert_eq!(merged.len(), 1);
    assert_eq!(
        merged[0].domain.as_deref(),
        Some("override.credo.test"),
        "assignment domain must override config entry domain"
    );
    assert_eq!(
        merged[0].path,
        dir.path().join("webapp.cert.pem"),
        "path must remain from config entry"
    );
}

/// An assignment for an unknown cert creates a dynamic entry under certstore/live/.
#[test]
fn unknown_assignment_creates_dynamic_entry() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock: Vec<FlockEntry> = vec![];

    let mut a = assignment("new-cert");
    a.domain = Some("new.credo.test".to_string());

    let merged = merge_assignments(&config_flock, &[a], &config);

    assert_eq!(merged.len(), 1, "must create a dynamic entry");
    assert!(
        merged[0].path.starts_with(&config.cert_store_dir),
        "dynamic entry path must be under certstore: {:?}",
        merged[0].path
    );
}

/// SANs from the assignment are present in the merged entry.
#[test]
fn assignment_sans_appear_in_merged_entry() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("san-test", &dir)];

    let mut a = assignment("san-test");
    a.sans = vec!["alt1.credo.test".to_string(), "alt2.credo.test".to_string()];

    let merged = merge_assignments(&config_flock, &[a], &config);

    assert!(
        merged[0].sans.contains(&"alt1.credo.test".to_string()),
        "alt1 must be present"
    );
    assert!(
        merged[0].sans.contains(&"alt2.credo.test".to_string()),
        "alt2 must be present"
    );
}

/// `identity_uri` from an assignment appears in the merged entry.
#[test]
fn assignment_identity_uri_preserved() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("id-test", &dir)];

    let mut a = assignment("id-test");
    a.identity_uri = Some("vigil://credo/node/corgi-01".to_string());

    let merged = merge_assignments(&config_flock, &[a], &config);

    assert_eq!(
        merged[0].identity_uri.as_deref(),
        Some("vigil://credo/node/corgi-01")
    );
}

/// Config flock entries with no matching assignment are preserved unchanged.
#[test]
fn config_entries_without_assignments_preserved() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![
        base_entry("config-only", &dir),
        base_entry("has-assignment", &dir),
    ];

    let a = assignment("has-assignment");
    let merged = merge_assignments(&config_flock, &[a], &config);

    assert_eq!(merged.len(), 2, "both entries must be in result");
    assert!(
        merged.iter().any(|e| e.name == "config-only"),
        "config-only entry must be preserved"
    );
}

/// Multiple assignments are all merged; dynamic entries appear after config entries.
#[test]
fn multiple_assignments_all_merged() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("existing", &dir)];

    let merged = merge_assignments(
        &config_flock,
        &[assignment("existing"), assignment("dynamic-new")],
        &config,
    );

    assert_eq!(merged.len(), 2);
}

/// Assignment with hooks=None inherits the corgi defaultHooks (None propagates).
#[test]
fn assignment_absent_hooks_inherits_defaults() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("cert-a", &dir)];

    let a = assignment("cert-a"); // hooks: None
    let merged = merge_assignments(&config_flock, &[a], &config);

    assert!(
        merged[0].hooks.is_none(),
        "None hooks must be preserved so run_hooks can fall back to defaultHooks"
    );
}

/// Assignment with hooks=Some([]) suppresses all hooks, including defaultHooks.
#[test]
fn assignment_empty_hooks_suppresses_defaults() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let config_flock = vec![base_entry("cert-b", &dir)];

    let mut a = assignment("cert-b");
    a.hooks = Some(vec![]);
    let merged = merge_assignments(&config_flock, &[a], &config);

    assert_eq!(
        merged[0].hooks,
        Some(vec![]),
        "Some([]) hooks must be preserved to suppress defaultHooks at runtime"
    );
}

/// Flock entry with hooks=None inherits defaultHooks (no override in config).
#[test]
fn flock_entry_absent_hooks_inherits_defaults() {
    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let entry = base_entry("cert-c", &dir); // hooks: None

    let merged = merge_assignments(&[entry], &[], &config);

    assert!(
        merged[0].hooks.is_none(),
        "flock entry with no hooks must inherit defaultHooks at runtime"
    );
}

/// A locally-configured monitor endpoint survives an assignment override that
/// doesn't carry one; an assignment endpoint wins when present.
#[test]
fn monitor_endpoint_falls_back_to_config_entry() {
    use credo_lib::types::{MonitorConfig, MonitorProtocol};

    let dir = TempDir::new().unwrap();
    let config = make_config(&dir);
    let mut local = base_entry("webapp", &dir);
    local.monitor = Some(vec![MonitorConfig {
        host: "127.0.0.1".to_string(),
        port: 8443,
        protocol: MonitorProtocol::Https,
        ca_path: None,
        resolve_ip: None,
    }]);
    let config_flock = vec![local];

    let merged = merge_assignments(&config_flock, &[assignment("webapp")], &config);
    assert_eq!(
        merged[0]
            .monitor
            .as_ref()
            .and_then(|m| m.first())
            .map(|m| m.port),
        Some(8443),
        "local monitor config must survive an assignment without one"
    );

    let mut a = assignment("webapp");
    a.monitor = Some(vec![MonitorConfig {
        host: "webapp.credo.test".to_string(),
        port: 443,
        protocol: MonitorProtocol::Https,
        ca_path: None,
        resolve_ip: None,
    }]);
    let merged = merge_assignments(&config_flock, &[a], &config);
    assert_eq!(
        merged[0]
            .monitor
            .as_ref()
            .and_then(|m| m.first())
            .map(|m| m.port),
        Some(443),
        "assignment monitor config must win when present"
    );
}
