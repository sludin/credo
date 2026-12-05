//! Post-quantum TLS policy shared by every credo service.
//!
//! Every outbound connection should *attempt* the hybrid key exchange
//! `X25519MLKEM768`, and every listener should offer it. [`PqcMode`] says what happens
//! when the other side cannot do it:
//!
//! * [`PqcMode::Prefer`] (default): offer the hybrid group first, allow a classical
//!   fallback, and log every fallback loudly so it is visible.
//! * [`PqcMode::Require`]: offer *only* the hybrid group (and only TLS 1.3, which is the
//!   only version that has it). A peer that cannot negotiate it fails the handshake.
//!
//! Peers outside our control (Let's Encrypt today) can be marked `exempt`: they are still
//! offered the hybrid group but their classical fallback is logged at INFO, not WARN, and
//! in `Require` mode they use `Prefer` so they keep working.
//!
//! Visibility comes from rustls' `ClientSessionStore::set_kx_hint`, which rustls calls on
//! every full TLS 1.3 handshake with the peer name and the group that was actually
//! negotiated. That works for any connector built from a [`ClientConfig`] we control
//! (reqwest via `use_preconfigured_tls`, hyper-rustls, tokio-rustls). A TLS 1.2 handshake
//! never calls it (and has no post-quantum group at all), so TLS 1.2 peers produce no line.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, NamedGroup, RootCertStore, ServerConfig,
    SignatureScheme, SupportedProtocolVersion,
};
use serde::{Deserialize, Serialize};

/// What to do when a peer cannot negotiate the hybrid post-quantum key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PqcMode {
    /// Offer the hybrid group first; fall back to classical and log it.
    #[default]
    Prefer,
    /// Offer only the hybrid group; refuse the handshake otherwise.
    Require,
}

impl PqcMode {
    fn to_u8(self) -> u8 {
        match self {
            PqcMode::Prefer => 0,
            PqcMode::Require => 1,
        }
    }
}

static DEFAULT_MODE: AtomicU8 = AtomicU8::new(0);

/// Sets the process-wide mode. Call once at startup from the service config.
pub fn set_default_mode(mode: PqcMode) {
    DEFAULT_MODE.store(mode.to_u8(), Ordering::Relaxed);
}

/// The process-wide mode (`Prefer` until [`set_default_mode`] is called).
pub fn default_mode() -> PqcMode {
    match DEFAULT_MODE.load(Ordering::Relaxed) {
        1 => PqcMode::Require,
        _ => PqcMode::Prefer,
    }
}

/// True for the hybrid post-quantum groups (and plain ML-KEM).
pub fn is_pq_group(group: NamedGroup) -> bool {
    format!("{group:?}").contains("MLKEM")
}

/// The rustls crypto provider for `mode`. `Prefer` keeps aws-lc-rs' default order
/// (hybrid first); `Require` leaves only `X25519MLKEM768`.
pub fn provider(mode: PqcMode) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    if mode == PqcMode::Require {
        p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    }
    Arc::new(p)
}

static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

fn versions(mode: PqcMode) -> &'static [&'static SupportedProtocolVersion] {
    match mode {
        PqcMode::Prefer => rustls::DEFAULT_VERSIONS,
        // Only TLS 1.3 has a post-quantum key exchange.
        PqcMode::Require => &TLS13_ONLY,
    }
}

// ---------------------------------------------------------------------------
// Logging, shared by clients and servers
// ---------------------------------------------------------------------------

/// How often an unchanged peer/group is logged again.
const REPEAT_AFTER: Duration = Duration::from_secs(600);

#[derive(Debug, Default)]
struct Seen(Mutex<HashMap<String, (NamedGroup, Instant)>>);

impl Seen {
    /// True if this (peer, group) should be logged now.
    fn should_log(&self, peer: &str, group: NamedGroup) -> bool {
        let mut m = self.0.lock().unwrap();
        let now = Instant::now();
        match m.get(peer) {
            Some((g, at)) if *g == group && now.duration_since(*at) < REPEAT_AFTER => false,
            _ => {
                m.insert(peer.to_string(), (group, now));
                true
            }
        }
    }
}

fn report(direction: &str, peer: &str, group: NamedGroup, exempt: bool) {
    if is_pq_group(group) {
        tracing::info!(direction, peer, group = ?group, "TLS key exchange is post-quantum");
    } else if exempt {
        tracing::info!(
            direction, peer, group = ?group,
            "TLS key exchange is classical (peer is exempt from the post-quantum policy)"
        );
    } else {
        tracing::warn!(
            direction, peer, group = ?group,
            "PQC FALLBACK: negotiated a classical key exchange; peer does not support X25519MLKEM768"
        );
    }
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

/// Wraps rustls' in-memory session cache (so resumption keeps working) and reports the
/// negotiated group on every full TLS 1.3 handshake.
#[derive(Debug)]
struct ObserverStore {
    inner: ClientSessionMemoryCache,
    exempt: bool,
    seen: Seen,
    /// Last group per peer, for tests.
    last: Mutex<HashMap<String, NamedGroup>>,
}

impl ClientSessionStore for ObserverStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        let peer = server_name.to_str().into_owned();
        self.last.lock().unwrap().insert(peer.clone(), group);
        if self.seen.should_log(&peer, group) {
            report("outbound", &peer, group, self.exempt);
        }
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(server_name, value)
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name)
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.inner.insert_tls13_ticket(server_name, value)
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

/// Accepts any server certificate (signatures are still checked). For
/// `insecureSkipVerify` peers; the key exchange policy still applies.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Inputs for one outbound TLS client. These mirror what the reqwest builders used to take
/// (`identity`, `add_root_certificate`, `danger_accept_invalid_certs`).
#[derive(Debug, Clone, Default)]
pub struct ClientTls {
    /// Client certificate chain and private key, concatenated PEM (mTLS). `None` = no client auth.
    pub identity_pem: Option<Vec<u8>>,
    /// Extra trusted CA certificates (PEM), added to the built-in web roots.
    pub extra_roots_pem: Vec<Vec<u8>>,
    /// Accept any server certificate (signatures are still verified).
    pub insecure_skip_verify: bool,
    /// Override the process-wide mode for this client.
    pub mode: Option<PqcMode>,
    /// The peer is outside our control and may legitimately lack post-quantum support.
    /// Its classical fallback is logged at INFO, and in `Require` mode it uses `Prefer`.
    pub exempt: bool,
}

fn effective_mode(t: &ClientTls) -> PqcMode {
    if t.exempt {
        PqcMode::Prefer
    } else {
        t.mode.unwrap_or_else(default_mode)
    }
}

/// A client config builder using the policy provider and protocol versions, for sites that
/// supply their own certificate verifier (for example fingerprint pinning). Follow it with
/// [`observe`] on the finished config. `exempt` peers always use `Prefer`.
pub fn client_builder(
    exempt: bool,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    let mode = if exempt { PqcMode::Prefer } else { default_mode() };
    ClientConfig::builder_with_provider(provider(mode))
        .with_protocol_versions(versions(mode))
        .context("selecting TLS protocol versions")
}

/// Installs the observer that reports each handshake's negotiated group. Returns it so
/// tests can read what it saw.
fn observe_inner(config: &mut ClientConfig, exempt: bool) -> Arc<ObserverStore> {
    let store = Arc::new(ObserverStore {
        inner: ClientSessionMemoryCache::new(256),
        exempt,
        seen: Seen::default(),
        last: Mutex::new(HashMap::new()),
    });
    config.resumption = Resumption::store(store.clone());
    store
}

/// Reports every handshake made with `config` in the log (INFO when post-quantum, WARN
/// when it fell back to a classical group, INFO for an `exempt` peer).
pub fn observe(config: &mut ClientConfig, exempt: bool) {
    observe_inner(config, exempt);
}

fn build(t: &ClientTls) -> Result<(ClientConfig, Arc<ObserverStore>)> {
    let mode = effective_mode(t);
    let prov = provider(mode);

    let builder = client_builder(t.exempt)?;
    // `client_builder` picks the mode from `exempt` and the process default; a per-client
    // override has to rebuild with that mode.
    let builder = if t.mode.is_some() && !t.exempt && mode != default_mode() {
        ClientConfig::builder_with_provider(prov.clone())
            .with_protocol_versions(versions(mode))
            .context("selecting TLS protocol versions")?
    } else {
        builder
    };

    let builder = if t.insecure_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(prov.clone())))
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for pem in &t.extra_roots_pem {
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                roots
                    .add(cert.context("parsing extra root certificate")?)
                    .context("adding extra root certificate")?;
            }
        }
        builder.with_root_certificates(roots)
    };

    let mut config = match &t.identity_pem {
        Some(pem) => {
            let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut pem.as_slice())
                .collect::<std::result::Result<_, _>>()
                .context("parsing client certificate chain")?;
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut pem.as_slice())
                .context("parsing client private key")?
                .context("no private key found in client identity PEM")?;
            builder
                .with_client_auth_cert(chain, key)
                .context("building client auth")?
        }
        None => builder.with_no_client_auth(),
    };

    let store = observe_inner(&mut config, t.exempt);
    Ok((config, store))
}

/// Builds the rustls client config for `t`: hybrid post-quantum key exchange first,
/// strict or fallback according to the mode, with every handshake reported in the log.
///
/// For reqwest use `reqwest::Client::builder().use_preconfigured_tls(client_config(&t)?)`;
/// that replaces the builder's own identity / root certificate / invalid-cert options.
pub fn client_config(t: &ClientTls) -> Result<ClientConfig> {
    Ok(build(t)?.0)
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

/// A server config builder using the policy provider. In `Require` mode a client that
/// does not offer `X25519MLKEM768` is refused.
pub fn server_config_builder(
) -> rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier> {
    let mode = default_mode();
    ServerConfig::builder_with_provider(provider(mode))
        .with_protocol_versions(versions(mode))
        .expect("TLS 1.3 is always supported by the aws-lc-rs provider")
}

fn server_seen() -> &'static Seen {
    static SEEN: OnceLock<Seen> = OnceLock::new();
    SEEN.get_or_init(Seen::default)
}

/// Reports the key exchange of an accepted connection. `peer` should be the client IP.
pub fn log_server_handshake(peer: &str, conn: &rustls::ServerConnection) {
    if let Some(group) = conn.negotiated_key_exchange_group() {
        let group = group.name();
        if server_seen().should_log(peer, group) {
            report("inbound", peer, group, false);
        }
    }
}

/// Reports a failed inbound handshake. In `Require` mode a post-quantum refusal is an
/// ERROR naming the client; anything else stays at debug as before.
pub fn log_server_failure(peer: &str, err: &std::io::Error) {
    if default_mode() == PqcMode::Require && explain_failure(err).is_some() {
        tracing::error!(
            peer,
            error = %err,
            "PQC REQUIRED: refused a client that cannot negotiate X25519MLKEM768 over TLS 1.3"
        );
    } else {
        tracing::debug!(error = %err, peer, "TLS handshake failed");
    }
}

// ---------------------------------------------------------------------------
// Making strict-mode failures visible
// ---------------------------------------------------------------------------

/// If `err` (or anything in its source chain) is a rustls failure that a missing
/// post-quantum key exchange causes, returns a plain-language explanation.
pub fn explain_failure(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    use rustls::{AlertDescription, Error as E};
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let tls_err = e.downcast_ref::<E>().or_else(|| {
            e.downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .and_then(|inner| inner.downcast_ref::<E>())
        });
        if let Some(te) = tls_err {
            match te {
                E::PeerIncompatible(_)
                | E::AlertReceived(AlertDescription::HandshakeFailure)
                | E::AlertReceived(AlertDescription::ProtocolVersion)
                | E::AlertReceived(AlertDescription::InsufficientSecurity) => {
                    return Some(
                        "PQC REQUIRED: the peer did not negotiate X25519MLKEM768 over TLS 1.3 \
                         (set pqcMode to \"prefer\" or exempt this peer to allow classical fallback)"
                            .to_string(),
                    );
                }
                _ => {}
            }
        }
        cur = e.source();
    }
    None
}

/// The full error chain as one line, plus (in `Require` mode) a plain explanation when the
/// failure looks like a missing post-quantum key exchange. Use it where a connection error is
/// logged, so a strict-mode refusal is not buried under "error sending request".
pub fn describe(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(c) = cur {
        out.push_str(": ");
        out.push_str(&c.to_string());
        cur = c.source();
    }
    if default_mode() == PqcMode::Require {
        if let Some(why) = explain_failure(err) {
            out.push_str(" -- ");
            out.push_str(&why);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>) {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = c.serialize_pem().unwrap().into_bytes();
        (
            CertificateDer::from(c.serialize_der().unwrap()),
            PrivateKeyDer::try_from(c.serialize_private_key_der()).unwrap(),
            pem,
        )
    }

    /// A TLS server limited to the given kx groups; returns its address and root PEM.
    async fn server(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> (u16, Vec<u8>) {
        crate::tls::install_crypto_provider();
        let (cert, key, pem) = cert();
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = groups;
        let cfg = ServerConfig::builder_with_provider(Arc::new(p))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acc = TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let a = acc.clone();
                tokio::spawn(async move {
                    if let Ok(mut t) = a.accept(s).await {
                        let _ = t.write_all(b"ok").await;
                        let _ = t.shutdown().await;
                    }
                });
            }
        });
        (port, pem)
    }

    async fn connect(
        port: u16,
        t: &ClientTls,
    ) -> std::io::Result<(Option<NamedGroup>, Arc<ObserverStore>)> {
        let (cfg, store) = build(t).unwrap();
        let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let mut c = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), s)
            .await?;
        let mut buf = [0u8; 2];
        let _ = c.read_exact(&mut buf).await;
        let g = c.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
        Ok((g, store))
    }

    fn client(root_pem: &[u8], mode: PqcMode) -> ClientTls {
        ClientTls { extra_roots_pem: vec![root_pem.to_vec()], mode: Some(mode), ..Default::default() }
    }

    #[tokio::test]
    async fn prefer_negotiates_hybrid_with_a_pq_server() {
        let (port, pem) = server(vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ])
        .await;
        let (g, store) = connect(port, &client(&pem, PqcMode::Prefer)).await.unwrap();
        assert_eq!(g, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(store.last.lock().unwrap().get("localhost"), Some(&NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn prefer_falls_back_to_classical_and_reports_it() {
        let (port, pem) = server(vec![aws_lc_rs::kx_group::X25519]).await;
        let (g, store) = connect(port, &client(&pem, PqcMode::Prefer)).await.unwrap();
        assert_eq!(g, Some(NamedGroup::X25519));
        // The observer saw the classical group, which is what drives the WARN.
        assert_eq!(store.last.lock().unwrap().get("localhost"), Some(&NamedGroup::X25519));
        assert!(!is_pq_group(NamedGroup::X25519));
    }

    #[tokio::test]
    async fn require_refuses_a_classical_only_server() {
        let (port, pem) = server(vec![aws_lc_rs::kx_group::X25519]).await;
        let err = connect(port, &client(&pem, PqcMode::Require)).await.unwrap_err();
        assert!(explain_failure(&err).is_some(), "not explained: {err:?}");
    }

    #[tokio::test]
    async fn require_works_with_a_pq_server() {
        let (port, pem) = server(vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ])
        .await;
        let (g, _) = connect(port, &client(&pem, PqcMode::Require)).await.unwrap();
        assert_eq!(g, Some(NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn exempt_peer_uses_prefer_even_when_require_is_set() {
        let (port, pem) = server(vec![aws_lc_rs::kx_group::X25519]).await;
        let mut t = client(&pem, PqcMode::Require);
        t.exempt = true;
        let (g, _) = connect(port, &t).await.unwrap();
        assert_eq!(g, Some(NamedGroup::X25519));
    }

    #[tokio::test]
    async fn require_server_refuses_a_classical_client() {
        crate::tls::install_crypto_provider();
        let (cert, key, pem) = cert();
        let cfg = ServerConfig::builder_with_provider(provider(PqcMode::Require))
            .with_protocol_versions(versions(PqcMode::Require))
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acc = TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let a = acc.clone();
                tokio::spawn(async move {
                    let _ = a.accept(s).await;
                });
            }
        });
        // A client that only knows X25519:
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let mut roots = RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.add(c.unwrap()).unwrap();
        }
        let cfg = ClientConfig::builder_with_provider(Arc::new(p))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let res = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), s)
            .await;
        assert!(res.is_err());
    }

    #[test]
    fn repeated_group_is_logged_once_then_again_on_change() {
        let seen = Seen::default();
        assert!(seen.should_log("p", NamedGroup::X25519));
        assert!(!seen.should_log("p", NamedGroup::X25519));
        assert!(seen.should_log("p", NamedGroup::X25519MLKEM768));
        assert!(seen.should_log("q", NamedGroup::X25519));
    }

    #[test]
    fn describe_joins_the_chain() {
        let inner = std::io::Error::new(std::io::ErrorKind::Other, "boom");
        let outer = std::io::Error::new(std::io::ErrorKind::Other, inner);
        assert!(describe(&outer).contains("boom"));
    }

    #[test]
    fn mode_parses_from_config_text() {
        assert_eq!(serde_json::from_str::<PqcMode>("\"require\"").unwrap(), PqcMode::Require);
        assert_eq!(serde_json::from_str::<PqcMode>("\"prefer\"").unwrap(), PqcMode::Prefer);
        assert!(serde_json::from_str::<PqcMode>("\"strict\"").is_err());
    }
}
