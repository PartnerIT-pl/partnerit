//! WSS links of this core: the connections the front listener hands over (`front::handoff` on Linux), served with TLS
//! and WebSocket by `partnerit_link::wss` and then like every other link ([`crate::Links`]).
//!
//! The certificate: with the WSS switch set, the core's own certificate authority in `<data>/wss/` (made at the first
//! start of a core whose switch is set, kept after it), or the configured certificate (`tls_cert` and `tls_key`), whose
//! last certificate is the authority windows pin. `behind_proxy` drops the exporter binding, for a core behind a
//! TLS-terminating proxy; that is weaker (`partnerit_link::wss`).
//!
//! With the switch off a handed connection is closed at once, before TLS: the core then holds no certificate a window
//! trusts, so a refusal inside TLS could not be read by the window anyway, and nothing of an unauthenticated peer is
//! processed.

use crate::front::hello;
use crate::front::limits::{source_key, KnownSources};
use crate::Links;
use partnerit_link::early;
use partnerit_link::wss::{self, ServerTls};
use partnerit_link::CORE_TIME_LIMIT;
use partnerit_services::core_identity::CoreContext;
use partnerit_services::rt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Connections the core is still taking through TLS and the WebSocket at once; more are closed at once. The link's own
/// attempt limits (per source) apply after it.
const MAX_OPENING: usize = 32;

/// The same for sources a link has authenticated from before: places the connections of strangers do not take.
const MAX_OPENING_KNOWN: usize = 16;

/// The same for connections whose ClientHello proves a window key this core accepts ([`partnerit_link::early`]): places
/// that strangers behind the same address cannot take either.
const MAX_OPENING_PROVED: usize = 16;

/// The TLS settings of WSS links, from the configuration.
#[derive(Clone, Debug, Default)]
pub struct WssTls {
    /// `tls_cert`: the certificate chain (PEM) in place of the core's own authority.
    pub cert: Option<PathBuf>,
    /// `tls_key`: its key (PEM).
    pub key: Option<PathBuf>,
    /// `behind_proxy`: no exporter binding.
    pub behind_proxy: bool,
}

impl WssTls {
    /// The core's TLS: the configured certificate, or its own authority in `data_dir` (made when missing).
    pub fn server(&self, data_dir: &Path, core: &CoreContext) -> io::Result<ServerTls> {
        let tls = match (&self.cert, &self.key) {
            (Some(cert), Some(key)) => ServerTls::certificate(cert, key)?,
            (None, None) => ServerTls::own_authority(&data_dir.join(wss::AUTHORITY_DIR), &format!("PartnerIT core {}@{}", core.account, core.host))?,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "tls_cert and tls_key are set together or not at all")),
        };
        Ok(tls.behind_proxy(self.behind_proxy))
    }
}

/// Where the front's connections go: the WSS switch, the core's TLS and the links.
#[derive(Clone)]
pub struct WssLinks {
    on: bool,
    tls: Option<Arc<ServerTls>>,
    links: Links,
    opening: Arc<Semaphore>,
    opening_known: Arc<Semaphore>,
    opening_proved: Arc<Semaphore>,
    known: Arc<KnownSources>,
    proofs: Arc<early::Reader>,
}

impl WssLinks {
    pub(crate) fn new(on: bool, settings: &WssTls, data_dir: &Path, core: &CoreContext, links: Links) -> WssLinks {
        let tls = if on {
            match settings.server(data_dir, core) {
                Ok(t) => Some(Arc::new(t)),
                Err(e) => {
                    eprintln!("[PartnerIT] WSS links are refused: the core's certificate is not usable: {e}");
                    None
                }
            }
        } else {
            None
        };
        let accepted = links.keys.authorized.clone();
        WssLinks {
            on,
            tls,
            links,
            opening: Arc::new(Semaphore::new(MAX_OPENING)),
            opening_known: Arc::new(Semaphore::new(MAX_OPENING_KNOWN)),
            opening_proved: Arc::new(Semaphore::new(MAX_OPENING_PROVED)),
            known: Arc::new(KnownSources::with_keys(move || accepted.keys())),
            proofs: Arc::default(),
        }
    }

    /// The certificate (DER) of the authority a pairing window pins; `None` while WSS is off or has no certificate.
    pub fn authority(&self) -> Option<Vec<u8>> {
        self.tls.as_ref().map(|t| t.authority().to_vec())
    }

    /// The sources WSS links authenticated from and the keys the core accepts; the front is told them.
    pub fn known(&self) -> Arc<KnownSources> {
        self.known.clone()
    }

    /// Takes a TCP connection handed over by the front listener, its ClientHello unread: TLS, the WebSocket and the
    /// link, on the core's runtime. Refused (closed) when the WSS switch is off, when the core has no usable
    /// certificate and when too many connections are opening.
    pub fn hand(&self, stream: std::net::TcpStream) {
        let peer = stream.peer_addr().map(|a| a.ip()).ok();
        let source = peer.map(|ip| ip.to_string()).unwrap_or_else(|| "an unknown source".into());
        // The attempt limits count the address alone, not the port, and an IPv6 address as its network, as the front does.
        let counted = peer.map(|ip| source_key(ip).to_string()).unwrap_or_else(|| source.clone());
        if !self.on {
            eprintln!("[PartnerIT] a WSS connection from {source} is refused: this core's WSS switch is off");
            return;
        }
        let Some(tls) = self.tls.clone() else {
            eprintln!("[PartnerIT] a WSS connection from {source} is refused: the core has no usable certificate");
            return;
        };
        // A proved key counts for itself, in the attempt limits too: what others at its address do is not its concern. The
        // core checks the proof on its own, whatever the front made of it, and against the keys it accepts now.
        let proved = stream.set_nonblocking(true).ok().and_then(|()| hello::peek_now(&stream)).and_then(|h| {
            let (name, proof) = (h.name?, h.proof?);
            self.proofs.check(&proof, &name, &self.links.keys.authorized.keys())
        });
        let counted = match &proved {
            Some(key) => format!("{counted} with the window key {key}"),
            None => counted,
        };
        let is_known = peer.is_some_and(|ip| self.known.contains(ip));
        let places = match (proved, is_known) {
            (Some(_), _) => &self.opening_proved,
            (None, true) => &self.opening_known,
            (None, false) => &self.opening,
        };
        let Ok(permit) = places.clone().try_acquire_owned() else {
            eprintln!("[PartnerIT] a WSS connection from {source} is refused: too many connections are opening");
            return;
        };
        let (links, known) = (self.links.clone(), self.known.clone());
        rt::spawn(async move {
            let opened = async {
                // Set already, unless that failed: tokio must not get a blocking socket.
                stream.set_nonblocking(true)?;
                let tcp = tokio::net::TcpStream::from_std(stream)?;
                // No Nagle delay and a small unsent-data limit, so pictures wait in the link, behind keystrokes.
                partnerit_link::tune_tcp(&tcp);
                wss::accept(tcp, counted, &tls).await
            };
            let (stream, incoming) = match tokio::time::timeout(CORE_TIME_LIMIT, opened).await {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => return eprintln!("[PartnerIT] a WSS connection from {source} ended before its link: {e}"),
                Err(_) => return eprintln!("[PartnerIT] a WSS connection from {source} ended before its link: TLS and the WebSocket took too long"),
            };
            drop(permit);
            let (r, w) = tokio::io::split(stream);
            let authenticated = move || {
                if let Some(ip) = peer {
                    known.add(ip);
                }
            };
            links.serve(r, w, incoming, authenticated).await;
        });
    }
}
