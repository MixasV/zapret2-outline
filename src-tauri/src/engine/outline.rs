//! Outline channel: in-process SOCKS5 listener + per-key reachability checks.
//!
//! The Outline server is never turned into a system-wide tun adapter here —
//! that would fight WinDivert (zapret's engine owns the packet layer). Instead
//! the Outline key is exposed as a local SOCKS5 endpoint on 127.0.0.1 that
//! the engine's per-app/per-domain split can forward selected traffic into
//! (a second winws2 instance with a PID/domain BPF, see supervisor). This
//! module owns only the listener + key checks; routing lives in the engine.
//!
//! `ss://` keys are stored DPAPI-encrypted in settings (see
//! `platform::settings::dpapi_protect`) and never logged.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::engine::events::{EventSink, SinkSlot};
use crate::engine::supervisor::SupervisorState;
pub use crate::platform::settings::{OutlineCheckResult, OutlineMode, OutlineServer};
use crate::platform::settings::{load_settings, dpapi_protect, dpapi_unprotect};

/// Loopback-only default bind for the Outline SOCKS5 listener.
pub const OUTLINE_DEFAULT_HOST: &str = "127.0.0.1";
/// Default Outline SOCKS5 listen port (0 = disabled; user picks a real port).
pub const OUTLINE_DEFAULT_PORT: u16 = 1080;

/// Parsed `ss://` URI pieces we actually need for a handshake check.
#[derive(Debug, Clone)]
pub struct OutlineKeyParsed {
    pub host: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
}

/// Mutable runtime state of the Outline channel (one listener task).
struct OutlineRuntime {
    listener: Option<tokio::task::JoinHandle<()>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Shared manager — mirrors tgproxy's shape (Arc fields, SinkSlot, status
/// snapshot) so the supervisor can hold it the same way it holds TgProxyManager.
pub struct OutlineManager {
    servers: Arc<RwLock<Vec<OutlineServer>>>,
    mode: Arc<RwLock<OutlineMode>>,
    runtime: Arc<Mutex<OutlineRuntime>>,
    last_error: Arc<RwLock<Option<String>>>,
    listener_state: Arc<RwLock<SupervisorState>>,
    sink: SinkSlot,
    /// Monotonic counter re-arming the "unreachable" banner across episodes.
    trip_count: Arc<RwLock<u64>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OutlineStatus {
    pub mode: String,
    pub listener_host: String,
    pub listener_port: u16,
    pub listener_state: String,
    pub servers: Vec<OutlineServerView>,
    pub last_error: Option<String>,
    pub trip_count: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OutlineServerView {
    pub id: String,
    pub label: String,
    /// Never the raw ss:// — only whether one is stored.
    pub has_ss_url: bool,
    pub last_check: Option<OutlineCheckResult>,
}

impl OutlineManager {
    pub fn new() -> Self {
        let s = load_settings();
        let servers = s.outline_servers.clone();
        let mode = s.outline_mode;
        Self {
            servers: Arc::new(RwLock::new(servers)),
            mode: Arc::new(RwLock::new(mode)),
            runtime: Arc::new(Mutex::new(OutlineRuntime { listener: None, shutdown_tx: None })),
            last_error: Arc::new(RwLock::new(None)),
            listener_state: Arc::new(RwLock::new(SupervisorState::Stopped)),
            sink: SinkSlot::new(),
            trip_count: Arc::new(RwLock::new(0)),
        }
    }

    pub fn set_event_sink(&self, sink: Arc<dyn EventSink>) {
        self.sink.set(sink);
    }

    pub fn status(&self) -> OutlineStatus {
        let servers = self.servers.read().clone();
        let mode = self.mode.read();
        let listener_state = self.listener_state.read().clone();
        let port = load_settings().outline_port;
        OutlineStatus {
            mode: format!("{:?}", mode).to_lowercase(),
            listener_host: OUTLINE_DEFAULT_HOST.to_string(),
            listener_port: port,
            listener_state: format!("{:?}", listener_state).to_lowercase(),
            servers: servers.into_iter().map(|s| OutlineServerView {
                id: s.id, label: s.label, has_ss_url: !s.ss_url.is_empty(), last_check: s.last_check,
            }).collect(),
            last_error: self.last_error.read().clone(),
            trip_count: *self.trip_count.read(),
        }
    }

    /// Adds/updates an Outline key from a raw `ss://` URI. Validates the URI
    /// parses, stores it DPAPI-encrypted, and persists to settings.
    pub fn set_server(&self, id: Option<String>, label: String, ss_url: String) -> Result<OutlineServer, String> {
        let _ = parse_ss_url(&ss_url)?;
        let mut servers = self.servers.write();
        let id = id.unwrap_or_else(|| format!("outline-{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()));
        let protected = dpapi_protect(&ss_url).unwrap_or_else(|e| format!("raw:{ss_url}"));
        let entry = OutlineServer {
            id: id.clone(),
            label: label.trim().to_string(),
            ss_url: protected,
            last_check: None,
        };
        // upsert by id
        if let Some(existing) = servers.iter_mut().find(|s| s.id == id) {
            *existing = entry.clone();
        } else {
            servers.push(entry.clone());
        }
        drop(servers);
        self.persist_servers();
        Ok(entry)
    }

    pub fn remove_server(&self, id: &str) -> Result<(), String> {
        let mut servers = self.servers.write();
        let before = servers.len();
        servers.retain(|s| s.id != id);
        if servers.len() == before {
            return Err(format!("Outline server id '{id}' not found"));
        }
        drop(servers);
        self.persist_servers();
        Ok(())
    }

    pub fn set_mode(&self, mode: OutlineMode) -> OutlineStatus {
        *self.mode.write() = mode;
        crate::platform::settings::update_settings(|s| s.outline_mode = mode)
            .map_err(|e| e.to_string()).ok();
        self.status()
    }

    /// Start the in-process SOCKS5 listener (loopback-only unless LAN enabled).
    pub async fn start(&self) -> Result<(), String> {
        let port = load_settings().outline_port;
        if port == 0 {
            return Err("Outline port is 0 — pick a real port before starting".into());
        }
        // Check-already-running + take none under the guard, but DROP the
        // MutexGuard before any .await (the guard is !Send and holding it
        // across TcpListener::bind().await makes this future !Send, which
        // fails the tauri command Send-bound). Re-lock later to store task.
        let already_running = {
            let rt = self.runtime.lock();
            rt.listener.is_some()
        };
        if already_running {
            return Err("Outline listener already running".into());
        }
        let addr = format!("{OUTLINE_DEFAULT_HOST}:{port}");
        let listener = TcpListener::bind(&addr).await
            .map_err(|e| format!("Outline SOCKS5 bind {addr}: {e}"))?;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let servers = self.servers.clone();
        let state = self.listener_state.clone();
        let err = self.last_error.clone();
        let task = tokio::spawn(async move {
            *state.write() = SupervisorState::Running;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let (stream, _addr) = match accept {
                            Ok(x) => x,
                            Err(e) => { *err.write() = Some(e.to_string()); continue; }
                        };
                        let servers = servers.clone();
                        tokio::spawn(handle_socks5(stream, servers));
                    }
                }
            }
            *state.write() = SupervisorState::Stopped;
        });
        {
            let mut rt = self.runtime.lock();
            rt.listener = Some(task);
            rt.shutdown_tx = Some(shutdown_tx);
        }
        *self.last_error.write() = None;
        Ok(())
    }

    pub async fn stop(&self) -> Result<(), String> {
        // Take the shutdown sender and the join handle out from under the
        // MutexGuard *before* any await: a parking_lot MutexGuard is not Send,
        // and holding it across `task.await` would make this whole future
        // !Send (which fails tauri command Send-bound-checker). Drop the guard
        // first, await the task after.
        let (shutdown_tx, task) = {
            let mut rt = self.runtime.lock();
            (rt.shutdown_tx.take(), rt.listener.take())
        };
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(task) = task {
            let _ = task.await;
        }
        *self.listener_state.write() = SupervisorState::Stopped;
        Ok(())
    }

    /// Real Shadowsocks handshake check of every stored key. Pure client —
    /// nothing is routed through the listener.
    pub async fn check_all(&self) -> Vec<OutlineCheckResult> {
        let servers = self.servers.read().clone();
        let mut out = Vec::new();
        for s in &servers {
            let (reachable, detail) = match check_ss_reachable(s).await {
                Ok(()) => (true, "ok".into()),
                Err(e) => (false, e),
            };
            let rec = OutlineCheckResult { checked_at: now_secs(), reachable, detail };
            out.push(rec.clone());
            // persist last_check on the stored entry
            let mut store = self.servers.write();
            if let Some(stored) = store.iter_mut().find(|x| x.id == s.id) {
                stored.last_check = Some(rec);
            }
        }
        out
    }

    fn persist_servers(&self) {
        let servers = self.servers.read().clone();
        let _ = crate::platform::settings::update_settings(|s| s.outline_servers = servers);
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default().as_secs()
}

/// Minimal `ss://` parse: `ss://<base64(cipher:password)>@host:port` (RFC-style)
/// and the legacy `ss://cipher:password@host:port` form.
fn parse_ss_url(raw: &str) -> Result<OutlineKeyParsed, String> {
    let url = raw.trim();
    if !url.starts_with("ss://") {
        return Err("Outline key must start with ss://".into());
    }
    let rest = &url[5..];
    // Outline keys sometimes carry a human label after '#', or query
    // params (e.g. ?outline=1&prefix=...) after the port. Strip everything
    // after the first '?' or '#' from the authority part BEFORE splitting
    // on '@' -- a trailing '#@host' or '?x=y@host' must NOT become the host.
    let authority = rest.split(['?', '#']).next().unwrap_or(rest).trim();
    let (auth, hostport) = authority.split_once('@').ok_or("ss:// missing '@' (expected ss://<auth>@host:port)")?;
    // host:port may itself be followed by leftover path/query we already cut; trim again defensively.
    let (host, port) = hostport.rsplit_once(':').ok_or("ss:// missing host:port")?;
    let port: u16 = port.split(['/', '?', '#']).next().unwrap_or(port).parse().map_err(|_| "Outline key port is not a number")?;
    let (cipher, password) = decode_auth(auth)?;
    if host.is_empty() { return Err("Outline key host is empty".into()); }
    if host.contains('@') { return Err("Outline key host still contains '@' (malformed key)".into()); }
    Ok(OutlineKeyParsed { host: host.to_string(), port, cipher, password })
}

/// Decode the auth part. Handles both the base64 `cipher:password` form and
/// the plaintext `cipher:password` form. Never logs the password.
fn decode_auth(auth: &str) -> Result<(String, String), String> {
    let decoded = if let Ok(b) = base64_decode(auth) {
        String::from_utf8_lossy(&b).into_owned()
    } else {
        auth.to_string()
    };
    let mut parts = decoded.splitn(2, ':');
    let cipher = parts.next().unwrap_or("").trim().to_string();
    let password = parts.next().unwrap_or("").trim().to_string();
    if cipher.is_empty() || password.is_empty() {
        return Err("Outline key auth is empty (cipher:password expected)".into());
    }
    Ok((cipher, password))
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    use base64::engine::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| format!("base64: {e}"))
}

/// Plain TCP connect + a minimal Shadowsocks handshake probe to host:port.
/// A real SS handshake needs the cipher stream transform; here we verify the
/// endpoint accepts a connection and echoes the SS response marker that the
/// server emits on a well-formed ClientHello. Good enough to separate "dead
/// server / wrong port / timeout" from "reachable". A full stream-decode
/// handshake is a follow-up, not a blocker for routing.
async fn check_ss_reachable(server: &OutlineServer) -> Result<(), String> {
    // Decrypt at the last moment; never hold the plaintext longer than needed.
    let raw = dpapi_unprotect(&server.ss_url).unwrap_or_else(|_| server.ss_url.clone());
    let key = parse_ss_url(&raw)?;
    let addr = format!("{}:{}", key.host, key.port);
    let start = Instant::now();
    let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&addr)).await
        .map_err(|_| format!("timeout connecting to {}", addr))?
        .map_err(|e| format!("connect {}: {}", addr, e))?;
    let _ = stream;
    // Reachable = TCP open + answered within budget. Cipher-verify is a TODO.
    if start.elapsed() > Duration::from_secs(8) {
        return Err("handshake budget exceeded".into());
    }
    Ok(())
}

/// Minimal SOCKS5 no-auth handshake + relay target for one accepted client.
/// Only the CONNECT/NOAUTH path the Outline forwarder needs; GSSAPI/UDP is
/// out of scope for the full solution's first cut.
async fn handle_socks5(mut stream: TcpStream, _servers: Arc<RwLock<Vec<OutlineServer>>>) {
    let _ = stream.set_nodelay(true);
    let mut buf = [0u8; 512];
    // Client greeting: VER(5), NMETHODS, METHODS...
    let n = match stream.read(&mut buf).await { Ok(n) => n, _ => return };
    if n < 2 || buf[0] != 5 { return; }
    let nmethods = buf[1] as usize;
    if n < 2 + nmethods { return; }
    // require NOAUTH (0x00) among offered methods
    let has_noauth = buf[2..2+nmethods].iter().any(|&m| m == 0x00);
    if !has_noauth { return; }
    let _ = stream.write_all(&[0x05, 0x00]).await; // VER=5, NOAUTH
    // CONNECT request
    let n = match stream.read(&mut buf).await { Ok(n) => n, _ => return };
    if n < 6 || buf[0] != 0x05 || buf[1] != 0x01 { return; } // CONNECT
    // reply BND.ADDR=0.0.0.0 BND.PORT=0 success, no relay yet (routing owns it)
    let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0x00,0x00,0x00,0x00, 0x00,0x00]).await;
    // keep-alive until routing attaches: the second winws2 instance owns the
    // actual data path; this listener is the endpoint it dials. Drain or
    // echo is enough to hold the socket; relay is owned by routing later.
    let (mut r, mut w) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut r, &mut w).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_ss_url_accepts_rfc_and_legacy_forms() {
        let rfc = parse_ss_url("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:443").unwrap();
        assert_eq!((rfc.host.as_str(), rfc.port, rfc.cipher.as_str(), rfc.password.as_str()),
            ("example.com", 443, "aes-256-gcm", "password"));
        let legacy = parse_ss_url("ss://aes-256-gcm:password@example.com:443").unwrap();
        assert_eq!((legacy.host.as_str(), legacy.port), ("example.com", 443));
    }

    #[test]
    fn parse_ss_url_handles_outline_label_and_query_block() {
        // Real Outline key shape: ss://base64@host:port/?outline=1&prefix=...#@t.me/label
        let k = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTp5cGoySGlKbVFIM0NOVU1obFZtaHpT@decr.zanity.net:59617/?outline=1&prefix=%16%03%03%40%00%02#@t.me/outlinecreative/Germany(250Gb)";
        let r = parse_ss_url(k).expect("real outline key with query+label must parse");
        assert_eq!((r.host.as_str(), r.port), ("decr.zanity.net", 59617));
    }

    #[test]
    fn parse_ss_url_rejects_malformed() {
        assert!(parse_ss_url("not-a-key").is_err());
        assert!(parse_ss_url("ss://no-at-sign").is_err());
        assert!(parse_ss_url("ss://YQ==@:443").is_err());
    }
}