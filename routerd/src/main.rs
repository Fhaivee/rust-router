//! routerd — Rust userspace daemon for the rust-router distro.
//!
//! Milestone 1: DNS filtering forwarder (UDP) + status web UI (TCP).
//! Std-only on purpose: zero external crates keeps the Buildroot
//! cross-compile trivial and the binary small.
//!
//! Config via environment:
//!   ROUTERD_DNS_BIND   default 0.0.0.0:53
//!   ROUTERD_HTTP_BIND  default 0.0.0.0:8080
//!   ROUTERD_UPSTREAM   default 1.1.1.1:53
//!   ROUTERD_BLOCKLIST  default /etc/routerd/blocklist.txt (one domain per line)

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
struct Stats {
    queries: AtomicU64,
    blocked: AtomicU64,
    forwarded: AtomicU64,
    errors: AtomicU64,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn load_blocklist(path: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let d = line.trim().trim_start_matches("*.").to_lowercase();
            if !d.is_empty() && !d.starts_with('#') {
                set.insert(d);
            }
        }
    }
    // Built-in seed so a fresh image blocks something before first update.
    for d in ["doubleclick.net", "googlesyndication.com", "googleadservices.com"] {
        set.insert(d.to_string());
    }
    set
}

/// True if `domain` equals a blocked entry or is a subdomain of one.
fn is_blocked(domain: &str, blocklist: &HashSet<String>) -> bool {
    let mut d = domain;
    loop {
        if blocklist.contains(d) {
            return true;
        }
        match d.find('.') {
            Some(i) => d = &d[i + 1..],
            None => return false,
        }
    }
}

/// Extract the queried domain + qtype from a DNS request packet.
/// Returns (domain, qtype, question_end_offset).
fn parse_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + len]).to_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((labels.join("."), qtype, pos + 4))
}

/// Build a blocked response: NOERROR, one answer, 0.0.0.0 (A) or :: (AAAA).
/// For other qtypes, answer with no records (NODATA-style).
fn blocked_response(req: &[u8], qtype: u16, question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&req[..2]); // transaction ID
    resp.extend_from_slice(&[0x81, 0x80]); // QR=1 RD=1 RA=1, NOERROR
    resp.extend_from_slice(&[0, 1]); // QDCOUNT
    let has_answer = qtype == 1 || qtype == 28;
    resp.extend_from_slice(&[0, if has_answer { 1 } else { 0 }]); // ANCOUNT
    resp.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    resp.extend_from_slice(&req[12..question_end]); // echo question
    if has_answer {
        resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
        resp.extend_from_slice(&qtype.to_be_bytes());
        resp.extend_from_slice(&[0, 1]); // class IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        if qtype == 1 {
            resp.extend_from_slice(&[0, 4, 0, 0, 0, 0]); // 0.0.0.0
        } else {
            resp.extend_from_slice(&[0, 16]);
            resp.extend_from_slice(&[0u8; 16]); // ::
        }
    }
    resp
}

fn dns_loop(bind: &str, upstream: String, blocklist: Arc<HashSet<String>>, stats: Arc<Stats>) {
    let sock = UdpSocket::bind(bind).unwrap_or_else(|e| panic!("bind DNS {bind}: {e}"));
    println!("routerd: DNS listening on {bind}, upstream {upstream}, {} blocked domains", blocklist.len());
    let mut buf = [0u8; 2048];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let req = buf[..n].to_vec();
        let sock = sock.try_clone().expect("clone udp socket");
        let blocklist = Arc::clone(&blocklist);
        let stats = Arc::clone(&stats);
        let upstream = upstream.clone();
        std::thread::spawn(move || {
            stats.queries.fetch_add(1, Ordering::Relaxed);
            let Some((domain, qtype, qend)) = parse_question(&req) else {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if is_blocked(&domain, &blocklist) {
                stats.blocked.fetch_add(1, Ordering::Relaxed);
                let resp = blocked_response(&req, qtype, qend);
                let _ = sock.send_to(&resp, src);
                return;
            }
            // Forward raw packet upstream and relay the raw answer.
            match UdpSocket::bind("0.0.0.0:0") {
                Ok(up) => {
                    let _ = up.set_read_timeout(Some(Duration::from_secs(5)));
                    if up.send_to(&req, &upstream).is_ok() {
                        let mut rbuf = [0u8; 4096];
                        if let Ok((rn, _)) = up.recv_from(&mut rbuf) {
                            stats.forwarded.fetch_add(1, Ordering::Relaxed);
                            let _ = sock.send_to(&rbuf[..rn], src);
                            return;
                        }
                    }
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
}

fn http_loop(bind: &str, stats: Arc<Stats>, blocked_domains: usize) {
    let listener = TcpListener::bind(bind).unwrap_or_else(|e| panic!("bind HTTP {bind}: {e}"));
    println!("routerd: status UI on http://{bind}");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let stats = Arc::clone(&stats);
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            let (code, ctype, body) = if path == "/healthz" {
                ("200 OK", "text/plain", "ok\n".to_string())
            } else if path == "/api/stats" {
                (
                    "200 OK",
                    "application/json",
                    format!(
                        "{{\"queries\":{},\"blocked\":{},\"forwarded\":{},\"errors\":{},\"blocklist_size\":{}}}\n",
                        stats.queries.load(Ordering::Relaxed),
                        stats.blocked.load(Ordering::Relaxed),
                        stats.forwarded.load(Ordering::Relaxed),
                        stats.errors.load(Ordering::Relaxed),
                        blocked_domains
                    ),
                )
            } else {
                (
                    "200 OK",
                    "text/html",
                    format!(
                        "<!doctype html><title>rust-router</title>\
                         <h1>rust-router</h1><p>routerd {} — Rust userspace</p>\
                         <ul><li>DNS queries: {}</li><li>Blocked: {}</li>\
                         <li>Forwarded: {}</li><li>Errors: {}</li>\
                         <li>Blocklist size: {}</li></ul>",
                        env!("CARGO_PKG_VERSION"),
                        stats.queries.load(Ordering::Relaxed),
                        stats.blocked.load(Ordering::Relaxed),
                        stats.forwarded.load(Ordering::Relaxed),
                        stats.errors.load(Ordering::Relaxed),
                        blocked_domains
                    ),
                )
            };
            let resp = format!(
                "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
    }
}

fn main() {
    let dns_bind = env_or("ROUTERD_DNS_BIND", "0.0.0.0:53");
    let http_bind = env_or("ROUTERD_HTTP_BIND", "0.0.0.0:8080");
    let upstream = env_or("ROUTERD_UPSTREAM", "1.1.1.1:53");
    let blocklist_path = env_or("ROUTERD_BLOCKLIST", "/etc/routerd/blocklist.txt");

    let blocklist = Arc::new(load_blocklist(&blocklist_path));
    let stats = Arc::new(Stats::default());
    let blocked_domains = blocklist.len();

    let http_stats = Arc::clone(&stats);
    std::thread::spawn(move || http_loop(&http_bind, http_stats, blocked_domains));
    dns_loop(&dns_bind, upstream, blocklist, stats);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> HashSet<String> {
        ["doubleclick.net".to_string(), "ads.example.com".to_string()]
            .into_iter()
            .collect()
    }

    #[test]
    fn blocks_exact_and_subdomains() {
        assert!(is_blocked("doubleclick.net", &list()));
        assert!(is_blocked("pagead.doubleclick.net", &list()));
        assert!(is_blocked("ads.example.com", &list()));
    }

    #[test]
    fn allows_others() {
        assert!(!is_blocked("google.com", &list()));
        assert!(!is_blocked("example.com", &list()));
        assert!(!is_blocked("notdoubleclick.net", &list()));
    }

    #[test]
    fn parses_question() {
        // ID=0x1234, RD, QD=1, "google.com" A IN
        let pkt: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            6, b'g', b'o', b'o', b'g', b'l', b'e',
            3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        let (domain, qtype, _) = parse_question(pkt).unwrap();
        assert_eq!(domain, "google.com");
        assert_eq!(qtype, 1);
    }

    #[test]
    fn blocked_response_is_zero_ip() {
        let pkt: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            11, b'd', b'o', b'u', b'b', b'l', b'e', b'c', b'l', b'i', b'c', b'k',
            3, b'n', b'e', b't', 0, 0, 1, 0, 1,
        ];
        let (_, qtype, qend) = parse_question(pkt).unwrap();
        let resp = blocked_response(pkt, qtype, qend);
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // ID preserved
        assert_eq!(&resp[resp.len() - 4..], &[0, 0, 0, 0]); // 0.0.0.0
    }
}
