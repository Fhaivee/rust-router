//! routerd — Rust userspace daemon for the rust-router distro.
//!
//! DNS filtering forwarder (UDP) + DHCPv4 server (UDP) + status web
//! UI (TCP). Std-only on purpose: zero external crates keeps the
//! Buildroot cross-compile trivial and the binary small.
//!
//! Config via environment:
//!   ROUTERD_DNS_BIND        default 0.0.0.0:53
//!   ROUTERD_HTTP_BIND       default 0.0.0.0:8080
//!   ROUTERD_UPSTREAM        default 1.1.1.1:53
//!   ROUTERD_BLOCKLIST       default /etc/routerd/blocklist.txt (one domain per line)
//!   ROUTERD_DHCP_BIND       default 0.0.0.0:67 ("off" disables DHCP)
//!   ROUTERD_LAN_IP          default 192.168.50.1 (gateway/DNS/server-id)
//!   ROUTERD_DHCP_POOL_START default 192.168.50.100
//!   ROUTERD_DHCP_POOL_END   default 192.168.50.200
//!   ROUTERD_DHCP_LEASE_SECS default 43200 (12h)
//!   ROUTERD_DHCP_IFACE     default eth1 ("any" = no device bind)

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Stats {
    queries: AtomicU64,
    blocked: AtomicU64,
    forwarded: AtomicU64,
    errors: AtomicU64,
    dhcp_offers: AtomicU64,
    dhcp_acks: AtomicU64,
    dhcp_naks: AtomicU64,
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

// ---------------------------------------------------------------- DHCPv4

const DHCP_MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_DECLINE: u8 = 4;
const MSG_ACK: u8 = 5;
const MSG_NAK: u8 = 6;
const MSG_RELEASE: u8 = 7;
const MSG_INFORM: u8 = 8;
/// How long an OFFER reserves its address while waiting for REQUEST.
const OFFER_RESERVE: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct DhcpConfig {
    lan_ip: Ipv4Addr,
    pool_start: Ipv4Addr,
    pool_end: Ipv4Addr,
    lease_secs: u32,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        DhcpConfig {
            lan_ip: Ipv4Addr::new(192, 168, 50, 1),
            pool_start: Ipv4Addr::new(192, 168, 50, 100),
            pool_end: Ipv4Addr::new(192, 168, 50, 200),
            lease_secs: 12 * 3600,
        }
    }
}

impl DhcpConfig {
    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let (ip, lo, hi) = (
            u32::from(ip),
            u32::from(self.pool_start),
            u32::from(self.pool_end),
        );
        ip >= lo && ip <= hi && ip != u32::from(self.lan_ip)
    }
    fn broadcast(&self) -> Ipv4Addr {
        // /24 LAN for now; mask option below matches.
        let o = self.lan_ip.octets();
        Ipv4Addr::new(o[0], o[1], o[2], 255)
    }
}

#[derive(Clone)]
struct Lease {
    ip: Ipv4Addr,
    expires: Instant,
}

type Leases = HashMap<[u8; 6], Lease>;

struct DhcpRequest {
    msg_type: u8,
    xid: [u8; 4],
    flags: u16,
    ciaddr: Ipv4Addr,
    giaddr: [u8; 4],
    chaddr: [u8; 16],
    mac: [u8; 6],
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
}

/// Parse a BOOTREQUEST. Returns None for anything we should ignore:
/// replies, truncated packets, bad magic cookie, no message type.
fn parse_dhcp(pkt: &[u8]) -> Option<DhcpRequest> {
    if pkt.len() < 240 || pkt[0] != 1 {
        return None; // too short, or not BOOTREQUEST
    }
    if pkt[236..240] != DHCP_MAGIC {
        return None;
    }
    let mut msg_type = None;
    let mut requested_ip = None;
    let mut server_id = None;
    let mut pos = 240;
    while pos < pkt.len() {
        let code = pkt[pos];
        pos += 1;
        if code == 0 {
            continue; // pad
        }
        if code == 255 {
            break; // end
        }
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        let data = pkt.get(pos..pos + len)?;
        pos += len;
        match code {
            53 if len >= 1 => msg_type = Some(data[0]),
            50 if len == 4 => requested_ip = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            54 if len == 4 => server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            _ => {}
        }
    }
    let mut chaddr = [0u8; 16];
    chaddr.copy_from_slice(&pkt[28..44]);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&chaddr[..6]);
    let mut giaddr = [0u8; 4];
    giaddr.copy_from_slice(&pkt[24..28]);
    Some(DhcpRequest {
        msg_type: msg_type?,
        xid: [pkt[4], pkt[5], pkt[6], pkt[7]],
        flags: u16::from_be_bytes([pkt[10], pkt[11]]),
        ciaddr: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        giaddr,
        chaddr,
        mac,
        requested_ip,
        server_id,
    })
}

/// True if some *other* MAC holds an unexpired lease on `ip`.
fn ip_taken(leases: &Leases, ip: Ipv4Addr, mac: &[u8; 6], now: Instant) -> bool {
    leases
        .iter()
        .any(|(m, l)| m != mac && l.ip == ip && l.expires > now)
}

/// Pick an address for `mac`: its previous lease if still usable,
/// else the first free address in the pool.
fn allocate(cfg: &DhcpConfig, leases: &Leases, mac: &[u8; 6], now: Instant) -> Option<Ipv4Addr> {
    if let Some(l) = leases.get(mac) {
        if cfg.in_pool(l.ip) && !ip_taken(leases, l.ip, mac, now) {
            return Some(l.ip);
        }
    }
    let (lo, hi) = (u32::from(cfg.pool_start), u32::from(cfg.pool_end));
    (lo..=hi)
        .map(Ipv4Addr::from)
        .find(|&ip| cfg.in_pool(ip) && !ip_taken(leases, ip, mac, now))
}

fn build_reply(cfg: &DhcpConfig, req: &DhcpRequest, msg_type: u8, yiaddr: Ipv4Addr) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 2; // BOOTREPLY
    pkt[1] = 1; // htype ethernet
    pkt[2] = 6; // hlen
    pkt[4..8].copy_from_slice(&req.xid);
    pkt[10..12].copy_from_slice(&req.flags.to_be_bytes());
    pkt[12..16].copy_from_slice(&req.ciaddr.octets());
    pkt[16..20].copy_from_slice(&yiaddr.octets());
    pkt[20..24].copy_from_slice(&cfg.lan_ip.octets()); // siaddr
    pkt[24..28].copy_from_slice(&req.giaddr);
    pkt[28..44].copy_from_slice(&req.chaddr);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC);

    let mut opt = |code: u8, data: &[u8]| {
        pkt.push(code);
        pkt.push(data.len() as u8);
        pkt.extend_from_slice(data);
    };
    opt(53, &[msg_type]);
    opt(54, &cfg.lan_ip.octets()); // server identifier
    if msg_type != MSG_NAK && !yiaddr.is_unspecified() {
        // Lease options only make sense when an address is granted.
        // (INFORM gets an ACK with no lease; yiaddr stays 0.0.0.0.)
        opt(51, &cfg.lease_secs.to_be_bytes());
        opt(58, &(cfg.lease_secs / 2).to_be_bytes()); // renewal T1
        opt(59, &(cfg.lease_secs * 7 / 8).to_be_bytes()); // rebinding T2
    }
    if msg_type != MSG_NAK {
        opt(1, &[255, 255, 255, 0]); // subnet mask /24
        opt(3, &cfg.lan_ip.octets()); // router
        opt(6, &cfg.lan_ip.octets()); // DNS server (routerd itself)
        opt(28, &cfg.broadcast().octets());
    }
    pkt.push(255); // end
    pkt.resize(300, 0); // BOOTP minimum size clients expect
    pkt
}

/// Handle one DHCP packet. Returns (reply packet, reply message type)
/// or None when no reply should be sent.
fn handle_dhcp(
    cfg: &DhcpConfig,
    leases: &mut Leases,
    pkt: &[u8],
    now: Instant,
) -> Option<(Vec<u8>, u8)> {
    let req = parse_dhcp(pkt)?;
    // Drop long-expired leases for other MACs so the table stays small.
    // Keep this MAC's entry even if expired: allocate() reuses its IP.
    leases.retain(|m, l| *m == req.mac || l.expires > now);

    match req.msg_type {
        MSG_DISCOVER => {
            let ip = allocate(cfg, leases, &req.mac, now)?;
            // Reserve briefly; never shorten an existing longer lease.
            let reserve_until = now + OFFER_RESERVE;
            let entry = leases.entry(req.mac).or_insert(Lease {
                ip,
                expires: reserve_until,
            });
            entry.ip = ip;
            if entry.expires < reserve_until {
                entry.expires = reserve_until;
            }
            Some((build_reply(cfg, &req, MSG_OFFER, ip), MSG_OFFER))
        }
        MSG_REQUEST => {
            // Client selected a different server: stay silent.
            if let Some(sid) = req.server_id {
                if sid != cfg.lan_ip {
                    return None;
                }
            }
            let wanted = req
                .requested_ip
                .or(if req.ciaddr.is_unspecified() {
                    None
                } else {
                    Some(req.ciaddr)
                })
                .or_else(|| leases.get(&req.mac).map(|l| l.ip));
            let nak = || Some((build_reply(cfg, &req, MSG_NAK, Ipv4Addr::UNSPECIFIED), MSG_NAK));
            let Some(ip) = wanted else { return nak() };
            if !cfg.in_pool(ip) || ip_taken(leases, ip, &req.mac, now) {
                return nak();
            }
            leases.insert(
                req.mac,
                Lease {
                    ip,
                    expires: now + Duration::from_secs(cfg.lease_secs as u64),
                },
            );
            Some((build_reply(cfg, &req, MSG_ACK, ip), MSG_ACK))
        }
        MSG_RELEASE | MSG_DECLINE => {
            leases.remove(&req.mac);
            None
        }
        MSG_INFORM => Some((
            build_reply(cfg, &req, MSG_ACK, Ipv4Addr::UNSPECIFIED),
            MSG_ACK,
        )),
        _ => None,
    }
}

/// Bind a socket to one network device (SO_BINDTODEVICE).
/// Without this, broadcast DHCP replies leave via the default-route
/// interface (WAN) instead of the LAN the client is on — found by the
/// two-VM QEMU boot test, 2026-12-25. Std-only: setsockopt via libc,
/// which is linked anyway; no external crate needed.
#[cfg(target_os = "linux")]
fn bind_to_device(sock: &UdpSocket, iface: &str) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, val: *const u8, len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_BINDTODEVICE: i32 = 25;
    let rc = unsafe {
        setsockopt(sock.as_raw_fd(), SOL_SOCKET, SO_BINDTODEVICE,
                   iface.as_ptr(), iface.len() as u32)
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn dhcp_loop(bind: &str, cfg: DhcpConfig, stats: Arc<Stats>) {
    let sock = UdpSocket::bind(bind).unwrap_or_else(|e| panic!("bind DHCP {bind}: {e}"));
    let _ = sock.set_broadcast(true);
    let iface = env_or("ROUTERD_DHCP_IFACE", "eth1");
    if iface != "any" {
        match bind_to_device(&sock, &iface) {
            Ok(()) => println!("routerd: DHCP bound to device {iface}"),
            Err(e) => eprintln!("routerd: WARNING SO_BINDTODEVICE {iface}: {e} (replies may leave via wrong interface)"),
        }
    }
    println!(
        "routerd: DHCP listening on {bind}, pool {}-{}, lease {}s, gateway/DNS {}",
        cfg.pool_start, cfg.pool_end, cfg.lease_secs, cfg.lan_ip
    );
    let leases: Mutex<Leases> = Mutex::new(HashMap::new());
    let mut buf = [0u8; 2048];
    loop {
        let (n, _src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let pkt = &buf[..n];
        let reply = {
            let mut leases = leases.lock().unwrap();
            handle_dhcp(&cfg, &mut leases, pkt, Instant::now())
        };
        let Some((reply, msg_type)) = reply else { continue };
        match msg_type {
            MSG_OFFER => stats.dhcp_offers.fetch_add(1, Ordering::Relaxed),
            MSG_ACK => stats.dhcp_acks.fetch_add(1, Ordering::Relaxed),
            MSG_NAK => stats.dhcp_naks.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
        // Broadcast unless the client already has an address (ciaddr)
        // and did not set the broadcast flag — then unicast to it.
        let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let broadcast_flag = pkt[10] & 0x80 != 0;
        let dest = if !ciaddr.is_unspecified() && !broadcast_flag {
            format!("{ciaddr}:68")
        } else {
            "255.255.255.255:68".to_string()
        };
        let _ = sock.send_to(&reply, dest);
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
                        "{{\"queries\":{},\"blocked\":{},\"forwarded\":{},\"errors\":{},\"blocklist_size\":{},\"dhcp_offers\":{},\"dhcp_acks\":{},\"dhcp_naks\":{}}}\n",
                        stats.queries.load(Ordering::Relaxed),
                        stats.blocked.load(Ordering::Relaxed),
                        stats.forwarded.load(Ordering::Relaxed),
                        stats.errors.load(Ordering::Relaxed),
                        blocked_domains,
                        stats.dhcp_offers.load(Ordering::Relaxed),
                        stats.dhcp_acks.load(Ordering::Relaxed),
                        stats.dhcp_naks.load(Ordering::Relaxed)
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
                         <li>Blocklist size: {}</li>\
                         <li>DHCP offers: {}</li><li>DHCP acks: {}</li>\
                         <li>DHCP naks: {}</li></ul>",
                        env!("CARGO_PKG_VERSION"),
                        stats.queries.load(Ordering::Relaxed),
                        stats.blocked.load(Ordering::Relaxed),
                        stats.forwarded.load(Ordering::Relaxed),
                        stats.errors.load(Ordering::Relaxed),
                        blocked_domains,
                        stats.dhcp_offers.load(Ordering::Relaxed),
                        stats.dhcp_acks.load(Ordering::Relaxed),
                        stats.dhcp_naks.load(Ordering::Relaxed)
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

    let dhcp_bind = env_or("ROUTERD_DHCP_BIND", "0.0.0.0:67");
    if dhcp_bind != "off" {
        let mut cfg = DhcpConfig::default();
        let set_ip = |key: &str, slot: &mut Ipv4Addr| {
            if let Ok(v) = std::env::var(key) {
                match v.parse() {
                    Ok(ip) => *slot = ip,
                    Err(_) => eprintln!("routerd: ignoring invalid {key}={v:?}"),
                }
            }
        };
        set_ip("ROUTERD_LAN_IP", &mut cfg.lan_ip);
        set_ip("ROUTERD_DHCP_POOL_START", &mut cfg.pool_start);
        set_ip("ROUTERD_DHCP_POOL_END", &mut cfg.pool_end);
        if let Ok(v) = std::env::var("ROUTERD_DHCP_LEASE_SECS") {
            match v.parse() {
                Ok(secs) => cfg.lease_secs = secs,
                Err(_) => eprintln!("routerd: ignoring invalid ROUTERD_DHCP_LEASE_SECS={v:?}"),
            }
        }
        let dhcp_stats = Arc::clone(&stats);
        std::thread::spawn(move || dhcp_loop(&dhcp_bind, cfg, dhcp_stats));
    } else {
        println!("routerd: DHCP disabled (ROUTERD_DHCP_BIND=off)");
    }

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

    // ---- DHCP ----

    fn dhcp_pkt(msg_type: u8, mac: [u8; 6], requested: Option<Ipv4Addr>) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1; // ethernet
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        pkt[10] = 0x80; // broadcast flag
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC);
        pkt.extend_from_slice(&[53, 1, msg_type]);
        if let Some(ip) = requested {
            pkt.extend_from_slice(&[50, 4]);
            pkt.extend_from_slice(&ip.octets());
        }
        pkt.push(255);
        pkt
    }

    fn reply_option(pkt: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut pos = 240;
        while pos < pkt.len() {
            let c = pkt[pos];
            pos += 1;
            if c == 0 {
                continue;
            }
            if c == 255 {
                return None;
            }
            let len = pkt[pos] as usize;
            pos += 1;
            if c == code {
                return Some(pkt[pos..pos + len].to_vec());
            }
            pos += len;
        }
        None
    }

    fn yiaddr(pkt: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])
    }

    #[test]
    fn dhcp_discover_gets_offer() {
        let cfg = DhcpConfig::default();
        let mut leases = Leases::new();
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let pkt = dhcp_pkt(MSG_DISCOVER, mac, None);
        // Parser sees it as a DISCOVER from that MAC.
        let req = parse_dhcp(&pkt).unwrap();
        assert_eq!(req.msg_type, MSG_DISCOVER);
        assert_eq!(req.mac, mac);

        let (reply, msg) = handle_dhcp(&cfg, &mut leases, &pkt, Instant::now()).unwrap();
        assert_eq!(msg, MSG_OFFER);
        assert_eq!(reply[0], 2); // BOOTREPLY
        assert_eq!(yiaddr(&reply), Ipv4Addr::new(192, 168, 50, 100)); // pool start
        assert_eq!(reply_option(&reply, 53), Some(vec![MSG_OFFER]));
        assert_eq!(reply_option(&reply, 54), Some(vec![192, 168, 50, 1])); // server id
        assert_eq!(reply_option(&reply, 3), Some(vec![192, 168, 50, 1])); // router
        assert_eq!(reply_option(&reply, 6), Some(vec![192, 168, 50, 1])); // DNS
        assert_eq!(reply_option(&reply, 1), Some(vec![255, 255, 255, 0])); // mask
        assert_eq!(
            reply_option(&reply, 51),
            Some((12 * 3600u32).to_be_bytes().to_vec())
        );
    }

    #[test]
    fn dhcp_request_acks_and_reuses_lease() {
        let cfg = DhcpConfig::default();
        let mut leases = Leases::new();
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        let now = Instant::now();
        let (offer, _) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_DISCOVER, mac, None), now).unwrap();
        let offered = yiaddr(&offer);

        let (ack, msg) = handle_dhcp(
            &cfg,
            &mut leases,
            &dhcp_pkt(MSG_REQUEST, mac, Some(offered)),
            now,
        )
        .unwrap();
        assert_eq!(msg, MSG_ACK);
        assert_eq!(yiaddr(&ack), offered);

        // Same MAC discovers again later: same address back.
        let (offer2, _) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_DISCOVER, mac, None), now).unwrap();
        assert_eq!(yiaddr(&offer2), offered);
    }

    #[test]
    fn dhcp_request_for_taken_or_out_of_pool_ip_naks() {
        let cfg = DhcpConfig::default();
        let mut leases = Leases::new();
        let now = Instant::now();
        let mac_a = [0xaa, 0, 0, 0, 0, 1];
        let mac_b = [0xaa, 0, 0, 0, 0, 2];
        let ip = Ipv4Addr::new(192, 168, 50, 100);
        // A leases .100.
        let (_, msg) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_REQUEST, mac_a, Some(ip)), now).unwrap();
        assert_eq!(msg, MSG_ACK);
        // B asks for the same address: NAK.
        let (_, msg) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_REQUEST, mac_b, Some(ip)), now).unwrap();
        assert_eq!(msg, MSG_NAK);
        // B asks outside the pool: NAK.
        let (_, msg) = handle_dhcp(
            &cfg,
            &mut leases,
            &dhcp_pkt(MSG_REQUEST, mac_b, Some(Ipv4Addr::new(192, 168, 50, 50))),
            now,
        )
        .unwrap();
        assert_eq!(msg, MSG_NAK);
        // B discovers instead: gets a different, free address.
        let (offer, msg) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_DISCOVER, mac_b, None), now).unwrap();
        assert_eq!(msg, MSG_OFFER);
        assert_ne!(yiaddr(&offer), ip);
    }

    #[test]
    fn dhcp_release_frees_and_inform_acks_without_lease() {
        let cfg = DhcpConfig::default();
        let mut leases = Leases::new();
        let now = Instant::now();
        let mac = [0xaa, 0, 0, 0, 0, 3];
        let ip = Ipv4Addr::new(192, 168, 50, 100);
        handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_REQUEST, mac, Some(ip)), now).unwrap();
        assert!(handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_RELEASE, mac, None), now).is_none());
        assert!(leases.is_empty());

        let (ack, msg) =
            handle_dhcp(&cfg, &mut leases, &dhcp_pkt(MSG_INFORM, mac, None), now).unwrap();
        assert_eq!(msg, MSG_ACK);
        assert_eq!(yiaddr(&ack), Ipv4Addr::UNSPECIFIED);
        assert_eq!(reply_option(&ack, 51), None); // no lease time on INFORM
        assert_eq!(reply_option(&ack, 6), Some(vec![192, 168, 50, 1]));
        assert!(leases.is_empty());
    }

    #[test]
    fn dhcp_ignores_garbage() {
        let cfg = DhcpConfig::default();
        let mut leases = Leases::new();
        let now = Instant::now();
        assert!(handle_dhcp(&cfg, &mut leases, &[0u8; 10], now).is_none());
        let mut pkt = dhcp_pkt(MSG_DISCOVER, [1, 2, 3, 4, 5, 6], None);
        pkt[236] = 0; // break magic cookie
        assert!(handle_dhcp(&cfg, &mut leases, &pkt, now).is_none());
        let mut pkt = dhcp_pkt(MSG_DISCOVER, [1, 2, 3, 4, 5, 6], None);
        pkt[0] = 2; // BOOTREPLY, not a request
        assert!(handle_dhcp(&cfg, &mut leases, &pkt, now).is_none());
    }
}
