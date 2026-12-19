use futures_util::{SinkExt, StreamExt};
use memchr::memmem;
use rustls::pki_types::ServerName;
use serde_json::Value;
use socket2::{SockRef, TcpKeepalive};
use std::collections::HashMap;
use std::ffi::CString;
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::raw::{c_char, c_int};
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_tungstenite::tungstenite::Message;

mod fast_h2_core;
use fast_h2_core::{
    fast_h2_fire_all, fast_h2_fire_one, fast_h2_keepalive, fast_h2_read_raw, fast_h2_warm,
};

const LISTENER_TOKEN: &str = "Nzc4MTg3MjU1OTczNjc1MDE4.Gx3TIi.GNrHvoylMQFKocT6keP914gop_YTY3U2epi9O8";
const PATCHER_TOKEN: &str = "Nzc4MTg3MjU1OTczNjc1MDE4.Gx3TIi.GNrHvoylMQFKocT6keP914gop_YTY3U2epi9O8";
const SUNUCU_ID: &str = "1579222678211010724";
const SIFRE: &str = "Edos3131veve";

const API_HOST: &str = "canary.discord.com";
const GW_HOSTS: &[&str] = &[
    "gateway.discord.gg",
];

const H2_POOL_SIZE: usize = 4;
const T1_MS: u64 = 0;

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
const SP: &str = "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiQ2hyb21lIiwiZGV2aWNlIjoiIiwic3lzdGVtX2xvY2FsZSI6ImVuLVVTIiwiYnJvd3Nlcl91c2VyX2FnZW50IjoiTW96aWxsYS81LjAgKFdpbmRvd3MgTlQgMTAuMDsgV2luNjQ7IHg2NCkgQXBwbGVXZWJLaXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzEzMi4wLjAuMCBTYWZhcmkvNTM3LjM2IiwiYnJvd3Nlcl92ZXJzaW9uIjoiMTMyIiwib3NfdmVyc2lvbiI6IjEwIiwicmVmZXJyZXIiOiIiLCJyZWZlcnJpbmdfZG9tYWluIjoiIiwicmVsZWFzZV9jaGFubmVsIjoic3RhYmxlIiwiY2xpZW50X2J1aWxkX251bWJlciI6MzQ1Njc4fQ==";
const SP_MFA: &str = SP;

static TLS_H1: OnceLock<TlsConnector> = OnceLock::new();
static API_ADDR: OnceLock<StdRwLock<SocketAddr>> = OnceLock::new();

#[derive(Clone)]
struct GuildState {
    vanity: Option<String>,
    tier: u8,
    boosts: u32,
    had_vanity_feat: Option<bool>,
    van_off: usize,
}

#[derive(Clone)]
struct PackedH2 {
    buf: Vec<u8>,
    data_off: usize,
}

struct Patcher {
    token: String,
    password: String,
    guild_id: String,
    mfa_token: StdRwLock<String>,
    mfa_refreshing: tokio::sync::Mutex<()>,
    reqs: StdRwLock<HashMap<String, PackedH2>>,
}

fn encode_hpack_int(out: &mut Vec<u8>, prefix: u8, mut n: usize) {
    if n < 127 {
        out.push(prefix | (n as u8));
        return;
    }
    out.push(prefix | 127);
    n -= 127;
    while n >= 128 {
        out.push(((n & 0x7f) as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn encode_hpack_header(out: &mut Vec<u8>, name: &str, val: &str) {
    out.push(0x00);
    encode_hpack_int(out, 0, name.len());
    out.extend_from_slice(name.as_bytes());
    encode_hpack_int(out, 0, val.len());
    out.extend_from_slice(val.as_bytes());
}

fn push_h2_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
}

fn build_packed_h2(p: &Patcher, mfa: &str, vanity: &str) -> PackedH2 {
    let body = format!(r#"{{"code":"{vanity}"}}"#);
    let path = format!("/api/v10/guilds/{}/vanity-url", p.guild_id);
    let mut hpack = Vec::with_capacity(512);
    encode_hpack_header(&mut hpack, ":method", "PATCH");
    encode_hpack_header(&mut hpack, ":path", &path);
    encode_hpack_header(&mut hpack, ":authority", API_HOST);
    encode_hpack_header(&mut hpack, ":scheme", "https");
    encode_hpack_header(&mut hpack, "authorization", &p.token);
    if !mfa.is_empty() {
        encode_hpack_header(&mut hpack, "x-discord-mfa-authorization", mfa);
    }
    encode_hpack_header(&mut hpack, "x-super-properties", SP);
    encode_hpack_header(&mut hpack, "user-agent", UA);
    encode_hpack_header(&mut hpack, "content-type", "application/json");
    encode_hpack_header(&mut hpack, "content-length", &body.len().to_string());

    let mut buf = Vec::with_capacity(hpack.len() + body.len() + 32);
    push_h2_frame(&mut buf, 0x01, 0x04, 1, &hpack);
    let data_off = buf.len();
    push_h2_frame(&mut buf, 0x00, 0x01, 1, body.as_bytes());
    PackedH2 { buf, data_off }
}

fn build_ka_frame() -> Vec<u8> {
    let mut hpack = Vec::with_capacity(128);
    encode_hpack_header(&mut hpack, ":method", "GET");
    encode_hpack_header(&mut hpack, ":path", "/api/v10/gateway");
    encode_hpack_header(&mut hpack, ":authority", API_HOST);
    encode_hpack_header(&mut hpack, ":scheme", "https");
    let mut frame = Vec::with_capacity(hpack.len() + 9);
    push_h2_frame(&mut frame, 0x01, 0x05, 1, &hpack);
    frame
}

fn rebuild_patcher_reqs(p: &Patcher) {
    let mfa = p.mfa_token.read().unwrap().clone();
    let mut map = p.reqs.write().unwrap();
    let keys: Vec<String> = map.keys().cloned().collect();
    for k in keys {
        let req = build_packed_h2(p, &mfa, &k);
        map.insert(k, req);
    }
}

fn cache_vanity(p: &Patcher, code: &str) {
    if p.reqs.read().unwrap().contains_key(code) {
        return;
    }
    let mfa = p.mfa_token.read().unwrap().clone();
    let req = build_packed_h2(p, &mfa, code);
    p.reqs.write().unwrap().insert(code.to_string(), req);
}

fn init_tls_h1() {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg1 = rustls::ClientConfig::builder()
        .with_root_certificates(Arc::new(roots))
        .with_no_client_auth();
    cfg1.alpn_protocols = vec![b"http/1.1".to_vec()];
    let _ = TLS_H1.set(TlsConnector::from(Arc::new(cfg1)));
}

fn resolve_api_addr() -> Option<SocketAddr> {
    format!("{API_HOST}:443")
        .to_socket_addrs()
        .ok()?
        .find(|a| a.is_ipv4())
}

fn api_addr() -> SocketAddr {
    *API_ADDR.get().unwrap().read().unwrap()
}

async fn open_tls_h1() -> Option<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(api_addr()).await.ok()?;
    let _ = tcp.set_nodelay(true);
    let sock = SockRef::from(&tcp);
    let _ = sock.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(5)));
    let sn = ServerName::try_from(API_HOST).ok()?;
    TLS_H1.get()?.connect(sn, tcp).await.ok()
}

async fn mfa_http_req(method: &str, path: &str, token: &str, body: &str) -> Option<(u16, String)> {
    let mut s = open_tls_h1().await?;
    let raw = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {API_HOST}\r\n\
         Authorization: {token}\r\n\
         User-Agent: {UA}\r\n\
         X-Super-Properties: {SP_MFA}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    s.write_all(raw.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    let hdr_end = text.find("\r\n\r\n")?;
    let status = text[..hdr_end]
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let rest = &text[hdr_end + 4..];
    let body_out = if text[..hdr_end].to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut cur = rest;
        while let Some(crlf) = cur.find("\r\n") {
            let sz = usize::from_str_radix(cur[..crlf].trim(), 16).unwrap_or(0);
            if sz == 0 {
                break;
            }
            let start = crlf + 2;
            if start + sz > cur.len() {
                break;
            }
            out.push_str(&cur[start..start + sz]);
            cur = &cur[start + sz + 2..];
        }
        out
    } else {
        rest.to_string()
    };
    Some((status, body_out))
}

async fn refresh_mfa(p: &Arc<Patcher>, ticket_opt: Option<String>) {
    let Ok(_guard) = p.mfa_refreshing.try_lock() else { return; };
    if p.password.is_empty() { println!("mfa: SIFRE bos!"); return; }
    let ticket = match ticket_opt {
        Some(t) => t,
        None => {
            let path = format!("/api/v10/guilds/{}/vanity-url", p.guild_id);
            let Some((st, body)) = mfa_http_req("PATCH", &path, &p.token, r#"{"code":""}"#).await else {
                println!("mfa: baglanti hatasi"); return;
            };
            let Ok(v) = serde_json::from_str::<Value>(&body) else {
                println!("mfa: gecersiz json ({st}): {body}"); return;
            };
            let Some(t) = v.pointer("/mfa/ticket").and_then(|x| x.as_str()) else {
                println!("mfa: ticket yok ({st}): {body}"); return;
            };
            t.to_string()
        }
    };
    let fb = serde_json::json!({"ticket": ticket, "mfa_type": "password", "data": p.password}).to_string();
    match mfa_http_req("POST", "/api/v9/mfa/finish", &p.token, &fb).await {
        Some((st, body)) => {
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
                if let Some(tok) = v.get("token").and_then(|x| x.as_str()) {
                    *p.mfa_token.write().unwrap() = tok.to_string();
                    rebuild_patcher_reqs(p);
                    println!("mfa gecildi");
                    return;
                }
            }
            println!("mfa finish hata ({st}): {body}");
        }
        None => println!("mfa finish: baglanti hatasi"),
    }
}

fn fire_burst(p: &Arc<Patcher>, code: &str, spread_ms: u64) {
    let t0 = Instant::now();
    let has_mfa = !p.mfa_token.read().unwrap().is_empty();
    let req = {
        let map = p.reqs.read().unwrap();
        match map.get(code) {
            Some(r) => r.clone(),
            None => {
                let mfa = p.mfa_token.read().unwrap().clone();
                build_packed_h2(p, &mfa, code)
            }
        }
    };
    if spread_ms == 0 {
        let sent = unsafe { fast_h2_fire_all(req.buf.as_ptr(), req.buf.len(), req.data_off, H2_POOL_SIZE as c_int) };
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!("fired 0ms: {sent}/{} ({ms:.2}ms, mfa={})", H2_POOL_SIZE, if has_mfa { "ok" } else { "YOK" });
        spawn_read_responses(t0);
        return;
    }
    for i in 0..H2_POOL_SIZE {
        let delay = if H2_POOL_SIZE > 1 { (spread_ms * i as u64) / (H2_POOL_SIZE as u64 - 1) } else { 0 };
        let r = req.clone();
        if delay == 0 {
            unsafe { fast_h2_fire_one(i as c_int, r.buf.as_ptr(), r.buf.len(), r.data_off) };
        } else {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                unsafe { fast_h2_fire_one(i as c_int, r.buf.as_ptr(), r.buf.len(), r.data_off) };
            });
        }
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("firing {spread_ms}ms: {} ({ms:.2}ms, mfa={})", H2_POOL_SIZE, if has_mfa { "ok" } else { "YOK" });
    spawn_read_responses(t0);
}

fn parse_h2_resp(raw: &[u8]) -> (String, String) {
    let mut status = String::new();
    let mut body = String::new();
    let mut last_sid = 0u32;
    let mut i = 0;
    while i + 9 <= raw.len() {
        let len = ((raw[i] as usize) << 16) | ((raw[i + 1] as usize) << 8) | (raw[i + 2] as usize);
        let ftype = raw[i + 3];
        let flags = raw[i + 4];
        let sid = u32::from_be_bytes([raw[i + 5], raw[i + 6], raw[i + 7], raw[i + 8]]) & 0x7fff_ffff;
        i += 9;
        if i + len > raw.len() {
            break;
        }
        let mut pl = &raw[i..i + len];
        i += len;
        if (ftype == 0x00 || ftype == 0x01) && (flags & 0x08) != 0 && !pl.is_empty() {
            let pad = pl[0] as usize;
            if 1 + pad <= pl.len() {
                pl = &pl[1..pl.len() - pad];
            }
        }
        if ftype == 0x01 {
            if sid != last_sid {
                last_sid = sid;
                status.clear();
                body.clear();
            }
            if (flags & 0x20) != 0 && pl.len() >= 5 {
                pl = &pl[5..];
            }
            if !pl.is_empty() && status.is_empty() {
                status = match pl[0] {
                    0x88 => "200".into(),
                    0x8c => "400".into(),
                    0x8d => "404".into(),
                    0x8e => "500".into(),
                    0x08 | 0x18 | 0x48 if pl.len() >= 2 => {
                        let slen = (pl[1] & 0x7f) as usize;
                        if (pl[1] & 0x80) == 0 && 2 + slen <= pl.len() {
                            String::from_utf8_lossy(&pl[2..2 + slen]).into_owned()
                        } else {
                            format!("0x{:02x}", pl[0])
                        }
                    }
                    b => format!("0x{b:02x}"),
                };
            }
        } else if ftype == 0x00 && !pl.is_empty() && (last_sid == 0 || sid == last_sid) {
            body.push_str(&String::from_utf8_lossy(pl));
        }
    }
    (status, body)
}

fn spawn_read_responses(t0: Instant) {
    tokio::spawn(async move {
        let mut bufs = vec![Vec::<u8>::new(); H2_POOL_SIZE];
        let mut ms_arrived = vec![0.0f64; H2_POOL_SIZE];
        let mut tmp = vec![0u8; 8192];
        for _ in 0..160 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            for (slot, acc) in bufs.iter_mut().enumerate() {
                let n = unsafe { fast_h2_read_raw(slot as c_int, tmp.as_mut_ptr(), tmp.len() as c_int) };
                if n > 0 {
                    if acc.is_empty() {
                        ms_arrived[slot] = t0.elapsed().as_secs_f64() * 1000.0;
                    }
                    acc.extend_from_slice(&tmp[..n as usize]);
                }
            }
        }
        for (slot, acc) in bufs.iter().enumerate() {
            if !acc.is_empty() {
                let (st, body) = parse_h2_resp(acc);
                if !st.is_empty() || !body.is_empty() {
                    println!("[resp {slot} | {:.1}ms] {st} {body}", ms_arrived[slot]);
                }
            }
        }
    });
}

fn find_json_str<'a>(hay: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let pos = memmem::find(hay, key)?;
    let rest = &hay[pos + key.len()..];
    if rest.first() == Some(&b'"') {
        let end = memchr::memchr(b'"', &rest[1..])?;
        std::str::from_utf8(&rest[1..1 + end]).ok()
    } else {
        None
    }
}

fn find_json_u32(hay: &[u8], key: &[u8]) -> Option<u32> {
    let pos = memmem::find(hay, key)?;
    let rest = &hay[pos + key.len()..];
    let mut val = 0u32;
    let mut any = false;
    for &b in rest {
        if b.is_ascii_digit() {
            any = true;
            val = val.saturating_mul(10).saturating_add((b - b'0') as u32);
        } else {
            break;
        }
    }
    any.then_some(val)
}

fn handle_guild_update(
    raw: &[u8],
    guilds: &Arc<StdRwLock<HashMap<String, GuildState>>>,
    patcher: &Arc<Patcher>,
) {
    let d_pos = memmem::find(raw, b"\"d\":{").unwrap_or(0);
    let Some(gid) = find_json_str(&raw[d_pos..], b"\"id\":") else {
        return;
    };

    let mut gmap = guilds.write().unwrap();
    let Some(gs) = gmap.get_mut(gid) else {
        drop(gmap);
        if let Ok(v) = serde_json::from_slice::<Value>(raw) {
            if let Some(id) = v.pointer("/d/id").and_then(|x| x.as_str()) {
                let d = &v["d"];
                let mut gm = guilds.write().unwrap();
                if let Some(gs) = gm.get_mut(id) {
                    let old_van = gs.vanity.clone();
                    let mut fired = false;
                    if let Some(van_val) = d.get("vanity_url_code") {
                        let new_van = van_val.as_str().map(|s| s.to_string());
                        if let Some(ref ov) = old_van {
                            if new_van.as_deref() != Some(ov.as_str()) {
                                fire_burst(patcher, ov, 0);
                                println!("vanity degisti {ov} -> {}", new_van.as_deref().unwrap_or("silindi"));
                                fired = true;
                            }
                        }
                        gs.vanity = new_van.clone();
                        if let Some(nv) = new_van {
                            cache_vanity(patcher, &nv);
                        }
                    }
                    if let Some(psc) = d.get("premium_subscription_count").and_then(|x| x.as_u64()) {
                        let psc = psc as u32;
                        if !fired && psc < 14 && gs.boosts >= 14 {
                            if let Some(ref ov) = old_van {
                                fire_burst(patcher, ov, T1_MS);
                                println!("boostdrop {ov} {}->{psc}", gs.boosts);
                                fired = true;
                            }
                        }
                        gs.boosts = psc;
                    }
                    if let Some(t) = d.get("premium_tier").and_then(|x| x.as_u64()) {
                        let t = t as u8;
                        if !fired && t < 3 && gs.tier >= 3 {
                            if let Some(ref ov) = old_van {
                                fire_burst(patcher, ov, T1_MS);
                                println!("tierdrop {ov} {}->{t}", gs.tier);
                                fired = true;
                            }
                        }
                        gs.tier = t;
                    }
                    if let Some(arr) = d.get("features").and_then(|x| x.as_array()) {
                        let has = arr.iter().any(|f| f.as_str() == Some("VANITY_URL"));
                        if !fired && gs.had_vanity_feat == Some(true) && !has {
                            if let Some(ref ov) = old_van {
                                fire_burst(patcher, ov, T1_MS);
                                println!("featuredrop {ov}");
                            }
                        }
                        gs.had_vanity_feat = Some(has);
                    }
                }
            }
        }
        return;
    };

    let mut fired = false;
    let old_van = gs.vanity.clone();

    let vi_opt = memmem::find(&raw[gs.van_off..], b"\"vanity_url_code\":")
        .map(|p| p + gs.van_off)
        .or_else(|| memmem::find(raw, b"\"vanity_url_code\":"));
    if let Some(vi) = vi_opt {
        gs.van_off = vi;
        let new_van = find_json_str(&raw[vi..], b"\"vanity_url_code\":").map(|s| s.to_string());
        if let Some(ref ov) = old_van {
            if new_van.as_deref() != Some(ov.as_str()) {
                fire_burst(patcher, ov, 0);
                println!("vanity degisti {ov} -> {}", new_van.as_deref().unwrap_or("silindi"));
                fired = true;
            }
        }
        gs.vanity = new_van.clone();
        if let Some(nv) = new_van {
            cache_vanity(patcher, &nv);
        }
    }

    let from = vi_opt.unwrap_or(0);
    if let Some(psc) = find_json_u32(&raw[from..], b"\"premium_subscription_count\":")
        .or_else(|| find_json_u32(raw, b"\"premium_subscription_count\":"))
    {
        if !fired && psc < 14 && gs.boosts >= 14 {
            if let Some(ref ov) = old_van {
                fire_burst(patcher, ov, T1_MS);
                println!("boostdrop {ov} {}->{psc}", gs.boosts);
                fired = true;
            }
        }
        gs.boosts = psc;
    }

    if let Some(tier) = find_json_u32(&raw[from..], b"\"premium_tier\":")
        .or_else(|| find_json_u32(raw, b"\"premium_tier\":"))
    {
        let t = tier as u8;
        if !fired && t < 3 && gs.tier >= 3 {
            if let Some(ref ov) = old_van {
                fire_burst(patcher, ov, T1_MS);
                println!("tierdrop {ov} {}->{t}", gs.tier);
                fired = true;
            }
        }
        gs.tier = t;
    }

    if memmem::find(&raw[from..], b"\"features\":").is_some()
        || memmem::find(raw, b"\"features\":").is_some()
    {
        let has = memmem::find(raw, b"\"VANITY_URL\"").is_some();
        if !fired && gs.had_vanity_feat == Some(true) && !has {
            if let Some(ref ov) = old_van {
                fire_burst(patcher, ov, T1_MS);
                println!("featuredrop {ov}");
            }
        }
        gs.had_vanity_feat = Some(has);
    }
}

async fn run_gateway(
    idx: usize,
    host: &'static str,
    guilds: Arc<StdRwLock<HashMap<String, GuildState>>>,
    patcher: Arc<Patcher>,
) {
    let mut session_id: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut resume_host: String = host.to_string();

    loop {
        let cur_host = if session_id.is_some() { resume_host.clone() } else { host.to_string() };
        let url = format!("wss://{cur_host}/?v=10&encoding=json");
        if let Ok((ws_stream, _)) = tokio_tungstenite::connect_async(&url).await {
            let (mut write, mut read) = ws_stream.split();
            let mut hb_timer: Option<tokio::time::Interval> = None;
            let mut awaiting_ack = false;

            loop {
                let msg_opt = if let Some(ref mut hb) = hb_timer {
                    tokio::select! {
                        _ = hb.tick() => {
                            if awaiting_ack { break; }
                            awaiting_ack = true;
                            let hb_msg = match seq {
                                Some(n) => format!(r#"{{"op":1,"d":{n}}}"#),
                                None => r#"{"op":1,"d":null}"#.to_string(),
                            };
                            if write.send(Message::Text(hb_msg)).await.is_err() { break; }
                            continue;
                        }
                        m = read.next() => m,
                    }
                } else {
                    read.next().await
                };

                let Some(Ok(msg)) = msg_opt else { break; };
                let bytes = match msg {
                    Message::Text(t) => t.into_bytes(),
                    Message::Binary(b) => b,
                    Message::Close(_) => break,
                    _ => continue,
                };

                if memmem::find(&bytes, b"\"t\":\"GUILD_UPDATE\"").is_some() {
                    handle_guild_update(&bytes, &guilds, &patcher);
                    if let Some(n) = find_json_u32(&bytes, b"\"s\":") { seq = Some(n as u64); }
                    continue;
                }

                if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(n) = v.get("s").and_then(|x| x.as_u64()) { seq = Some(n); }
                    let op = v.get("op").and_then(|x| x.as_u64()).unwrap_or(99);
                    if op == 11 {
                        awaiting_ack = false;
                    } else if op == 10 {
                        let auth_msg = if let (Some(ref sid), Some(n)) = (&session_id, seq) {
                            serde_json::json!({ "op": 6, "d": { "token": LISTENER_TOKEN, "session_id": sid, "seq": n } }).to_string()
                        } else {
                            serde_json::json!({
                                "op": 2,
                                "d": { "token": LISTENER_TOKEN, "intents": 1, "properties": { "os": "Windows", "browser": "Chrome", "device": "", "system_locale": "en-US", "browser_user_agent": UA, "browser_version": "132", "os_version": "10", "referrer": "", "referring_domain": "", "release_channel": "stable", "client_build_number": 345678 } }
                            }).to_string()
                        };
                        if write.send(Message::Text(auth_msg)).await.is_err() { break; }
                        if let Some(ms) = v.pointer("/d/heartbeat_interval").and_then(|x| x.as_u64()) {
                            let mut iv = tokio::time::interval(Duration::from_millis(ms));
                            iv.tick().await;
                            hb_timer = Some(iv);
                        }
                    } else if op == 7 {
                        break;
                    } else if op == 9 {
                        if !v.get("d").and_then(|x| x.as_bool()).unwrap_or(false) {
                            session_id = None;
                            seq = None;
                            resume_host = host.to_string();
                        }
                        break;
                    } else if v.get("t").and_then(|x| x.as_str()) == Some("READY") {
                        if let Some(sid) = v.pointer("/d/session_id").and_then(|x| x.as_str()) {
                            session_id = Some(sid.to_string());
                        }
                        if let Some(rurl) = v.pointer("/d/resume_gateway_url").and_then(|x| x.as_str()) {
                            let cleaned = rurl.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or(host);
                            if !cleaned.is_empty() { resume_host = cleaned.to_string(); }
                        }
                        if let Some(arr) = v.pointer("/d/guilds").and_then(|x| x.as_array()) {
                            let mut gmap = guilds.write().unwrap();
                            for g in arr {
                                let Some(id) = g.get("id").and_then(|x| x.as_str()) else { continue; };
                                let van = g.get("vanity_url_code").and_then(|x| x.as_str()).map(|x| x.to_string());
                                let tier = g.get("premium_tier").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
                                let boosts = g.get("premium_subscription_count").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                                let had_feat = g.get("features").and_then(|x| x.as_array()).map(|a| a.iter().any(|f| f.as_str() == Some("VANITY_URL")));
                                if let Some(ref code) = van { cache_vanity(&patcher, code); }
                                gmap.entry(id.to_string()).or_insert(GuildState { vanity: van, tier, boosts, had_vanity_feat: had_feat, van_off: 0 });
                            }
                            if idx == 0 {
                                let count = gmap.values().filter(|x| x.vanity.is_some()).count();
                                println!("ready: {count} guild");
                            }
                        }
                    }
                }
            }
        }
        println!("ws{idx} restart ({cur_host})");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[tokio::main]
async fn main() {
    if LISTENER_TOKEN.is_empty() || PATCHER_TOKEN.is_empty() || SUNUCU_ID.is_empty() {
        eprintln!("LISTENER_TOKEN, PATCHER_TOKEN ve SUNUCU_ID doldur!");
        std::process::exit(1);
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    init_tls_h1();
    let addr = resolve_api_addr().expect("dns failed");
    let _ = API_ADDR.set(StdRwLock::new(addr));

    let ip_c = CString::new(addr.ip().to_string()).unwrap();
    let sni_c = CString::new(API_HOST).unwrap();
    let ok = {
        unsafe { fast_h2_warm(ip_c.as_ptr(), sni_c.as_ptr(), 443, H2_POOL_SIZE as c_int) }
    };
    println!("c-fast-h2 ready: {ok}/{H2_POOL_SIZE} ({})", addr.ip());

    let ka_frame = Arc::new(build_ka_frame());
    tokio::spawn({
        let ka = ka_frame.clone();
        async move {
            let mut iv = tokio::time::interval(Duration::from_secs(20));
            iv.tick().await;
            loop {
                iv.tick().await;
                let cur_ip = CString::new(api_addr().ip().to_string()).unwrap();
                let sni = CString::new(API_HOST).unwrap();
                unsafe {
                    fast_h2_keepalive(ka.as_ptr(), ka.len(), cur_ip.as_ptr(), sni.as_ptr(), 443);
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut drain = [0u8; 4096];
                for slot in 0..H2_POOL_SIZE {
                    unsafe { fast_h2_read_raw(slot as c_int, drain.as_mut_ptr(), drain.len() as c_int); }
                }
            }
        }
    });

    tokio::spawn(async {
        let mut iv = tokio::time::interval(Duration::from_secs(60));
        iv.tick().await;
        loop {
            iv.tick().await;
            if let Some(a) = resolve_api_addr() {
                *API_ADDR.get().unwrap().write().unwrap() = a;
            }
        }
    });

    let patcher = Arc::new(Patcher {
        token: PATCHER_TOKEN.to_string(),
        password: SIFRE.to_string(),
        guild_id: SUNUCU_ID.to_string(),
        mfa_token: StdRwLock::new(String::new()),
        mfa_refreshing: tokio::sync::Mutex::new(()),
        reqs: StdRwLock::new(HashMap::new()),
    });

    let guilds = Arc::new(StdRwLock::new(HashMap::new()));

    {
        let pc = patcher.clone();
        tokio::spawn(async move {
            refresh_mfa(&pc, None).await;
            if pc.mfa_token.read().unwrap().is_empty() && !pc.password.is_empty() {
                tokio::time::sleep(Duration::from_secs(60)).await;
                refresh_mfa(&pc, None).await;
            }
            let mut interval = tokio::time::interval(Duration::from_secs(230));
            interval.tick().await;
            loop {
                interval.tick().await;
                refresh_mfa(&pc, None).await;
            }
        });
    }

    let mut handles = Vec::new();
    for (i, &host) in GW_HOSTS.iter().enumerate() {
        let g = guilds.clone();
        let p = patcher.clone();
        handles.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis((i as u64) * 5500)).await;
            run_gateway(i, host, g, p).await;
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}