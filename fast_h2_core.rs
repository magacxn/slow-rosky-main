use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use socket2::{SockRef, TcpKeepalive};
use std::ffi::CStr;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const MAX_CONNS: usize = 64;
const MAX_FRAME_BUF: usize = 8192;

const H2_PREFACE: [u8; 52] = [
    b'P', b'R', b'I', b' ', b'*', b' ', b'H', b'T', b'T', b'P', b'/', b'2', b'.', b'0', b'\r', b'\n',
    b'\r', b'\n', b'S', b'M', b'\r', b'\n', b'\r', b'\n',
    0x00, 0x00, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0f, 0xff, 0xff,
];

struct H2Conn {
    tcp: Option<TcpStream>,
    tls: Option<ClientConnection>,
    sid: u32,
    ready: bool,
}

impl H2Conn {
    const fn empty() -> Self {
        Self {
            tcp: None,
            tls: None,
            sid: 0,
            ready: false,
        }
    }
}

static TLS_H2_CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static POOL: OnceLock<Vec<Mutex<H2Conn>>> = OnceLock::new();
static POOL_LEN: AtomicUsize = AtomicUsize::new(0);

fn h2_cfg() -> Arc<ClientConfig> {
    TLS_H2_CFG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut cfg = ClientConfig::builder()
                .with_root_certificates(Arc::new(roots))
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            Arc::new(cfg)
        })
        .clone()
}

fn pool() -> &'static Vec<Mutex<H2Conn>> {
    POOL.get_or_init(|| (0..MAX_CONNS).map(|_| Mutex::new(H2Conn::empty())).collect())
}

#[inline]
fn write_be32(p: &mut [u8], v: u32) {
    p[0] = (v >> 24) as u8;
    p[1] = (v >> 16) as u8;
    p[2] = (v >> 8) as u8;
    p[3] = (v & 0xff) as u8;
}

fn close_slot_locked(c: &mut H2Conn) {
    c.tls = None;
    c.tcp = None;
    c.ready = false;
    c.sid = 0;
}

fn open_slot_locked(c: &mut H2Conn, ip: &str, sni: &str, port: u16) -> bool {
    close_slot_locked(c);

    let Ok(ip_addr) = ip.parse::<IpAddr>() else {
        return false;
    };
    let addr = SocketAddr::new(ip_addr, port);

    let Ok(mut tcp) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return false;
    };

    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));

    {
        let sock = SockRef::from(&tcp);
        let _ = sock.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(5)));
        let _ = sock.set_send_buffer_size(1024 * 1024);
        let _ = sock.set_recv_buffer_size(1024 * 1024);
    }

    let Ok(server_name) = ServerName::try_from(sni.to_owned()) else {
        return false;
    };

    let Ok(mut tls) = ClientConnection::new(h2_cfg(), server_name) else {
        return false;
    };

    while tls.is_handshaking() {
        if tls.complete_io(&mut tcp).is_err() {
            return false;
        }
    }

    if tls.writer().write_all(&H2_PREFACE).is_err() {
        return false;
    }

    while tls.wants_write() {
        if tls.write_tls(&mut tcp).is_err() {
            return false;
        }
    }

    if tcp.set_nonblocking(true).is_err() {
        return false;
    }

    c.tcp = Some(tcp);
    c.tls = Some(tls);
    c.sid = 1;
    c.ready = true;
    true
}

fn tls_write_nonblock(c: &mut H2Conn, buf: &[u8]) -> bool {
    let (Some(tcp), Some(tls)) = (c.tcp.as_mut(), c.tls.as_mut()) else {
        close_slot_locked(c);
        return false;
    };

    if tls.writer().write_all(buf).is_err() {
        close_slot_locked(c);
        return false;
    }

    while tls.wants_write() {
        match tls.write_tls(tcp) {
            Ok(0) => {
                close_slot_locked(c);
                return false;
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => {
                close_slot_locked(c);
                return false;
            }
        }
    }

    true
}

fn tls_read_nonblock(c: &mut H2Conn, out: &mut [u8]) -> usize {
    let (Some(tcp), Some(tls)) = (c.tcp.as_mut(), c.tls.as_mut()) else {
        return 0;
    };

    let mut closed = false;
    loop {
        match tls.read_tls(tcp) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(_) => {
                if tls.process_new_packets().is_err() {
                    closed = true;
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => {
                closed = true;
                break;
            }
        }
    }

    while tls.wants_write() {
        match tls.write_tls(tcp) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => {
                closed = true;
                break;
            }
        }
    }

    let mut total = 0usize;
    while total < out.len() {
        match tls.reader().read(&mut out[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }

    if closed {
        close_slot_locked(c);
    }

    total
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

pub unsafe fn fast_h2_warm(
    ip: *const c_char,
    sni: *const c_char,
    port: c_int,
    count: c_int,
) -> c_int {
    let Some(ip_str) = cstr_to_str(ip) else {
        return 0;
    };
    let Some(sni_str) = cstr_to_str(sni) else {
        return 0;
    };

    let count = (count as usize).clamp(1, MAX_CONNS);
    let slots = pool();
    let mut ok = 0;

    for slot in slots.iter().take(count) {
        if let Ok(mut guard) = slot.lock() {
            if open_slot_locked(&mut guard, ip_str, sni_str, port as u16) {
                ok += 1;
            }
        }
    }

    POOL_LEN.store(count, Ordering::Relaxed);
    ok
}

pub unsafe fn fast_h2_fire_one(
    slot: c_int,
    buf: *const u8,
    len: usize,
    data_off: usize,
) -> c_int {
    let pool_len = POOL_LEN.load(Ordering::Relaxed);
    if slot < 0
        || (slot as usize) >= pool_len
        || buf.is_null()
        || len < 18
        || len > MAX_FRAME_BUF
        || data_off + 9 > len
    {
        return 0;
    }

    let mut tmp = [0u8; MAX_FRAME_BUF];
    std::ptr::copy_nonoverlapping(buf, tmp.as_mut_ptr(), len);

    let slots = pool();
    let Ok(mut guard) = slots[slot as usize].lock() else {
        return 0;
    };

    if guard.ready && guard.tls.is_some() {
        let sid = guard.sid;
        guard.sid += 2;
        write_be32(&mut tmp[5..9], sid);
        write_be32(&mut tmp[data_off + 5..data_off + 9], sid);
        if tls_write_nonblock(&mut guard, &tmp[..len]) {
            return 1;
        }
    }

    0
}

pub unsafe fn fast_h2_fire_all(
    buf: *const u8,
    len: usize,
    data_off: usize,
    count: c_int,
) -> c_int {
    let pool_len = POOL_LEN.load(Ordering::Relaxed);
    if buf.is_null()
        || len < 18
        || len > MAX_FRAME_BUF
        || data_off + 9 > len
        || pool_len == 0
        || count <= 0
    {
        return 0;
    }

    let mut tmp = [0u8; MAX_FRAME_BUF];
    std::ptr::copy_nonoverlapping(buf, tmp.as_mut_ptr(), len);

    let slots = pool();
    let mut sent = 0;

    for i in 0..(count as usize) {
        let slot = i % pool_len;
        if let Ok(mut guard) = slots[slot].lock() {
            if guard.ready && guard.tls.is_some() {
                let sid = guard.sid;
                guard.sid += 2;
                write_be32(&mut tmp[5..9], sid);
                write_be32(&mut tmp[data_off + 5..data_off + 9], sid);
                if tls_write_nonblock(&mut guard, &tmp[..len]) {
                    sent += 1;
                }
            }
        }
    }

    sent
}

pub unsafe fn fast_h2_keepalive(
    ka_buf: *const u8,
    len: usize,
    ip: *const c_char,
    sni: *const c_char,
    port: c_int,
) -> c_int {
    if ka_buf.is_null() || len < 9 || len > MAX_FRAME_BUF {
        return 0;
    }
    let Some(ip_str) = cstr_to_str(ip) else {
        return 0;
    };
    let Some(sni_str) = cstr_to_str(sni) else {
        return 0;
    };

    let pool_len = POOL_LEN.load(Ordering::Relaxed);
    if pool_len == 0 {
        return 0;
    }

    let mut tmp = [0u8; MAX_FRAME_BUF];
    std::ptr::copy_nonoverlapping(ka_buf, tmp.as_mut_ptr(), len);

    let slots = pool();
    let mut discard = [0u8; 4096];
    let mut ok = 0;

    for slot in slots.iter().take(pool_len) {
        if let Ok(mut guard) = slot.lock() {
            if !guard.ready || guard.tls.is_none() {
                open_slot_locked(&mut guard, ip_str, sni_str, port as u16);
                continue;
            }
            let _ = tls_read_nonblock(&mut guard, &mut discard);
            if !guard.ready || guard.tls.is_none() {
                open_slot_locked(&mut guard, ip_str, sni_str, port as u16);
                continue;
            }
            let sid = guard.sid;
            guard.sid += 2;
            write_be32(&mut tmp[5..9], sid);
            if tls_write_nonblock(&mut guard, &tmp[..len]) {
                ok += 1;
            } else {
                open_slot_locked(&mut guard, ip_str, sni_str, port as u16);
            }
        }
    }

    ok
}

pub unsafe fn fast_h2_read_raw(slot: c_int, out: *mut u8, out_cap: c_int) -> c_int {
    let pool_len = POOL_LEN.load(Ordering::Relaxed);
    if slot < 0 || (slot as usize) >= pool_len || out.is_null() || out_cap <= 0 {
        return 0;
    }

    let slots = pool();
    let Ok(mut guard) = slots[slot as usize].lock() else {
        return 0;
    };

    if !guard.ready || guard.tls.is_none() {
        return 0;
    }

    let slice = std::slice::from_raw_parts_mut(out, out_cap as usize);
    tls_read_nonblock(&mut guard, slice) as c_int
}
