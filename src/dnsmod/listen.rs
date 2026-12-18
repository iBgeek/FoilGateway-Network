use super::server::{Done, Engine};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Semaphore};

const MAX_UDP: usize = 1024;
const MAX_TCP: usize = 256;
const TCP_IDLE: Duration = Duration::from_secs(10);

pub type OnDone = dyn Fn(IpAddr, &[u8], &Done) + Send + Sync;
pub type MacOf = dyn Fn(IpAddr) -> String + Send + Sync;
pub type MayAsk = dyn Fn(IpAddr) -> bool + Send + Sync;

pub struct Listener {
    stop: watch::Sender<bool>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub v6: bool,
}

impl Listener {
    pub fn stop(mut self) {
        self.halt();
    }
    fn halt(&mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.halt();
    }
}

fn port_inodes(port: u16, tables: &[&str]) -> Vec<u64> {
    let mut out = vec![];
    for table in tables {
        let Ok(t) = std::fs::read_to_string(format!("/proc/net/{table}")) else { continue };
        for line in t.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let local = f[1].rsplit(':').next().and_then(|h| u16::from_str_radix(h, 16).ok());
            let inode: u64 = f[9].parse().unwrap_or(0);
            if local == Some(port) && inode != 0 {
                out.push(inode);
            }
        }
    }
    out
}

struct Holder {
    pid: u32,
    ppid: u32,
    text: String,
}

fn holders(port: u16, udp: bool) -> (Vec<u64>, Vec<Holder>) {
    let tables: &[&str] = if udp { &["udp", "udp6"] } else { &["tcp", "tcp6"] };
    let inodes = port_inodes(port, tables);
    let mut out = vec![];
    if inodes.is_empty() {
        return (inodes, out);
    }
    let Ok(procs) = std::fs::read_dir("/proc") else { return (inodes, out) };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(t) = std::fs::read_link(fd.path()) else { continue };
            let Some(inode) = t.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok()) else { continue };
            if !inodes.contains(&inode) {
                continue;
            }
            let status = std::fs::read_to_string(p.path().join("status")).unwrap_or_default();
            let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
            let ppid = field("PPid:").parse().unwrap_or(0);
            let cmd = std::fs::read(p.path().join("cmdline")).unwrap_or_default().split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ");
            out.push(Holder { pid, ppid, text: format!("{} (pid {pid}, parent {ppid}, fd {}, socket {inode}, command {cmd})", field("Name:"), fd.file_name().to_string_lossy()) });
        }
    }
    (inodes, out)
}

pub(crate) fn port_holders(port: u16, udp: bool) -> Vec<String> {
    let (inodes, held) = holders(port, udp);
    if inodes.is_empty() {
        return vec![];
    }
    if held.is_empty() {
        return vec![format!("closing sockets {inodes:?} that no process holds any more")];
    }
    held.into_iter().map(|h| h.text).collect()
}

pub(crate) fn only_starting_helpers_hold(port: u16, udp: bool) -> bool {
    let me = std::process::id();
    holders(port, udp).1.iter().all(|h| h.ppid == me && h.pid != me)
}

fn err(what: &str, port: u16, e: io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EADDRINUSE) => {
            let held = port_holders(port, what.starts_with("UDP"));
            if held.is_empty() {
                format!("Something else on the gateway already answers DNS on port {port} ({what} is taken).")
            } else {
                format!("Something else on the gateway already answers DNS on port {port} ({what} is taken). Held by: {}.", held.join("; "))
            }
        }
        Some(libc::EACCES) => format!("The gateway isn't allowed to use port {port} ({what})."),
        _ => format!("Couldn't open {what} port {port}: {e}"),
    }
}

fn sock(v6: bool, ty: libc::c_int, port: u16) -> io::Result<OwnedFd> {
    unsafe {
        let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(fam, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let on: libc::c_int = 1;
        let set = |lvl, opt| libc::setsockopt(fd.as_raw_fd(), lvl, opt, &on as *const _ as *const libc::c_void, size_of::<libc::c_int>() as u32);
        if v6 {
            set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY);
        }
        if ty == libc::SOCK_DGRAM {
            if v6 {
                set(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO);
            } else {
                set(libc::IPPROTO_IP, libc::IP_PKTINFO);
            }
        } else {
            set(libc::SOL_SOCKET, libc::SO_REUSEADDR);
        }
        let r = if v6 {
            let mut a: libc::sockaddr_in6 = zeroed();
            a.sin6_family = libc::AF_INET6 as u16;
            a.sin6_port = port.to_be();
            libc::bind(fd.as_raw_fd(), &a as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_in6>() as u32)
        } else {
            let mut a: libc::sockaddr_in = zeroed();
            a.sin_family = libc::AF_INET as u16;
            a.sin_port = port.to_be();
            libc::bind(fd.as_raw_fd(), &a as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_in>() as u32)
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        if ty == libc::SOCK_STREAM && libc::listen(fd.as_raw_fd(), 128) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

#[derive(Clone, Copy)]
struct From {
    peer: SocketAddr,
    local: Option<IpAddr>,
    ifindex: u32,
}

fn to_addr(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    unsafe {
        match ss.ss_family as libc::c_int {
            libc::AF_INET => {
                let a = &*(ss as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))), u16::from_be(a.sin_port)))
            }
            libc::AF_INET6 => {
                let a = &*(ss as *const _ as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(ip, u16::from_be(a.sin6_port), 0, a.sin6_scope_id)))
            }
            _ => None,
        }
    }
}

fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, From)> {
    unsafe {
        let mut ss: libc::sockaddr_storage = zeroed();
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        let mut cbuf = [0u64; 16];
        let mut m: libc::msghdr = zeroed();
        m.msg_name = &mut ss as *mut _ as *mut libc::c_void;
        m.msg_namelen = size_of::<libc::sockaddr_storage>() as u32;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        m.msg_controllen = size_of::<[u64; 16]>() as _;
        let n = libc::recvmsg(fd, &mut m, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = to_addr(&ss).ok_or_else(|| io::Error::other("odd address"))?;
        let mut from = From { peer, local: None, ifindex: 0 };
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            let h = &*c;
            if h.cmsg_level == libc::IPPROTO_IP && h.cmsg_type == libc::IP_PKTINFO {
                let p = &*(libc::CMSG_DATA(c) as *const libc::in_pktinfo);
                from.local = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(p.ipi_addr.s_addr))));
                from.ifindex = p.ipi_ifindex as u32;
            } else if h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_PKTINFO {
                let p = &*(libc::CMSG_DATA(c) as *const libc::in6_pktinfo);
                from.local = Some(IpAddr::V6(Ipv6Addr::from(p.ipi6_addr.s6_addr)));
                from.ifindex = p.ipi6_ifindex;
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        Ok((n as usize, from))
    }
}

fn send(fd: RawFd, data: &[u8], to: &From) -> io::Result<usize> {
    unsafe {
        let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        let mut cbuf = [0u64; 16];
        let mut m: libc::msghdr = zeroed();
        let mut ss: libc::sockaddr_storage = zeroed();
        let len = match to.peer {
            SocketAddr::V4(a) => {
                let s = &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in);
                s.sin_family = libc::AF_INET as u16;
                s.sin_port = a.port().to_be();
                s.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                let s = &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in6);
                s.sin6_family = libc::AF_INET6 as u16;
                s.sin6_port = a.port().to_be();
                s.sin6_addr.s6_addr = a.ip().octets();
                s.sin6_scope_id = a.scope_id();
                size_of::<libc::sockaddr_in6>()
            }
        };
        m.msg_name = &mut ss as *mut _ as *mut libc::c_void;
        m.msg_namelen = len as u32;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        match to.local {
            Some(IpAddr::V4(l)) => {
                m.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
                m.msg_controllen = libc::CMSG_SPACE(size_of::<libc::in_pktinfo>() as u32) as _;
                let c = libc::CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = libc::IPPROTO_IP;
                (*c).cmsg_type = libc::IP_PKTINFO;
                (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as u32) as _;
                let p = libc::CMSG_DATA(c) as *mut libc::in_pktinfo;
                (*p).ipi_ifindex = 0;
                (*p).ipi_spec_dst.s_addr = u32::from(l).to_be();
                (*p).ipi_addr.s_addr = 0;
            }
            Some(IpAddr::V6(l)) => {
                m.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
                m.msg_controllen = libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as _;
                let c = libc::CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = libc::IPPROTO_IPV6;
                (*c).cmsg_type = libc::IPV6_PKTINFO;
                (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
                let p = libc::CMSG_DATA(c) as *mut libc::in6_pktinfo;
                (*p).ipi6_addr.s6_addr = l.octets();
                (*p).ipi6_ifindex = to.ifindex;
            }
            None => {}
        }
        let n = libc::sendmsg(fd, &m, libc::MSG_NOSIGNAL);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

fn canon(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

async fn allowed(may_ask: &Arc<MayAsk>, ip: IpAddr) -> bool {
    let may_ask = may_ask.clone();
    tokio::task::spawn_blocking(move || may_ask(ip)).await.unwrap_or(false)
}

async fn serve_udp(fd: Arc<AsyncFd<OwnedFd>>, engine: Arc<Engine>, may_ask: Arc<MayAsk>, mac_of: Arc<MacOf>, on_done: Arc<OnDone>, mut stop: watch::Receiver<bool>) {
    let slots = Arc::new(Semaphore::new(MAX_UDP));
    let mut buf = vec![0u8; 65535];
    loop {
        let got = tokio::select! {
            _ = stop.changed() => return,
            r = fd.readable() => r,
        };
        let Ok(mut guard) = got else { return };
        let (n, from) = match guard.try_io(|f| recv(f.as_raw_fd(), &mut buf)) {
            Ok(Ok(x)) => x,
            Ok(Err(_)) => continue,
            Err(_would_block) => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let req = buf[..n].to_vec();
        let (fd, engine, may_ask, mac_of, on_done) = (fd.clone(), engine.clone(), may_ask.clone(), mac_of.clone(), on_done.clone());
        tokio::spawn(async move {
            let ip = canon(from.peer.ip());
            if !allowed(&may_ask, ip).await {
                return;
            }
            let mac = mac_of(ip);
            if let Some(d) = engine.resolve(&req, ip, &mac, true).await {
                let _ = send(fd.as_raw_fd(), &d.reply, &from);
                on_done(ip, &req, &d);
            }
            drop(permit);
        });
    }
}

async fn serve_tcp(l: tokio::net::TcpListener, engine: Arc<Engine>, may_ask: Arc<MayAsk>, mac_of: Arc<MacOf>, on_done: Arc<OnDone>, mut stop: watch::Receiver<bool>) {
    let slots = Arc::new(Semaphore::new(MAX_TCP));
    loop {
        let got = tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => r,
        };
        let Ok((mut s, peer)) = got else { continue };
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let (engine, may_ask, mac_of, on_done, mut stop) = (engine.clone(), may_ask.clone(), mac_of.clone(), on_done.clone(), stop.clone());
        tokio::spawn(async move {
            let ip = canon(peer.ip());
            if !allowed(&may_ask, ip).await {
                return;
            }
            let mac = mac_of(ip);
            loop {
                let mut len = [0u8; 2];
                let r = tokio::select! {
                    _ = stop.changed() => break,
                    r = tokio::time::timeout(TCP_IDLE, s.read_exact(&mut len)) => r,
                };
                if !matches!(r, Ok(Ok(_))) {
                    break;
                }
                let mut req = vec![0u8; u16::from_be_bytes(len) as usize];
                if !matches!(tokio::time::timeout(TCP_IDLE, s.read_exact(&mut req)).await, Ok(Ok(_))) {
                    break;
                }
                let Some(d) = engine.resolve(&req, ip, &mac, false).await else { break };
                let mut out = Vec::with_capacity(d.reply.len() + 2);
                out.extend_from_slice(&(d.reply.len() as u16).to_be_bytes());
                out.extend_from_slice(&d.reply);
                if !matches!(tokio::time::timeout(TCP_IDLE, s.write_all(&out)).await, Ok(Ok(_))) {
                    break;
                }
                on_done(ip, &req, &d);
            }
            drop(permit);
        });
    }
}

type Opened = (OwnedFd, OwnedFd, Option<(OwnedFd, OwnedFd)>);

fn open_all(port: u16) -> Result<Opened, (&'static str, io::Error)> {
    let u4 = sock(false, libc::SOCK_DGRAM, port).map_err(|e| ("UDP 0.0.0.0", e))?;
    let t4 = sock(false, libc::SOCK_STREAM, port).map_err(|e| ("TCP 0.0.0.0", e))?;
    let six = match (sock(true, libc::SOCK_DGRAM, port), sock(true, libc::SOCK_STREAM, port)) {
        (Ok(u), Ok(t)) => Some((u, t)),
        (Err(e), _) | (_, Err(e)) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => None,
        (Err(e), _) => return Err(("UDP [::]", e)),
        (_, Err(e)) => return Err(("TCP [::]", e)),
    };
    Ok((u4, t4, six))
}

pub(crate) const HANDOFF_WAIT: Duration = Duration::from_secs(2);

fn open_port(port: u16) -> Result<Opened, String> {
    let began = std::time::Instant::now();
    let mut waits = 0u32;
    loop {
        match open_all(port) {
            Ok(o) => {
                if waits > 0 {
                    eprintln!("foilgw: DNS port {port} was briefly held by a starting helper program; opened after {waits} short waits ({} ms)", began.elapsed().as_millis());
                }
                return Ok(o);
            }
            Err((what, e)) => {
                let busy = e.raw_os_error() == Some(libc::EADDRINUSE);
                if busy && began.elapsed() < HANDOFF_WAIT && only_starting_helpers_hold(port, what.starts_with("UDP")) {
                    waits += 1;
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                return Err(err(what, port, e));
            }
        }
    }
}

pub fn start(engine: Arc<Engine>, port: u16, may_ask: Arc<MayAsk>, mac_of: Arc<MacOf>, on_done: Arc<OnDone>) -> Result<Listener, String> {
    let (u4, t4, six) = open_port(port)?;
    let v6 = six.is_some();
    let (tx, rx) = watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let thread = std::thread::Builder::new()
        .name("dns".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("dns-w").enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("Couldn't start DNS: {e}")));
                    return;
                }
            };
            rt.block_on(async move {
                let mut socks = vec![(u4, t4)];
                socks.extend(six);
                let mut tasks = vec![];
                for (u, t) in socks {
                    let u = match unsafe { AsyncFd::register(u) } {
                        Ok(u) => Arc::new(u),
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("Couldn't start DNS: {e}")));
                            return;
                        }
                    };
                    let t = match tokio::net::TcpListener::from_std(std::net::TcpListener::from(t)) {
                        Ok(t) => t,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("Couldn't start DNS: {e}")));
                            return;
                        }
                    };
                    tasks.push(tokio::spawn(serve_udp(u, engine.clone(), may_ask.clone(), mac_of.clone(), on_done.clone(), rx.clone())));
                    tasks.push(tokio::spawn(serve_tcp(t, engine.clone(), may_ask.clone(), mac_of.clone(), on_done.clone(), rx.clone())));
                }
                let _ = ready_tx.send(Ok(()));
                for t in tasks {
                    let _ = t.await;
                }
            });
        })
        .map_err(|e| format!("Couldn't start DNS: {e}"))?;
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => Ok(Listener { stop: tx, thread: Some(thread), v6 }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("DNS didn't start in time.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsmod::server::{ListCfg, Outcome, Settings};
    use crate::dnsmod::wire;
    use crate::locks::{mutex, write_lock};
    use std::sync::Mutex;

    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn ephemeral_low() -> u16 {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok().and_then(|t| t.split_whitespace().next()?.parse().ok()).unwrap_or(32768)
    }

    fn bindable(port: u16) -> bool {
        let v6 = |r: io::Result<()>| r.is_ok() || r.err().and_then(|e| e.raw_os_error()) == Some(libc::EAFNOSUPPORT);
        std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok()
            && std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()
            && v6(sock(true, libc::SOCK_DGRAM, port).map(drop))
            && v6(sock(true, libc::SOCK_STREAM, port).map(drop))
    }

    fn free_port() -> u16 {
        let low = 20000u32;
        let high = u32::from(ephemeral_low()).min(30000);
        assert!(high > low + 100, "ephemeral range starts at {high}, no room below it for a test port");
        let span = high - low;
        let base = std::process::id() % span;
        loop {
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert!(n < span, "no free test port in {low}..{high}");
            let port = (low + (base + n) % span) as u16;
            if bindable(port) {
                return port;
            }
        }
    }

    fn socket_inodes() -> std::collections::HashSet<u64> {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter_map(|t| t.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            .collect()
    }

    fn bound_here(port: u16) -> Vec<String> {
        let mine = socket_inodes();
        let mut out = vec![];
        for table in ["udp", "udp6", "tcp", "tcp6"] {
            let Ok(t) = std::fs::read_to_string(format!("/proc/net/{table}")) else { continue };
            for line in t.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 10 {
                    continue;
                }
                let local = f[1].rsplit(':').next().and_then(|h| u16::from_str_radix(h, 16).ok());
                let inode: u64 = f[9].parse().unwrap_or(0);
                if local == Some(port) && inode != 0 && mine.contains(&inode) {
                    out.push(format!("{table} {line}"));
                }
            }
        }
        out
    }

    fn answer(u: &std::net::UdpSocket, b: &mut [u8]) -> usize {
        loop {
            match u.recv(b) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => return r.unwrap(),
            }
        }
    }

    fn quiet(e: &Arc<Engine>, port: u16) -> Result<Listener, String> {
        start(e.clone(), port, Arc::new(|_| true), Arc::new(|_| String::new()), Arc::new(|_, _: &[u8], _: &Done| {}))
    }

    fn blocked_engine() -> Arc<Engine> {
        let mut s = Settings::default();
        s.upstreams = vec![];
        s.lists = vec![ListCfg { id: "l".into(), name: "Ads".into(), url: String::new(), on: true }];
        let e = Arc::new(Engine::new(s));
        write_lock(&e.sets).lists.insert("l".into(), ["ads.example".to_string()].into());
        e
    }

    fn tcp_ask(c: &mut std::net::TcpStream, id: u16) {
        use std::io::{Read, Write};
        let q = wire::make_query(id, "ads.example", wire::T_A);
        c.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        c.write_all(&q).unwrap();
        let mut len = [0u8; 2];
        c.read_exact(&mut len).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        c.read_exact(&mut r).unwrap();
        assert_eq!(&r[..2], &id.to_be_bytes());
    }

    #[test]
    fn test_ports_sit_below_the_ephemeral_range() {
        let low = ephemeral_low();
        for _ in 0..5 {
            let p = free_port();
            assert!(p >= 20000 && p < low, "{p} not below {low}");
        }
    }

    #[test]
    fn stop_releases_every_socket_and_restarts_200_times() {
        let e = blocked_engine();
        let port = free_port();
        for round in 0..200 {
            let l = quiet(&e, port).unwrap_or_else(|m| panic!("round {round}: {m}"));
            let held = bound_here(port);
            assert!(held.len() >= 2, "round {round}: expected the listener's sockets on {port}, saw {held:?}");
            let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            u.connect(("127.0.0.1", port)).unwrap();
            u.send(&wire::make_query(round as u16, "x.ads.example", wire::T_A)).unwrap();
            let mut b = [0u8; 512];
            let n = answer(&u, &mut b);
            assert_eq!(wire::answer_addrs(&b[..n]), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)], "round {round}");
            let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp_ask(&mut c, round as u16);
            l.stop();
            let left = bound_here(port);
            assert!(left.is_empty(), "round {round}: sockets still bound to {port} after stop: {left:?}");
            drop(c);
        }
        let last = quiet(&e, port).unwrap();
        last.stop();
        assert!(bound_here(port).is_empty());
    }

    #[test]
    fn a_lan_client_gets_answers_from_the_gateway_link_local_ipv6_address() {
        let inet6 = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        let Some((addr, idx)) = inet6.lines().find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 6 && f[0].starts_with("fe80") && f[5] != "lo").then(|| (u128::from_str_radix(f[0], 16).unwrap(), u32::from_str_radix(f[1], 16).unwrap()))
        }) else {
            eprintln!("no link-local IPv6 address on this machine; the lab covers it");
            return;
        };
        let e = blocked_engine();
        let port = free_port();
        let l = quiet(&e, port).unwrap();
        assert!(l.v6);
        let gw = std::net::SocketAddrV6::new(Ipv6Addr::from(addr), port, 0, idx);
        let c = std::net::UdpSocket::bind(std::net::SocketAddrV6::new(Ipv6Addr::from(addr), 0, 0, idx)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.connect(gw).unwrap();
        c.send(&wire::make_query(9, "x.ads.example", wire::T_A)).unwrap();
        let mut b = [0u8; 512];
        let n = answer(&c, &mut b);
        assert_eq!(wire::answer_addrs(&b[..n]), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)], "{gw}");
        let mut t = std::net::TcpStream::connect(gw).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp_ask(&mut t, 10);
    }

    #[test]
    fn udp_tcp_v4_v6_and_busy_port() {
        let e = blocked_engine();
        let seen = Arc::new(Mutex::new(vec![]));
        let seen2 = seen.clone();
        let port = free_port();
        let l = start(e.clone(), port, Arc::new(|_| true), Arc::new(|_| "aa".to_string()), Arc::new(move |ip, _q: &[u8], d: &Done| mutex(&seen2).push((ip, d.outcome)))).unwrap();
        let mut targets = vec![format!("127.0.0.1:{port}")];
        if l.v6 && std::net::UdpSocket::bind("[::1]:0").is_ok() {
            targets.push(format!("[::1]:{port}"));
        }
        for t in &targets {
            let c = std::net::UdpSocket::bind(if t.starts_with('[') { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.connect(t).unwrap();
            c.send(&wire::make_query(5, "x.ads.example", wire::T_A)).unwrap();
            let mut b = [0u8; 512];
            let n = answer(&c, &mut b);
            assert_eq!(wire::answer_addrs(&b[..n]), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)], "{t}");
        }
        let mut c = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        for id in [7u16, 8] {
            tcp_ask(&mut c, id);
        }
        std::thread::sleep(Duration::from_millis(100));
        let got = mutex(&seen).clone();
        assert_eq!(got.len(), targets.len() + 2);
        assert!(got.iter().all(|(ip, o)| ip.is_loopback() && *o == Outcome::Blocked));
        let busy = quiet(&e, port).err().unwrap();
        assert!(busy.contains("already answers DNS"), "{busy}");
        assert!(busy.contains("(UDP 0.0.0.0 is taken)"), "{busy}");
        assert!(busy.contains("Held by: ") && busy.contains(&format!("(pid {}, ", std::process::id())), "{busy}");
        l.stop();
        let left = bound_here(port);
        assert!(left.is_empty(), "sockets still bound to {port} after stop: {left:?}");
        let again = quiet(&e, port).unwrap();
        again.stop();
        assert!(bound_here(port).is_empty());
    }

    #[test]
    fn restarts_never_fail_while_helper_programs_start_500_times() {
        let e = blocked_engine();
        let port = free_port();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawned = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let (stop, spawned) = (stop.clone(), spawned.clone());
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        if std::process::Command::new("true").status().is_ok() {
                            spawned.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        let mut failed = vec![];
        for round in 0..500 {
            match quiet(&e, port) {
                Ok(l) => l.stop(),
                Err(m) => failed.push(format!("round {round}: {m}")),
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        assert!(spawned.load(std::sync::atomic::Ordering::Relaxed) > 100, "helper programs did not run alongside the restarts");
        assert!(failed.is_empty(), "{} of 500 restarts failed: {:?}", failed.len(), &failed[..failed.len().min(3)]);
        assert!(bound_here(port).is_empty());
    }
}
