use super::*;
use crate::config::NetMode;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::mpsc::{IntoIter, Sender};
use std::thread::JoinHandle;

pub(super) fn listen_links(cfg: Option<&Config>) -> Option<Vec<String>> {
    let c = cfg.filter(|c| !c.admin_from_wan)?;
    match c.mode {
        NetMode::Bridge => Some(vec![crate::bridge::NAME.to_string(), "lo".to_string()]),
        NetMode::Router if c.safety && !c.safety_hosts.is_empty() => None,
        NetMode::Router => {
            let wan = [c.wan.as_str(), c.wan2.as_str(), crate::router::net::PPP];
            let names = std::fs::read_dir("/sys/class/net").ok()?.flatten().map(|e| e.file_name().to_string_lossy().into_owned());
            Some(names.filter(|n| !wan.contains(&n.as_str())).collect())
        }
    }
}

fn bind_link(link: &str, port: u16) -> std::io::Result<TcpListener> {
    let err = std::io::Error::last_os_error;
    unsafe {
        let mut fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let v6 = fd >= 0;
        if !v6 {
            fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        }
        if fd < 0 {
            return Err(err());
        }
        let l = TcpListener::from_raw_fd(fd);
        let (one, zero): (libc::c_int, libc::c_int) = (1, 0);
        let int = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const libc::c_void, int) != 0
            || (v6 && libc::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &zero as *const _ as *const libc::c_void, int) != 0)
            || libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, link.as_ptr() as *const libc::c_void, link.len() as libc::socklen_t) != 0
        {
            return Err(err());
        }
        let bound = if v6 {
            let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = port.to_be();
            libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        } else {
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = port.to_be();
            libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        };
        if bound != 0 || libc::listen(fd, 128) != 0 {
            return Err(err());
        }
        Ok(l)
    }
}

fn accept(l: TcpListener, tx: &Sender<TcpStream>) -> (Arc<TcpListener>, JoinHandle<()>) {
    let (l, tx) = (Arc::new(l), tx.clone());
    let mine = l.clone();
    let h = std::thread::spawn(move || {
        for s in mine.incoming() {
            match s {
                Ok(s) => {
                    if tx.send(s).is_err() {
                        return;
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return,
                Err(_) => {}
            }
        }
    });
    (l, h)
}

type Open = Vec<((String, String), Arc<TcpListener>, JoinHandle<()>)>;

fn wanted(app: &App) -> Vec<(String, String)> {
    match listen_links(read_lock(&app.cfg).as_ref()) {
        Some(v) => v.into_iter().map(|n| (std::fs::read_to_string(format!("/sys/class/net/{n}/ifindex")).unwrap_or_default(), n)).collect(),
        None => vec![(String::new(), String::new())],
    }
}

fn sync(want: &[(String, String)], open: &mut Open, port: u16, tx: &Sender<TcpStream>) -> std::io::Result<()> {
    let (keep, gone): (Open, Open) = open.drain(..).partition(|(k, ..)| want.contains(k));
    *open = keep;
    for (_, l, h) in gone {
        unsafe { libc::shutdown(l.as_raw_fd(), libc::SHUT_RDWR) };
        let _ = h.join();
    }
    let mut res = Ok(());
    for k in want {
        if open.iter().any(|(o, ..)| o == k) {
            continue;
        }
        match if k.1.is_empty() { bind_any(port) } else { bind_link(&k.1, port) } {
            Ok(l) => {
                let (l, h) = accept(l, tx);
                open.push((k.clone(), l, h));
            }
            Err(e) if res.is_ok() => res = Err(e),
            Err(_) => {}
        }
    }
    res
}

pub(super) fn follow(app: Arc<App>, port: u16) -> std::io::Result<IntoIter<TcpStream>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut open = Vec::new();
    let want = wanted(&app);
    match sync(&want, &mut open, port, &tx) {
        Err(e) if open.is_empty() && (e.kind() == std::io::ErrorKind::AddrInUse || want[0].1.is_empty()) => return Err(e),
        _ => {}
    }
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        let _ = sync(&wanted(&app), &mut open, port, &tx);
    });
    Ok(rx.into_iter())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_only_stays_off_the_wan_links() {
        let mut c = Config::parse("lan=eth3\nwan=lo\nsafety=off\nmode=router\nadmin_from=lan").unwrap();
        assert!(!listen_links(Some(&c)).unwrap().iter().any(|l| l == "lo"), "the WAN port");
        c.mode = NetMode::Bridge;
        assert_eq!(listen_links(Some(&c)).unwrap(), vec!["br-fgw", "lo"]);
        c.admin_from_wan = true;
        assert!(listen_links(Some(&c)).is_none());
        c.admin_from_wan = false;
        c.mode = NetMode::Router;
        c.safety = true;
        c.safety_hosts = vec!["10.10.10.42".parse().unwrap()];
        assert!(listen_links(Some(&c)).is_none(), "a safety host can be on the WAN side");
        assert!(listen_links(None).is_none(), "before setup");
    }
}
