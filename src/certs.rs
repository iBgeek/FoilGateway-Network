use crate::locks::{mutex, read_lock, write_lock};
use rcgen::{BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints, SanType};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

const CA_NAME: &str = "FoilGateway local CA";
const CA_DAYS: i64 = 3650;
const CERT_DAYS: i64 = 397;
const RENEW_DAYS: i64 = 30;

static LIVE: RwLock<Option<Arc<CertifiedKey>>> = RwLock::new(None);
static ISSUING: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub struct Resolver;

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        read_lock(&LIVE).clone()
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Info {
    pub subject: String,
    pub sha256: String,
    pub not_after: i64,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub ca: Option<Info>,
    pub server: Option<Info>,
    pub legacy: bool,
    #[serde(default)]
    pub ca_replaced: i64,
    #[serde(default)]
    pub ca_notice_seen: bool,
}

fn p(dir: &str, f: &str) -> PathBuf {
    Path::new(dir).join(f)
}

fn now() -> i64 {
    crate::caplog::now()
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("new");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn write_public(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn fingerprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, der).as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn thumbprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    rustls_pemfile::certs(&mut pem.as_bytes()).next()?.ok().map(|c| c.to_vec())
}

fn when(days: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(now() + days * 86400).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

fn ca_params() -> CertificateParams {
    let mut c = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_NAME);
    dn.push(DnType::OrganizationName, "FoilGateway");
    c.distinguished_name = dn;
    c.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    c.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let mut permitted: Vec<GeneralSubtree> = PERMITTED_DNS.iter().map(|d| GeneralSubtree::DnsName(d.to_string())).collect();
    if let Some(h) = host_label() {
        permitted.push(GeneralSubtree::DnsName(h));
    }
    permitted.extend(PERMITTED_NETS.iter().filter_map(|n| n.parse::<CidrSubnet>().ok()).map(GeneralSubtree::IpAddress));
    c.name_constraints = Some(NameConstraints { permitted_subtrees: permitted, excluded_subtrees: vec![] });
    c
}

const PERMITTED_DNS: [&str; 5] = ["local", "foilgateway", "lan", "home.arpa", "internal"];
const PERMITTED_NETS: [&str; 8] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10"];

fn host_label() -> Option<String> {
    let h = std::fs::read_to_string("/etc/hostname").ok()?;
    let h = h.trim().to_ascii_lowercase();
    (!h.is_empty() && h.len() <= 63 && !h.contains('.') && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then_some(h)
}

pub fn permitted(name: &str) -> bool {
    match name.parse::<std::net::IpAddr>() {
        Ok(ip) => PERMITTED_NETS.iter().any(|n| crate::web::net_has(n, ip)),
        Err(_) => {
            let n = name.to_ascii_lowercase();
            let under = |d: &str| n == d || n.ends_with(&format!(".{d}"));
            PERMITTED_DNS.iter().any(|d| under(d)) || host_label().is_some_and(|h| under(&h))
        }
    }
}

fn has_name_limits(der: &[u8]) -> bool {
    der.windows(5).any(|w| w == [0x06, 0x03, 0x55, 0x1d, 0x1e])
}

pub fn wanted_names() -> Vec<String> {
    let mut names = vec!["foilgateway.local".to_string(), "foilgateway".to_string()];
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            names.push(h.to_string());
            names.push(format!("{h}.local"));
        }
    }
    names.push(crate::anyport::SETUP_ADDR.to_string());
    names.extend(crate::dhcp::FALLBACKS.iter().map(|f| f.to_string()));
    let mut ips: Vec<String> = crate::net::ports().iter().chain(crate::net::bridge_port().iter()).flat_map(|p| p.ips.iter().map(|i| i.split('/').next().unwrap_or("").to_string())).collect();
    ips.retain(|i| !i.is_empty() && !i.starts_with("fe80"));
    ips.sort();
    names.extend(ips);
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()) && permitted(n));
    names
}

pub fn state(dir: &str) -> State {
    std::fs::read_to_string(p(dir, "certs.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_state(dir: &str, s: &State) -> Result<(), String> {
    let body = serde_json::to_string_pretty(s).map_err(|e| format!("certs state: {e}"))?;
    write_public(&p(dir, "certs.json"), &body)
}

fn ensure_ca(dir: &str, st: &mut State) -> Result<KeyPair, String> {
    let key_pem = std::fs::read_to_string(p(dir, "ca-key.pem"));
    let ca_der = std::fs::read_to_string(p(dir, "ca.pem")).ok().as_deref().and_then(pem_der);
    if let (Ok(k), Some(der)) = (&key_pem, &ca_der) {
        if has_name_limits(der) {
            if st.ca.as_ref().is_none_or(|c| c.sha256 != fingerprint(der)) {
                st.ca = Some(Info { subject: CA_NAME.into(), sha256: fingerprint(der), not_after: 0, names: vec![] });
            }
            return KeyPair::from_pem(k).map_err(|e| e.to_string());
        }
        let _ = std::fs::rename(p(dir, "ca.pem"), p(dir, "ca-old-unlimited.pem"));
        let _ = std::fs::remove_file(p(dir, "ca-key.pem"));
        st.ca_replaced = now();
        st.ca_notice_seen = false;
    }
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut c = ca_params();
    c.not_before = when(-1);
    c.not_after = when(CA_DAYS);
    let cert = c.self_signed(&key).map_err(|e| e.to_string())?;
    write_private(&p(dir, "ca-key.pem"), &key.serialize_pem())?;
    write_public(&p(dir, "ca.pem"), &cert.pem())?;
    st.ca = Some(Info { subject: CA_NAME.into(), sha256: fingerprint(cert.der()), not_after: now() + CA_DAYS * 86400, names: vec![] });
    Ok(key)
}

pub fn issue(dir: &str, names: Vec<String>) -> Result<State, String> {
    let _one = mutex(&ISSUING);
    let mut st = state(dir);
    let ca_key = ensure_ca(dir, &mut st)?;
    let issuer = ca_params().self_signed(&ca_key).map_err(|e| e.to_string())?;
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let mut c = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "foilgateway.local");
    c.distinguished_name = dn;
    c.subject_alt_names = names
        .iter()
        .filter_map(|n| match n.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(SanType::IpAddress(ip)),
            Err(_) => n.clone().try_into().ok().map(SanType::DnsName),
        })
        .collect();
    c.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    c.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    c.not_before = when(-1);
    c.not_after = when(CERT_DAYS);
    let cert = c.signed_by(&key, &issuer, &ca_key).map_err(|e| e.to_string())?;
    let ca_pem = std::fs::read_to_string(p(dir, "ca.pem")).map_err(|e| e.to_string())?;
    write_private(&p(dir, "key.pem"), &key.serialize_pem())?;
    write_public(&p(dir, "cert.pem"), &(cert.pem() + &ca_pem))?;
    st.server = Some(Info { subject: "foilgateway.local".into(), sha256: fingerprint(cert.der()), not_after: now() + CERT_DAYS * 86400, names });
    st.legacy = false;
    save_state(dir, &st)?;
    load(dir)?;
    Ok(st)
}

pub fn load(dir: &str) -> Result<(), String> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(p(dir, "cert.pem")).map_err(|e| e.to_string())?)).collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(p(dir, "key.pem")).map_err(|e| e.to_string())?)).map_err(|e| e.to_string())?.ok_or("no key in key.pem")?;
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    *write_lock(&LIVE) = Some(Arc::new(CertifiedKey::new(certs, signer)));
    Ok(())
}

pub fn startup(dir: &str) -> Result<(), String> {
    let mut st = state(dir);
    let had_cert = std::fs::metadata(p(dir, "cert.pem")).is_ok() && std::fs::metadata(p(dir, "key.pem")).is_ok();
    let ours = had_cert && !st.legacy && st.server.as_ref().is_some_and(|s| {
        let pem = std::fs::read_to_string(p(dir, "cert.pem")).unwrap_or_default();
        pem_der(&pem).is_some_and(|d| fingerprint(&d) == s.sha256)
    });
    ensure_ca(dir, &mut st)?;
    save_state(dir, &st)?;
    if ours {
        load(dir)
    } else {
        issue(dir, wanted_names()).map(|_| ())
    }
}

pub fn check(dir: &str) -> Option<Result<State, String>> {
    let st = state(dir);
    if st.legacy || st.server.is_none() {
        return Some(issue(dir, wanted_names()));
    }
    let s = st.server.as_ref()?;
    let names = wanted_names();
    let missing = names.iter().any(|n| !s.names.contains(n));
    if !missing && s.not_after - now() > RENEW_DAYS * 86400 {
        return None;
    }
    Some(issue(dir, names))
}

pub fn served_by_old_ca(dir: &str) -> bool {
    let chain = std::fs::read_to_string(p(dir, "cert.pem")).unwrap_or_default();
    let issuer = rustls_pemfile::certs(&mut chain.as_bytes()).nth(1).and_then(|c| c.ok()).map(|c| fingerprint(&c));
    let ca = ca_der(dir).ok().map(|d| fingerprint(&d));
    issuer.is_some() && issuer != ca
}

pub fn notice_seen(dir: &str) -> Result<(), String> {
    let _one = mutex(&ISSUING);
    let mut st = state(dir);
    st.ca_notice_seen = true;
    save_state(dir, &st)
}

pub fn ca_pem(dir: &str) -> Result<String, String> {
    std::fs::read_to_string(p(dir, "ca.pem")).map_err(|e| e.to_string())
}

pub fn ca_der(dir: &str) -> Result<Vec<u8>, String> {
    pem_der(&ca_pem(dir)?).ok_or("ca.pem unreadable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> String {
        let d = std::env::temp_dir().join(format!("fg-certs-{}", crate::auth::token()));
        std::fs::create_dir_all(&d).unwrap();
        d.display().to_string()
    }

    #[test]
    fn issues_from_own_ca_with_private_keys() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        startup(&d).unwrap();
        let st = issue(&d, vec!["foilgateway.local".into(), "192.168.1.50".into()]).unwrap();
        for k in ["ca-key.pem", "key.pem"] {
            assert_eq!(std::fs::metadata(p(&d, k)).unwrap().permissions().mode() & 0o777, 0o600, "{k}");
        }
        assert!(!st.legacy && st.server.as_ref().unwrap().not_after > now() + 300 * 86400);
        let ca1 = ca_pem(&d).unwrap();
        issue(&d, vec!["foilgateway.local".into()]).unwrap();
        assert_eq!(ca1, ca_pem(&d).unwrap());
        let mut s = state(&d);
        s.server.as_mut().unwrap().names = vec![];
        save_state(&d, &s).unwrap();
        assert!(check(&d).unwrap().is_ok());
        assert!(check(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_ca_is_name_limited_and_kept_when_certs_json_is_lost() {
        let d = tmp();
        startup(&d).unwrap();
        let der = ca_der(&d).unwrap();
        assert!(has_name_limits(&der), "the CA carries name limits");
        let fp = state(&d).ca.unwrap().sha256;
        std::fs::remove_file(p(&d, "certs.json")).unwrap();
        startup(&d).unwrap();
        assert_eq!(state(&d).ca.unwrap().sha256, fp, "same CA after certs.json was lost");
        assert_eq!(state(&d).ca_replaced, 0);
        assert!(permitted("foilgateway.local") && permitted("192.168.1.50") && permitted("fd00::1") && permitted("100.64.1.1"));
        assert!(!permitted("example.com") && !permitted("8.8.8.8") && !permitted("2001:db8::1"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unlimited_ca_is_replaced_and_its_key_deleted_but_the_page_keeps_working() {
        let d = tmp();
        let key = KeyPair::generate().unwrap();
        let mut c = ca_params();
        c.name_constraints = None;
        let old = c.self_signed(&key).unwrap();
        write_private(&p(&d, "ca-key.pem"), &key.serialize_pem()).unwrap();
        write_public(&p(&d, "ca.pem"), &old.pem()).unwrap();
        let mut st = State { ca: Some(Info { subject: CA_NAME.into(), sha256: fingerprint(old.der()), not_after: 0, names: vec![] }), ..Default::default() };
        save_state(&d, &st).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut lp = CertificateParams::new(vec!["foilgateway.local".to_string()]).unwrap();
        lp.not_after = when(CERT_DAYS);
        let leaf = lp.signed_by(&leaf_key, &old, &key).unwrap();
        write_private(&p(&d, "key.pem"), &leaf_key.serialize_pem()).unwrap();
        write_public(&p(&d, "cert.pem"), &(leaf.pem() + &old.pem())).unwrap();
        st.server = Some(Info { subject: "foilgateway.local".into(), sha256: fingerprint(leaf.der()), not_after: now() + CERT_DAYS * 86400, names: wanted_names() });
        save_state(&d, &st).unwrap();
        startup(&d).unwrap();
        let st = state(&d);
        assert!(st.ca_replaced > 0 && !st.ca_notice_seen);
        assert!(has_name_limits(&ca_der(&d).unwrap()), "new CA is limited");
        assert_ne!(st.ca.unwrap().sha256, fingerprint(old.der()));
        assert!(std::fs::metadata(p(&d, "ca-old-unlimited.pem")).is_ok());
        assert!(!std::fs::read_to_string(p(&d, "ca-key.pem")).unwrap().contains(&key.serialize_pem()), "old key is gone");
        assert!(std::fs::read_to_string(p(&d, "cert.pem")).unwrap().starts_with(&leaf.pem()));
        assert!(served_by_old_ca(&d));
        issue(&d, wanted_names()).unwrap();
        assert!(!served_by_old_ca(&d));
        notice_seen(&d).unwrap();
        assert!(state(&d).ca_notice_seen);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn old_self_signed_cert_is_replaced_at_start() {
        let d = tmp();
        let c = rcgen::generate_simple_self_signed(vec!["foilgateway".into()]).unwrap();
        std::fs::write(p(&d, "cert.pem"), c.cert.pem()).unwrap();
        std::fs::write(p(&d, "key.pem"), c.key_pair.serialize_pem()).unwrap();
        let mut st = state(&d);
        ensure_ca(&d, &mut st).unwrap();
        st.legacy = true;
        save_state(&d, &st).unwrap();
        startup(&d).unwrap();
        let st = state(&d);
        let pem = std::fs::read_to_string(p(&d, "cert.pem")).unwrap();
        assert!(!st.legacy && st.ca.is_some() && pem != c.cert.pem());
        assert!(pem.ends_with(&ca_pem(&d).unwrap()), "chain carries the CA");
        std::fs::write(p(&d, "cert.pem"), c.cert.pem()).unwrap();
        std::fs::write(p(&d, "key.pem"), c.key_pair.serialize_pem()).unwrap();
        startup(&d).unwrap();
        assert_ne!(std::fs::read_to_string(p(&d, "cert.pem")).unwrap(), c.cert.pem());
        let _ = std::fs::remove_dir_all(&d);
    }
}
