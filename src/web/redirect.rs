use super::*;

pub(super) fn download(body: Result<Vec<u8>, String>, kind: &'static str, name: &str) -> Resp {
    match body {
        Ok(b) => {
            let mut r = resp(200, kind, b);
            r.extra.push(format!("Content-Disposition: attachment; filename=\"{name}\""));
            r
        }
        Err(e) => bad(e),
    }
}

pub(super) fn certs(app: &App) -> Value {
    let st = crate::certs::state(&app.dir);
    let thumb = crate::certs::ca_der(&app.dir).map(|d| crate::certs::thumbprint(&d)).unwrap_or_default();
    let old_issuer = st.ca_replaced > 0 && crate::certs::served_by_old_ca(&app.dir);
    json!({ "ca": st.ca, "ca_thumbprint": thumb, "server": st.server, "names": crate::certs::wanted_names(), "now": now(), "ca_replaced": st.ca_replaced, "ca_notice_seen": st.ca_notice_seen, "served_by_old_ca": old_issuer })
}

pub(super) fn redirect(to: &str) -> Resp {
    let mut r = resp(303, "text/plain", "");
    r.extra.push(format!("Location: {to}"));
    r
}

pub(super) fn encode_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(super) fn same_site_path(p: &str) -> Option<&str> {
    let p = p.trim();
    let b = p.as_bytes();
    if !p.starts_with('/') || p.starts_with("//") || b.get(1) == Some(&b'\\') {
        return None;
    }
    if b.contains(&b'\\') || p.contains("://") {
        return None;
    }
    if b.iter().any(|c| *c < 0x20 || *c == b' ' || *c == 0x7f) {
        return None;
    }
    Some(p)
}

pub(super) fn request_next(req: &Req) -> Option<String> {
    if req.path == "/login" || req.path == "/setup" || req.path.starts_with("/api/") || req.path.starts_with("/s/") {
        return None;
    }
    same_site_path(&req.path)?;
    let mut n = req.path.clone();
    if !req.query.is_empty() {
        let mut parts: Vec<String> = req.query.iter().map(|(k, v)| format!("{}={}", encode_query(k), encode_query(v))).collect();
        parts.sort();
        n.push('?');
        n.push_str(&parts.join("&"));
    }
    same_site_path(&n).map(str::to_string)
}

pub(super) fn login_href(req: &Req) -> String {
    match request_next(req) {
        Some(n) => format!("/login?next={}", encode_query(&n)),
        None => "/login".into(),
    }
}

pub(super) fn login_redirect(req: &Req) -> Resp {
    redirect(&login_href(req))
}

pub(super) fn login_unauthorized(req: &Req) -> Resp {
    resp(401, "application/json", json!({"error": "Please sign in again.", "redirect": login_href(req)}).to_string())
}

pub(super) fn cert(dir: &str) -> Result<Arc<rustls::ServerConfig>, String> {
    crate::certs::startup(dir)?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(crate::certs::Resolver));
    Ok(Arc::new(cfg))
}
