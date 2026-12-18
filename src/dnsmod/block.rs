use std::collections::HashSet;

pub fn line_domain(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
        return None;
    }
    let d = if let Some(r) = line.strip_prefix("||") {
        let r = r.strip_suffix('^')?;
        r
    } else {
        let mut parts = line.split_whitespace();
        let first = parts.next()?;
        match parts.next() {
            Some(second) if first.parse::<std::net::IpAddr>().is_ok() => second,
            Some(_) => return None,
            None => first,
        }
    };
    clean(d)
}

pub fn clean(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase();
    if d.len() > 253 || !d.contains('.') || d.rsplit('.').next().is_some_and(|t| t.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let ok = d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    if !ok || matches!(d.as_str(), "localhost.localdomain" | "local" | "broadcasthost") {
        return None;
    }
    Some(d)
}

pub fn parse(text: &str) -> HashSet<String> {
    text.lines().filter_map(line_domain).collect()
}

pub fn covers<'a>(set: &HashSet<String>, name: &'a str) -> Option<&'a str> {
    let mut n = name;
    loop {
        if set.contains(n) {
            return Some(n);
        }
        match n.find('.') {
            Some(i) => n = &n[i + 1..],
            None => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let s = parse("# c\n0.0.0.0 Ads.Example.com\n127.0.0.1\tt.example.net # x\n||track.example.org^\n||x.com^$third-party\nplain.example\n!adblock comment\n0.0.0.0 0.0.0.0\nlocalhost\nbad domain here\nwww.example.io.\n*.wild.example\n");
        let mut v: Vec<_> = s.into_iter().collect();
        v.sort();
        assert_eq!(v, ["ads.example.com", "plain.example", "t.example.net", "track.example.org", "wild.example", "www.example.io"]);
    }

    #[test]
    fn parents_match_children_do_not() {
        let s: HashSet<String> = ["example.com".to_string()].into();
        assert_eq!(covers(&s, "a.b.example.com"), Some("example.com"));
        assert_eq!(covers(&s, "example.com"), Some("example.com"));
        assert_eq!(covers(&s, "com"), None);
        assert_eq!(covers(&s, "notexample.com"), None);
    }
}
