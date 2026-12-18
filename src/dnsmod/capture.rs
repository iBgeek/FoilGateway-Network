use crate::rules::MARK_LAN;

pub const PORT: u16 = 5335;
pub const TABLE: &str = "foilgateway_dns";

pub fn table_text(port: u16) -> String {
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n  chain catch {{\n    type nat hook prerouting priority dstnat; policy accept;\n    meta mark {MARK_LAN} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{port}\n  }}\n}}\n"
    )
}

pub fn on(port: u16) -> Result<(), String> {
    crate::nft(&["-f", "-"], Some(&table_text(port))).map(|_| ()).map_err(|e| format!("Couldn't start catching DNS: {e}"))
}

pub fn off() {
    let _ = crate::nft(&["-f", "-"], Some(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n")));
}

pub fn is_on() -> bool {
    crate::nftnl::table_exists("inet", TABLE)
}

pub fn caught() -> Option<u64> {
    crate::nftnl::rules("inet", TABLE).ok()?.into_iter().find_map(|r| r.packets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_only_lan_dns_to_the_private_port() {
        let t = table_text(PORT);
        assert!(t.starts_with(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n")), "replaces atomically");
        assert!(t.contains("hook prerouting priority dstnat"));
        assert!(t.contains(&format!("meta mark {MARK_LAN} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :5335")));
        assert!(!t.contains("0x00466710"), "never catches the router side");
    }
}
