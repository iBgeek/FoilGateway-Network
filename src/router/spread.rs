use std::path::Path;

const FLOWS_PER_QUEUE: u32 = 4096;
const SOCK_FLOWS: u32 = 32768;

pub fn mask(cpus: &[usize]) -> String {
    let words = cpus.iter().max().map_or(1, |m| m / 32 + 1);
    let mut w = vec![0u32; words];
    for &c in cpus {
        w[c / 32] |= 1 << (c % 32);
    }
    w.iter().rev().enumerate().map(|(i, x)| if i == 0 { format!("{x:x}") } else { format!("{x:08x}") }).collect::<Vec<_>>().join(",")
}

fn is_zero(m: &str) -> bool {
    m.trim().chars().all(|c| c == '0' || c == ',')
}

pub fn plan(root: &Path, iface: &str, n: usize) -> Vec<(std::path::PathBuf, String)> {
    let mut out = vec![];
    if n < 2 {
        return out;
    }
    let q = root.join("class/net").join(iface).join("queues");
    let Ok(rd) = std::fs::read_dir(&q) else { return out };
    let mut names: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort_by_key(|s| (s.chars().next(), s.split('-').nth(1).and_then(|x| x.parse::<usize>().ok())));
    let all: Vec<usize> = (0..n).collect();
    let tx: Vec<&String> = names.iter().filter(|s| s.starts_with("tx-")).collect();
    for name in &names {
        let d = q.join(name);
        if name.starts_with("rx-") {
            if std::fs::read_to_string(d.join("rps_cpus")).is_ok_and(|m| is_zero(&m)) {
                out.push((d.join("rps_cpus"), mask(&all)));
                out.push((d.join("rps_flow_cnt"), FLOWS_PER_QUEUE.to_string()));
            }
        }
    }
    if tx.len() > 1 {
        for (i, name) in tx.iter().enumerate() {
            let f = q.join(name).join("xps_cpus");
            if std::fs::read_to_string(&f).is_ok_and(|m| is_zero(&m)) {
                let mine: Vec<usize> = all.iter().copied().filter(|c| c % tx.len() == i).collect();
                if !mine.is_empty() {
                    out.push((f, mask(&mine)));
                }
            }
        }
    }
    out
}

pub fn apply(ifaces: &[String]) -> usize {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let root = Path::new("/sys");
    let mut writes = 0;
    for i in ifaces.iter().filter(|i| !i.is_empty()) {
        for (f, v) in plan(root, i, n) {
            if std::fs::write(&f, &v).is_ok() {
                writes += 1;
            }
        }
    }
    if writes > 0 {
        let p = "/proc/sys/net/core/rps_sock_flow_entries";
        if std::fs::read_to_string(p).is_ok_and(|v| v.trim() == "0") {
            let _ = std::fs::write(p, SOCK_FLOWS.to_string());
        }
        eprintln!("spread: packet work spread over {n} cores ({writes} queue settings)");
    }
    writes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_follow_sysfs_format() {
        assert_eq!(mask(&[0, 1, 2, 3, 4, 5, 6, 7]), "ff");
        assert_eq!(mask(&[1]), "2");
        assert_eq!(mask(&(0..40).collect::<Vec<_>>()), "ff,ffffffff");
        assert_eq!(mask(&[32]), "1,00000000");
    }

    #[test]
    fn plan_fills_only_empty_masks_and_xps_needs_queues() {
        let root = std::env::temp_dir().join(format!("fgw-spread-{}", std::process::id()));
        let q = |i: &str, n: &str| root.join("class/net").join(i).join("queues").join(n);
        for (i, n, f, v) in [("eth0", "rx-0", "rps_cpus", "00\n"), ("eth0", "tx-0", "xps_cpus", "00\n"), ("eth1", "rx-0", "rps_cpus", "0f\n"), ("eth2", "rx-0", "rps_cpus", "0\n"), ("eth2", "rx-1", "rps_cpus", "0\n"), ("eth2", "tx-0", "xps_cpus", "0\n"), ("eth2", "tx-1", "xps_cpus", "0\n")] {
            std::fs::create_dir_all(q(i, n)).unwrap();
            std::fs::write(q(i, n).join(f), v).unwrap();
        }
        let p = plan(&root, "eth0", 8);
        assert_eq!(p, vec![(q("eth0", "rx-0").join("rps_cpus"), "ff".into()), (q("eth0", "rx-0").join("rps_flow_cnt"), "4096".into())], "one send queue: no XPS");
        assert!(plan(&root, "eth1", 8).is_empty(), "a mask someone set is kept");
        assert!(plan(&root, "eth0", 1).is_empty(), "one core: nothing to spread");
        assert!(plan(&root, "nope", 8).is_empty());
        let p2 = plan(&root, "eth2", 8);
        assert!(p2.contains(&(q("eth2", "rx-1").join("rps_cpus"), "ff".into())));
        assert!(p2.contains(&(q("eth2", "tx-0").join("xps_cpus"), "55".into())) && p2.contains(&(q("eth2", "tx-1").join("xps_cpus"), "aa".into())), "{p2:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
