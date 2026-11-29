//! Build-time inputs that live in the repo, so a fresh clone builds with
//! plain `cargo build`:
//! - the systemd unit, taken from the one written by scripts/install.sh
//!   (one copy only, so the installer and the binary never disagree);
//! - the release signing public key from keys/release-signing.pub, if the
//!   publisher has made one. FOILGW_RELEASE_PUBKEY_FILE points at another
//!   public key file (forks, or testing with a throwaway key).
use std::{env, fs, path::Path};

fn main() {
    let out = env::var("OUT_DIR").unwrap();
    let out = Path::new(&out);

    println!("cargo:rerun-if-changed=scripts/install.sh");
    let script = fs::read_to_string("scripts/install.sh").expect("scripts/install.sh is missing");
    let unit = script
        .split_once("<<'UNIT'\n")
        .and_then(|(_, rest)| rest.split_once("\nUNIT\n"))
        .map(|(body, _)| format!("{body}\n"))
        .expect("scripts/install.sh has no <<'UNIT' ... UNIT block");
    fs::write(out.join("foilgw.service"), unit).unwrap();

    println!("cargo:rerun-if-env-changed=FOILGW_RELEASE_PUBKEY_FILE");
    let key_path = env::var("FOILGW_RELEASE_PUBKEY_FILE").unwrap_or_else(|_| "keys/release-signing.pub".into());
    println!("cargo:rerun-if-changed={key_path}");
    let key = fs::read_to_string(&key_path).unwrap_or_default();
    if !key.trim().is_empty() && !key.contains("-----BEGIN PUBLIC KEY-----") {
        panic!("{key_path} is not a PEM public key (expected -----BEGIN PUBLIC KEY-----)");
    }
    fs::write(out.join("release-signing.pub"), key).unwrap();
}
