# Tests

Everything here runs on any Linux machine; no path outside the repository is
assumed. Settings come from environment variables.

## Unit tests (no root)

```sh
cargo test
```

Covers rules generation, sign-in, the API, the updater (including refusing
unsigned or tampered updates) and the rest of the binary.

## Installer signature check (no root)

```sh
sh tests/install-signature.sh
```

Checks that `scripts/install.sh` refuses a tampered release, a missing or
foreign signature and an installer without a key, using a throwaway key in a
temporary folder. Needs OpenSSL 3. Optional `BIN`/`BIN_KEY` (see the script)
also test the fallback that uses an installed `foilgw`.

## Real kernel tests (root, throwaway network namespaces)

These build small networks in namespaces and never touch the host's own
links. They need `ip`, `nft`, `python3` and `curl`.

```sh
cargo build --release
sudo env BIN=$PWD/target/release/foilgw bash tests/bridge.sh
```

`BIN` picks the binary (default: the musl release build).

## Browser tests (root for the namespace ones)

`*.cjs`, `browser.js`, `anyport.js`, `dash.js`, `nodhcp.js` drive Chrome with
puppeteer-core:

- `CHROME` - the Chrome or Chromium binary (default `/usr/bin/google-chrome`).
- `NODE_PATH` - where `puppeteer-core` is installed (`npm install puppeteer-core`).
- `SHOTS` / `FOILGW_TEST_EVIDENCE` / `OUT` - where screenshots and logs go.

`web.sh`, `anyport.sh`, `nodhcp.sh`, `networkd.sh` and `net120.sh` set up
their own namespaces and call the matching browser script. `run120.sh` is the
full upgrade bench: set `V` (output folder) and `OLD` (the older
`foilgw-x86_64` to upgrade from). The webhook receiver used by the
notification tests (`hookrx.py`) runs inside the bench, at the bench
router's address, not on any real network.

`ui-110.cjs` takes screenshots against the stand-in data in
`tests/fixtures/marketing/` (documentation addresses only).
