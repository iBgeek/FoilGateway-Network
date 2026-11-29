# Release signing key

`release-signing.pub` here is the publisher's Ed25519 **public** key. It is
built into every `foilgw` binary and into the release copy of `install.sh`,
and both refuse an update whose `SHA256SUMS.sig` does not verify with it.

The matching **private** key never goes in this repository. It lives only on
the publisher's machine (default `~/.config/foilgateway/release-signing.key`)
and is created by `scripts/make-github-release.sh` the first time it runs.

Forks that publish their own releases: delete `release-signing.pub`, run the
release script to make your own key, commit the new public key and rebuild.
