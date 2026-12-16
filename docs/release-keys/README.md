# PhoneCluster release keys

Every PhoneCluster release is an annotated `vX.Y.Z` tag signed with the maintainer's own key.
This folder holds the **public** half of that key:

- `maintainer.pub`: an SSH public key (one line, `ssh-ed25519 AAAA...`), or
- `maintainer.asc`: an armored GPG public key.

`scripts/release.sh` adds the maintainer's key here in the first release commit. The Release
workflow checks each pushed tag against the keys in this folder **on main** before it publishes
anything. CI never holds a private key.

## Trust the key on a phone (once)

Compare the fingerprint with one the maintainer published somewhere you trust (the README of
the repository, a release note, a message from them), then:

```bash
pc update trust-key https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/docs/release-keys/maintainer.pub \
  --fingerprint SHA256:<fingerprint the maintainer published> --require-signed
pc update
pc update status
```

- `--fingerprint` refuses the key if it differs. Without it, `pc update trust-key` shows the
  fingerprint and asks you to type `yes`.
- An SSH key goes into `~/.config/phonecluster/allowed_signers` (mode 0600, outside the checkout)
  and the checkout's `.git/config` gets `gpg.ssh.allowedSignersFile`. Nothing else on the phone
  changes.
- A GPG key (`maintainer.asc`) is imported into your keyring with ultimate owner trust, which
  `git tag -v` needs.
- `--require-signed` (or later `pc update require-signed on`) makes `pc update` and re-runs of
  `install.sh` refuse anything that is not a release signed by a trusted key. Turn it off again
  with `pc update require-signed off`.

Downloading the key from this repository only proves that it is the key in this repository.
The fingerprint check is what ties it to the maintainer.

## Changing the key

Replacing the key is a deliberate change: update the file here in its own reviewed commit on
main before tagging with the new key. Phones keep trusting the old key until you run
`pc update trust-key` with the new one; remove an old SSH key by deleting its line from
`~/.config/phonecluster/allowed_signers`.
