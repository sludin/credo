# Deploying a corgi to FreeBSD / OPNsense

`scripts/install` supports FreeBSD-family targets (OPNsense, pfSense, plain FreeBSD) for **corgi** by setting
`"platform": "freebsd"` in the corgi entry of `.install.json`. The Linux path (systemd, `useradd`) is unchanged.

## What differs from Linux

| Linux target | FreeBSD target |
|---|---|
| `useradd`/`groupadd`, `credo-cert` group | `pw groupadd/useradd corgi` with a fixed id below 2000, no `credo-cert` group |
| systemd unit `credo-corgi` | rc.d script `/usr/local/etc/rc.d/corgi` (runs `daemon -u corgi`), enable flag in `/etc/rc.conf.d/corgi` |
| `sudo systemctl restart` after deploy | `sudo service corgi onerestart` (works while `corgi_enable="NO"`) |
| passwordless sudo assumed | one interactive `sudo` at setup; setup installs `/usr/local/etc/sudoers.d/credo-corgi` limited to `rsync` as corgi, `service corgi *`, and `tee` of `corgi.config.json` |

## Entry in `.install.json`

```json
{
  "name": "corgi-06",
  "host": "opnsense",
  "platform": "freebsd",
  "remoteDir": "/var/apps/credo/corgi",
  "rustTarget": "x86_64-unknown-freebsd",
  "rustProfile": "release",
  "serviceName": "corgi",
  "sudoRsync": true,
  "remoteUser": "corgi",
  "rsyncOpts": "-O",
  "serviceUid": 1010,
  "initialConfig": "/path/to/credo-config/hosts/opnsense/corgi.config.json"
}
```

`serviceUid` (default 1010; also the gid unless `serviceGid` is set) must stay **below 2000**: OPNsense rebuilds
`/etc/passwd` and `/etc/group` from `config.xml` and deletes unknown accounts with ids of 2000 and above. Do not set
`remoteGroup`, so the deploy does not need a passwordless `chown`. `initialConfig` is installed only when the box has no
`corgi.config.json` yet.

## Steps

1. **Fix SSH first.** The `host` must work non-interactively with a key (`ssh opnsense true`).
2. **Setup (once, asks for your sudo password once):**
   ```bash
   ./scripts/install setup corgi:corgi-06 --dry-run   # shows the exact root script
   ./scripts/install setup corgi:corgi-06
   ```
   It installs `rsync` from the OPNsense repository if missing, creates the `corgi` account, `/var/apps/credo/corgi`
   with `store/{archive,live,pending}`, the CA bundle, `vars.json`, the initial config, the rc.d script,
   `corgi_enable="NO"`, and the sudoers drop-in. It is idempotent and safe to repeat.
3. **Deploy:** `./scripts/install corgi:corgi-06` cross-builds with `cargo zigbuild --target x86_64-unknown-freebsd`
   (needs `rustup target add x86_64-unknown-freebsd`), rsyncs the binary as the `corgi` user and runs
   `service corgi onerestart`.
4. **Enroll** exactly as in the [bootstrap guide](../bootstrap-guide.md#phase-5--enroll-each-corgi), with the box paths:
   ```bash
   sudo -u corgi sh -c 'cd /var/apps/credo/corgi && ./corgi bootstrap'        # prints token + fingerprint
   # on the Shepherd host (production: your admin mTLS cert and key, there is no admin token any more):
   #   shepherd bootstrap corgi --name corgi-06 --corgi-url https://corgi-06.vigilcert.com:7001 ... --admin-cert <admin.pem> --admin-key <admin.key>
   ```
   `corgi bootstrap` listens on `mtlsPort` (7001), not on `bootstrapPort`, so the enrollment URL uses port 7001.
   Stop the bootstrap process (Ctrl-C) when enrollment finishes, then `sudo service corgi onestart`.
5. **Enable at boot:** `echo 'corgi_enable="YES"' | sudo tee /etc/rc.conf.d/corgi`. Reboot once to prove it.

## Notes and limits

- The agent binary must be owned by the account it runs as (corgi checks this); the deploy runs rsync as `corgi`, so it is.
- Logs: `/var/log/corgi.log` (written by `daemon`). `/var/log` is `noexec`; the binary lives under `/var/apps`, which is not.
- Keep `/var/apps/credo` off OPNsense's optional `/var` RAM disk, and back it up: it is not in `config.xml`.
- Hooks run as the `corgi` user without a shell. A hook that must change OPNsense itself (for example installing the GUI
  certificate) should use an OPNsense API key held by the `corgi` account, not root.
- **Dependency: `jq`.** The GUI-certificate hook (`credo-config/hosts/opnsense/opnsense-gui-cert.sh`) is plain POSIX `sh`
  and uses `curl` and `jq`. `jq` is a package, not part of the FreeBSD base system. It is installed on a standard
  OPNsense today, but a reinstall or upgrade can remove it. If the hook fails with "jq is not installed", run as root:
  `pkg install -y jq`. The hook checks for both tools and prints that command in its error.
- The hook reads its API key and secret from `/var/apps/credo/corgi/opnsense-api.conf` (owner `corgi`, mode 600; lines
  `key=...` and `secret=...`). The key belongs to a dedicated OPNsense user in a group holding only
  *System: Trust: Certificates* and *Status: Services*.
- Only corgi is covered. Shepherd, Vigil and the dashboard remain Linux-only in `scripts/install`.
