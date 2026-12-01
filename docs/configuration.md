# Configuration

[← back to the README](../README.md)

All settings live in `xo-config.cfg`. See
[sample-xo-config.cfg](../sample-xo-config.cfg) for full documentation of every
option.

Key settings:

| Option | Default | Description |
|--------|---------|-------------|
| `HTTP_PORT` | 80 | HTTP port |
| `HTTPS_PORT` | 443 | HTTPS port |
| `INSTALL_DIR` | /opt/xen-orchestra | Installation directory |
| `SSL_CERT_DAYS` | 825 | Validity of the generated self-signed certificate, in days (see below) |
| `GIT_BRANCH` | master | Git branch (tags are not supported) |
| `NODE_VERSION` | 24 | Node.js version: a major (e.g. `24`), a pinned release (e.g. `24.15.0`), or `lts` for the newest LTS line (Node.js 26 breaks XO Proxy calls for now) |
| `SERVICE_USER` | root | Service user (see below) |
| `BACKUP_KEEP` | 5 | Number of backups to retain (see below) |
| `SNAPSHOT_KEEP` | 3 | Number of pre-update/pre-rebuild VM snapshots to retain (see below) |
| `SNAPSHOT_RETENTION_DAYS` | 14 | Also delete a VM snapshot once it's older than this many days (see below) |
| `TURBO_CACHE_ENABLED` | true | Reuse turbo's local build cache on `--update` instead of rebuilding every package (`--rebuild` always builds cold) |
| `BIND_ADDRESS` | 0.0.0.0 | Bind address |
| `REVERSE_PROXY_TRUST` | false | Trust X-Forwarded headers from proxy IP (`loopback` is always trusted) |
| `PUBLIC_URL` | *(unset)* | Public URL advertised to external entities (e.g. XO Lite) |
| `ENCRYPT_REDIS_CREDENTIALS` | false | Encrypt Redis credentials at rest — XCP-ng guests only (see below) |
| `TEMPLATE_BUILD_METHOD` | auto | How `--build-templates` reaches the pool: `auto`, `api` or `ssh` (see below) |
| `XO_URL` | *(unset)* | Base URL of the XO instance the API build path talks to; unset means localhost |
| `XO_API_TOKEN` | *(unset)* | XO API token, used by the pre-update task check, `--build-templates` and the XO Proxy install (which uses it instead of asking for the XO login, and needs it if the XO account uses MFA) |
| `TWINSTOR_VERSION` / `TWINSTOR_SHA256` | 0.7.4 / *(its published hash)* | The TwinStor bundle `--twinstor` installs on both hosts, and its SHA-256, which is checked on each host before anything is extracted (see [twinstor.md](twinstor.md)) |
| `XO_PROXY_CHANNEL` | latest | Update channel `--proxy` tells you to put the XO Proxy on: `latest` or `stable` (see the README) |

## The config file is migrated automatically

The script appends config keys added since your file was written, and rewrites
its `CONFIG_VERSION=` line, on the first run after an upgrade. It does this
without asking, takes no backup, and has no flag to skip it. Any command that
reads the config triggers it, `--build-templates` included.

It only ever adds: new keys arrive commented-out with their explanations, keys
already in your file are untouched, and no key is renamed or removed. Once the
file is at the current schema version (**v4**) the migration returns
immediately, so it is one write per upgrade rather than something that happens
on every run.

## `TEMPLATE_BUILD_METHOD`

`--build-templates` can reach the pool two ways, and this picks between them:

- `auto` *(default)* — use Xen Orchestra's API when it is reachable and
  authenticated, otherwise fall back to SSH on the pool master and say why.
- `api` — use the API only; fail rather than fall back.
- `ssh` — use SSH only, never contacting the API. This is how template
  building worked before this option existed.

The API path needs no pool-master root password, which is the point of it: run
from the XO VM this project deploys, XO is on localhost and `XO_API_TOKEN`
already exists for the pre-update task check. It does need `qemu-img` and
`xo-cli` on the machine running the build. The choice is made by a preflight
before anything is created on the pool, so a fallback costs nothing.


## `SSL_CERT_DAYS`

825 is the maximum most security policies allow; a longer-lived certificate is
a common audit finding. Existing certificates are never regenerated — delete
the files in `SSL_CERT_DIR` and run `--reconfigure` to reissue.

## `SERVICE_USER`

Root is the default because it avoids permission issues with privileged ports,
NFS/CIFS mounts, and XenStore. Set to any username to run non-root
(recommended by the official XO docs) — the script configures the required
sudoers, capability, group, and udev rules automatically.

## `BACKUP_KEEP` rotation

The retention policy only applies to backups created by the current version of
the script. Backups made by older script versions may use a different naming
convention and will **not** be counted or pruned by the rotation logic. If you
are upgrading from an older version, manually review your backup directory
(`BACKUP_DIR` in config, default `/var/lib/xo-backups`) and remove any
legacy-named archives you no longer need.

## `SNAPSHOT_KEEP` and `SNAPSHOT_RETENTION_DAYS`

`--update` and `--rebuild` each take a VM snapshot of the XO VM itself (via
XO's REST API) before doing anything, in addition to the file backup covered
above — see `snapshot_xo_vm()`. This only happens when XO is running as a
Xen guest and an XO API token is configured; on bare metal, other
hypervisors, or with no token set, it's skipped and only the file backup
runs, same as every version of this script before the snapshot existed.

Both limits are enforced together, right after each successful snapshot:
whichever snapshot is oldest beyond `SNAPSHOT_KEEP`, or any snapshot older
than `SNAPSHOT_RETENTION_DAYS` regardless of count, gets deleted. The
defaults are deliberately kept under XO's own Health-view thresholds — it
flags any VM with more than 5 snapshots, and separately flags any snapshot
older than 30 days — so a default install never trips either warning even
if updates are infrequent. Only ever touches snapshots this project's own
naming scheme (`xo-install-pre-update-...`, `xo-install-pre-rebuild-...`)
created; a snapshot you made by hand, or one a backup job made, is never a
candidate for deletion, however old.

## `ENCRYPT_REDIS_CREDENTIALS`

This is an opt-in xo-server feature that encrypts credentials stored in Redis
at rest (AES-256-GCM). It **only works when Xen Orchestra runs as a VM on a
XenServer/XCP-ng host**, because half of the encryption key is stored in
XenStore. It will **not** work on bare metal or on other hypervisors (KVM,
VMware, Hyper-V). Leave it `false` unless XO is an XCP-ng guest.

**Why the default is `false`, and why plaintext is normal.** The credential
this protects is the one xo-server uses to log into XAPI on your pool.
xo-server has to replay it to XAPI on every connect and auto-reconnect, so it
must be **reversible** — it cannot be hashed the way a login password is.
Storing it in a form xo-server can read back is therefore expected behaviour,
not a defect in XO or in this installer. The security boundary for a default
install is **Redis itself** (bound to localhost, never exposed to the network)
plus **root access on the XO VM**: anyone with either can read the credentials
regardless of this setting. Enabling encryption narrows the blast radius of an
offline disk or snapshot; it does not protect against an attacker who is
already root on a running XO.

**Works with either `SERVICE_USER`:** root reaches XenStore directly. For a
**non-root** `SERVICE_USER`, the xenbus device is root-only by default, so the
installer adds the user to a `xenstore` group and installs a udev rule
(`/etc/udev/rules.d/40-xen-xenbus-xo.rules`) granting access — without this,
xo-server cannot derive the key and credential encryption fails at startup.
Group membership applies on the next service restart; verify with
`sudo -u <SERVICE_USER> xenstore-ls vm-data`. XO's own docs cover only "run as
root or grant access to the xenstored socket" and do not specify the device
permissions, so this part is handled by the installer.

**Requires the Xen guest utilities.** Being a Xen guest is not enough —
`xenstore-read` / `xenstore-write` must be installed (`xe-guest-utilities` on
XCP-ng, or your distro's `xen-guest-utilities` / `xen-utils` package). The
installer warns if they are missing; without them xo-server cannot store its
key half.

> [!WARNING]
> **Before you enable `ENCRYPT_REDIS_CREDENTIALS`, understand the recovery
> story.**
>
> - **Losing one key half is unrecoverable.** The key is split between
>   XenStore (`vm-data/xo-encryption-key`) and
>   `/var/lib/xo-server/data/xo-encryption-key`. If either half goes missing
>   while encryption is on, **do not restart xo-server** — on startup XO
>   treats a missing half as a fresh setup, generates two new halves,
>   overwrites the surviving one, and re-runs the migration while skipping
>   already-encrypted records. Those records become permanently
>   undecryptable. Note that migrating or rebuilding the VM can lose the
>   XenStore half.
> - **`--backup` does not cover the key.** This script's backups copy the
>   install directory only; neither key half lives there. An in-place
>   `--restore` is unaffected (it never touches `/var/lib/xo-server`), but a
>   backup alone **cannot** restore an encrypted database onto a rebuilt VM.
>   The installer prints this reminder when it makes a backup.
> - **Use the config export as your recovery artifact.** With encryption on,
>   exporting the XO config (**Settings → Config** in the web UI) requires a
>   passphrase and produces an OpenPGP-encrypted file. Export a fresh one
>   immediately after enabling encryption, and store it somewhere other than
>   the XO VM.
> - **`--uninstall` destroys the on-disk key half** along with
>   `/var/lib/xo-server`. Redis is left in place, so its records survive as
>   unreadable ciphertext. The installer warns before this when it detects a
>   key file.
>
> Full upstream reference:
> <https://docs.xen-orchestra.com/credential-encryption>

**Opting out:** set `ENCRYPT_REDIS_CREDENTIALS` back to `false` and run
`--reconfigure` — xo-server decrypts the records and removes the key files
automatically. Do this **while both key halves are still intact**.


## Environment Variables

| Variable | Description |
|----------|-------------|
| `XO_DEBUG=1` | Enable debug mode (`set -x`). Lines that handle passwords and tokens are left out of the trace, but read it before posting it anywhere. |
| `XO_NO_SELF_UPDATE=1` | Skip automatic script self-update |
| `XO_DEPLOY_IMAGE_VERSION` | `--deploy`: Debian major version for the guest (default `13`) |
| `XO_DEPLOY_IMAGE_RELEASE` | `--deploy`: Debian codename for the guest (default `trixie`) |
| `XO_DEPLOY_IMAGE_URL` | `--deploy`: full URL of a raw cloud image, overriding the two above |
| `XO_DEPLOY_IMAGE_SHA512` | `--deploy`: expected SHA-512 digest of the cloud image (128 hex characters). See the notes below. |
| `XO_DEPLOY_POOL_FINGERPRINT` | `--deploy` and `--proxy`: expected SHA256 host-key fingerprint of the pool master (e.g. `SHA256:abc…`). See the notes below. |
| `XO_DEPLOY_ADMIN_PASSWORD` | `--deploy --non-interactive`: password for the VM's admin account. Required — the deploy refuses to run without it. Minimum 12 characters. |
| `XO_DEPLOY_ADMIN_SSH_PWAUTH` | `--deploy --non-interactive`: set to `true` to allow SSH logins with that password (default `false`, key/console only). |
| `XO_DEPLOY_ADMIN_SSH_KEY` | `--deploy --non-interactive`: path to, or text of, a public key to install on the admin account. See the notes below. |

Notes on the `--deploy` variables:

- **`XO_DEPLOY_IMAGE_SHA512`**: Makes verification mandatory — a digest that
  cannot be checked aborts the deploy, and the streaming import is refused
  outright since it cannot be hashed. Without it, the origin's published
  `SHA512SUMS` is used when available.
- **`XO_DEPLOY_POOL_FINGERPRINT`**: Verified instead of prompting on first
  connection; `--deploy` and `--proxy` abort before the host password is sent
  if it does not match. Only the key with this fingerprint is trusted for the
  rest of the run.
- **`XO_DEPLOY_ADMIN_SSH_KEY`**: Without it the VM ends up console-only, since
  the deployment key is destroyed at the end of the run.

