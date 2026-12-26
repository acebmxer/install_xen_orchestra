# Xen Orchestra Installation Script

[![CI](https://github.com/acebmxer/install_xen_orchestra/actions/workflows/ci.yml/badge.svg)](https://github.com/acebmxer/install_xen_orchestra/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/acebmxer/install_xen_orchestra?label=version&sort=semver&color=brightgreen)](CHANGELOG.md)
[![Last commit](https://img.shields.io/github/last-commit/acebmxer/install_xen_orchestra)](https://github.com/acebmxer/install_xen_orchestra/commits)
[![Issues](https://img.shields.io/github/issues/acebmxer/install_xen_orchestra)](https://github.com/acebmxer/install_xen_orchestra/issues)
[![Stars](https://img.shields.io/github/stars/acebmxer/install_xen_orchestra)](https://github.com/acebmxer/install_xen_orchestra/stargazers)
[![Forks](https://img.shields.io/github/forks/acebmxer/install_xen_orchestra)](https://github.com/acebmxer/install_xen_orchestra/forks)
[![Unique cloners](https://img.shields.io/badge/unique%20cloners-46-brightgreen)](https://github.com/acebmxer/install_xen_orchestra/graphs/traffic)
[![Shell: Bash](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)](install-xen-orchestra.sh)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-333333?logo=linux&logoColor=white)](#supported-operating-systems)
[![Tests](https://img.shields.io/badge/tests-711%20unit-informational)](https://github.com/acebmxer/install_xen_orchestra/actions/workflows/ci.yml)
[![Distros tested](https://img.shields.io/badge/distros%20tested-14-informational)](#supported-operating-systems)
[![ShellCheck](https://img.shields.io/badge/shellcheck-clean-brightgreen)](https://github.com/acebmxer/install_xen_orchestra/actions/workflows/ci.yml)

**Website:** [xen-orchestra.pozzatech.com](https://xen-orchestra.pozzatech.com/)

Automated installation and management of [Xen
Orchestra](https://xen-orchestra.com/) from source.

> [!IMPORTANT]
> **⚠️ Upgrading from an earlier version of this script? Read this first.**
>
> **This script edits your `xo-config.cfg` by itself.** On the first run after
> an upgrade, it appends any config keys added since your file was written and
> rewrites the `CONFIG_VERSION=` line. It does this without asking, it takes no
> backup, and there is no flag to skip it. It runs on any command that reads
> the config — `--install`, `--update`, `--reconfigure` and `--build-templates`
> included.
>
> It is additive: new keys are appended commented-out with their explanations,
> keys you already have are left alone, and nothing you configured changes
> behaviour. Once your file is at the current schema version the migration
> returns immediately and never writes again — so this is a one-off per
> upgrade, not something that happens every run.
>
> The current schema is **v4**. Depending on how old your file is, it may gain:
>
> | Schema | Keys appended |
> | --- | --- |
> | v2 | `PUBLIC_URL`, `ENCRYPT_REDIS_CREDENTIALS` |
> | v3 | `SSL_CERT_DAYS` |
> | v4 | `TEMPLATE_BUILD_METHOD`, `XO_URL`, `XO_API_TOKEN` |
>
> No key is ever renamed or removed. `XO_TASK_CHECK_TOKEN` in particular keeps
> working — it is read whenever `XO_API_TOKEN` is unset — so a config written
> before the template builder existed needs no edit.
>
> **If you are coming from a schema older than v2**, this version also corrects
> two `config.toml` generation bugs. Your `xo-config.cfg` is migrated
> automatically, but the corrected `/etc/xo-server/config.toml` is **only
> written by `--reconfigure`**.
>
> **Run `--reconfigure` once** before resuming normal updates:
>
> ```bash
> ./install-xen-orchestra.sh --reconfigure
> ```
>
> This regenerates `config.toml` with the fixes (your old file is backed up
> first; data in `/var/lib/xo-server` is untouched). It is **strongly
> recommended** if you set both `REDIRECT_TO_HTTPS=true` and
> `REVERSE_PROXY_TRUST` — that combination previously produced a duplicate
> `[http]` section and silently dropped one of the settings.
>
> Afterwards, run `--update` as normal for routine XO updates — `--update` does
> not need to be preceded by `--reconfigure` again.

## Read next

| Topic | Page |
| --- | --- |
| Building the VM for you (`--deploy`) | [docs/deployment.md](docs/deployment.md) |
| Building cloud-init VM templates (`--build-templates`) | [docs/templates.md](docs/templates.md) |
| Replicated shared storage on a two-host pool (`--twinstor`, Vates tech preview) | [docs/twinstor.md](docs/twinstor.md) |
| Optional plugins (NanoKVM power control, host power manager) (`--custom-plugins`) | [docs/custom-plugins.md](docs/custom-plugins.md) |
| Every config option, and the environment variables | [docs/configuration.md](docs/configuration.md) |
| Update-safety task detection and REST API auth | [docs/authentication.md](docs/authentication.md) |
| Something went wrong | [docs/troubleshooting.md](docs/troubleshooting.md) |
| Code style, tests, releases | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Relationship to Vates' own documentation

For the three core actions — **installing** Xen Orchestra, **updating** it,
and deploying an **XO Proxy** — this script's actual mechanics follow Vates'
own documented method exactly:

- Install: the same build-from-source steps as
  [docs.xen-orchestra.com/install-from-sources](https://docs.xen-orchestra.com/install-from-sources)
  (Node.js 24 by default, the same system packages, the same build commands).
- Update: the same `git pull && yarn && yarn build` Vates documents.
- XO Proxy: the same `wget -qO- https://xoa.io/proxy/deploy | bash` one-liner
  Vates publishes — this script only automates typing it over SSH. If the XO
  account uses MFA, or you want no login prompts, set `XO_API_TOKEN` in
  `xo-config.cfg` first; the script then registers `xo-cli` with the token
  against `XO_URL` (or this machine if it is unset) and does not ask for the
  XO username and password. Before sending the pool master's password it shows
  the host key fingerprint to confirm, as `--deploy` does
  (`XO_DEPLOY_POOL_FINGERPRINT` checks it without asking).

### After `--proxy`: register the proxy and choose its update channel

Vates' deploy script saves the XO login you give it as the proxy's updater
credentials. That is not a xen-orchestra.com account, so the proxy's updater
cannot sign in: XO shows "Your appliance is not registered", the Upgrade button
does nothing, and the proxy stays on the image's old version (0.28.14), where
backups fail with `invalid parameters ... jobData`.

1. SSH to the proxy VM as `xoa` (set its password from the pool master with
   `xe vm-param-set uuid=<proxy VM uuid> xenstore-data:vm-data/system-account-xoa-password='<password>'`,
   then reboot the VM).
2. Run `sudo xoa-updater register` and enter a xen-orchestra.com account (a
   free account works).
3. Run `sudo xoa-updater configure-channel xo-proxy-appliance-latest` (or
   `xo-proxy-appliance-stable`; `XO_PROXY_CHANNEL` in `xo-config.cfg` picks the
   one `--proxy` prints). On the default channel the updater stops at
   0.31.10. Do not use the bare `latest` channel: that is the full XOA channel
   and replaces the proxy packages.
4. Run `sudo xoa-updater upgrade` twice: the first run only updates
   `xoa-updater` itself and shuts it down, the second updates the proxy.
   Pressing Upgrade on XO's Proxies page twice does the same. Then check the
   Version column on that page.

To switch an existing proxy later, repeat step 3 with the other channel and
step 4. Going from `latest` to `stable` offers older versions: the updater
lists `xen-orchestra-proxy` 0.33.1 → 0.31.10 and `upgrade` installs them.

A proxy updated this way (0.33.1) ran a delta backup to an NFS remote with no
license installed. Version 0.31.10, the last one on the old channel, refused
backups with `no valid proxy license`.

Everything beyond that — the pre-update/rebuild VM snapshot, the file
backup, the TLS certificate expiry warning, the Node.js download checksum
verification, file-permission hardening on generated config and swap
files — is this project's **own addition**, layered on top of Vates'
method. None of it is documented or required by Vates, and none of it
changes or replaces the core action itself; it only adds safety nets
around it. Where Vates' docs are silent (as with all of the above), this
script's choices are its own engineering judgment, not a claim of official
backing.

## Available Functions

| Function | CLI Flag | Description |
|----------|----------|-------------|
| Deploy | `--deploy` | Create a Debian VM on a XenServer/XCP-ng pool and install XO into it |
| Build Templates | `--build-templates` | Build cloud-init VM templates on a XenServer/XCP-ng pool |
| TwinStor | `--twinstor`, `--twinstor-upgrade` | Install, update and check TwinStor, and collect its support bundle (Vates tech preview: replicated shared storage for a two-host pool) |
| Install | `--install` | Fresh install of Xen Orchestra |
| Update | `--update` | Update existing installation (with backup) |
| Restore | `--restore` | Restore from a previous backup (verified for completeness first; add `--list-backups` to just list them) |
| Rebuild | `--rebuild` | Fresh clone + clean build, preserves settings |
| Reconfigure | `--reconfigure` | Apply config changes without rebuilding |
| XO Proxy | `--proxy` | Deploy XO Proxy to a Xen pool master |
| Adjust Memory | `--adjust-memory` | Raise the heap memory allocated to the `xo-server` process |
| Status | `--status` | Read-only health report: version, service, TLS cert, disk/swap, backups/snapshots, git state |
| Custom Plugins | `--custom-plugins` | Install or remove optional xo-server plugins shipped in `plugins/` (NanoKVM power control, host power manager) |
| Edit Config | *(menu only)* | Open `xo-config.cfg` in your preferred editor |
| Rename Config | *(menu only)* | Rename `sample-xo-config.cfg` to `xo-config.cfg` |

Running without flags launches an interactive menu. All flags also work directly:

```bash
./install-xen-orchestra.sh           # interactive menu
./install-xen-orchestra.sh --update  # run update directly
./install-xen-orchestra.sh --help    # show all options
```

## Interactive Menu

Running the script with no arguments opens a two-column menu with keyboard navigation:

```
  ╔═══════════════════════════════════════════════════════════════════════════════════╗
  ║                Install Xen Orchestra from Sources Setup and Update                ║
  ╚═══════════════════════════════════════════════════════════════════════════════════╝

                  Current Script Commit : 693f4 (Branch: main)
                  Master Script Commit  : 693f4 (Branch: main)
                  Current XO Commit     : a1b2c (Branch: master)
                ⚠ Master XO Commit      : d4e5f (Branch: master) - 12 behind
                  Current Node          : v24.15.0

  ─────────────────────────────────────────────────────────────────────────────────────

  ▸ [ ] Install Xen Orchestra                   [ ] Reconfigure XO (config changed)
    [ ] Update Xen Orchestra                    [ ] Rebuild XO (wipe, keep settings)
    [ ] Rename Sample-xo-config.cfg             [ ] Edit xo-config.cfg
    [ ] Install XO Proxy                        [ ] Restore Backup
    [ ] Deploy XO to a new VM (creates VM)      [ ] Adjust XO Memory Allocation
    [ ] VM Template Library                     [ ] Custom Plugins
    [ ] TwinStor                                [ ] XOSTOR *

  ─────────────────────────────────────────────────────────────────────────────────────

  Selected: 0

  ↑↓←→ Navigate   SPACE Select/Deselect   ENTER Confirm   Q Quit
  Legend: [✓] selected   [ ] not selected
```

Select one or more items with SPACE, then press ENTER to run them.

When the installed commit differs from XO's master, the `Master XO Commit` line
is highlighted and shows how many commits the installation is behind.

### Adjust Xen Orchestra Memory Allocation

If `xo-server` runs out of memory you will see a `JavaScript heap out of
memory` fatal error in `journalctl -u xo-server.service`. Raising the VM's RAM
alone does **not** fix this — the systemd service must also pass
`--max-old-space-size` to Node so V8 can use the extra heap.

This option detects the system RAM, suggests a heap size (total RAM minus
~512 MB reserved for the OS), backs up `/etc/systemd/system/xo-server.service`,
rewrites the `ExecStart` line, then reloads systemd and restarts `xo-server`.
The heap size is kept when `--update`, `--rebuild`, `--reconfigure` or
`--restore` rewrite that file.

## Quick Start

```bash
git clone https://github.com/acebmxer/install_xen_orchestra.git
cd install_xen_orchestra
cp sample-xo-config.cfg xo-config.cfg
nano xo-config.cfg   # edit to your liking
./install-xen-orchestra.sh
```

> [!WARNING]
> **Do NOT run with `sudo`.** Run as a normal user with sudo privileges — the
> script handles `sudo` internally.

If `xo-config.cfg` doesn't exist, it will be created automatically from the sample.

The machine needs at least **4 GB of RAM**, which Vates requires for building
Xen Orchestra from source. With less, install, update, rebuild and restore stop
before changing anything and show the RAM installed next to the 4 GB required.

## Deploying to a New VM (`--deploy`)

No Linux VM to install into? `--deploy` builds one for you — it creates a
Debian 13 VM on a XenServer/XCP-ng pool, installs Xen Orchestra into it, and
hands back the address. Run it from your own workstation:

```bash
./install-xen-orchestra.sh --deploy
```

It asks for your pool master, a storage repository, a network, and a **static
IP** (required — a stock cloud image cannot report a DHCP lease back), then
does the rest unattended. The VM it creates is tagged `xo-deployed` and stamped
with `other-config` keys recording that this script deployed it, which version,
and when — so an appliance can be identified as the script's work later, and
filtered for by tag in XO's VM list. The full walkthrough —
requirements, the admin account and SSH key handling, image verification, what
it hardens on the way out, reading the deployment stamp back, and the pre-flight
probe — is in [docs/deployment.md](docs/deployment.md).

## XOSTOR (menu)

XOSTOR is Vates' LINSTOR/DRBD replicated storage for pools of **three to seven**
hosts. XO's own XOSTOR page needs a licence only XOA provides, so for XO from
sources the **XOSTOR \*** menu entry sets it up from the command line instead.
The \* means Vates does not support that and it has not been run on a real pool:
use a lab pool. The sub-menu offers **Install** (thin or thick, replication 1-3,
disks picked per host, typed `WIPE` before anything is erased) and **Status**
(read only). Pool HA is turned off for the install and back on at the end.
`--non-interactive` is refused.

## TwinStor (`--twinstor`)

TwinStor is Vates' tech preview for turning the local disks of a **two-host**
XCP-ng pool into shared, replicated storage. `--twinstor` (or the **TwinStor**
entry in the menu) deploys it and manages it afterwards, following Vates' own
pages. It is for **lab pools**: Vates says not to run the preview in
production, and setup erases a disk or partition on each host.

```bash
./install-xen-orchestra.sh --twinstor           # the TwinStor menu
./install-xen-orchestra.sh --twinstor-upgrade   # update both hosts, one at a time
```

The TwinStor menu offers **Install** (either network mode), **Update**,
**Status** and **Support bundle**. Installing erases a disk or partition on each host and
needs a typed confirmation, and `--non-interactive` is refused. What each step
does, what is checked first, and what was not tested is in
[docs/twinstor.md](docs/twinstor.md).

## Building VM Templates (`--build-templates`)

Xen Orchestra's Hub does not work on an install from sources — the `cloud.*`
API behind it has no open-source implementation, so there is nothing to
unlock. `--build-templates` builds the equivalent on your pool instead, from
each distribution's own published cloud image:

```bash
./install-xen-orchestra.sh --build-templates
```

The library lists every distribution in the catalog, with the login the built
template uses:

```
  VM Template Library

  Cloud-init templates built from each distribution's own published
  image. Once built they appear in Xen Orchestra under New -> VM.

  ▸ [ ] AlmaLinux 8 (login: almalinux)
    [ ] AlmaLinux 9 (login: almalinux)
    [ ] AlmaLinux 10 (login: almalinux)
    [ ] Alpine Linux 3.24 (login: alpine)
    [ ] CentOS Stream 9 (login: cloud-user)
    [ ] CentOS Stream 10 (login: cloud-user)
    [ ] Debian 12 (Bookworm) (login: debian)
    [ ] Debian 13 (Trixie) (login: debian)
    [ ] Fedora 43 (login: fedora)
    [ ] Fedora 44 (login: fedora)
    [ ] Fedora 45 (login: fedora)
    [ ] Rocky Linux 8 (login: rocky)
    [ ] Rocky Linux 9 (login: rocky)
    [ ] Rocky Linux 10 (login: rocky)
    [ ] Ubuntu 22.04 LTS (Jammy) (login: ubuntu)
    [ ] Ubuntu 24.04 LTS (Noble) (login: ubuntu)
    [ ] Ubuntu 26.04 LTS (Resolute) (login: ubuntu)

  Selected: 0

  ↑↓ Navigate   SPACE Select/Deselect   ENTER Confirm   Q Back
```

When the build goes through the XO API (an `XO_API_TOKEN` is set and
`TEMPLATE_BUILD_METHOD` is not `ssh`), a row that is already built on the pool
says `already on this pool` at the end of its line, so a re-run is not a guess
about what a build would do; if XO manages several pools, it asks which pool
first. The SSH
build shows no label, since it would need the pool master's password before the
list opens. Either way, a template that already exists is skipped, not rebuilt.

Pick the templates you want and it does the rest — verifying the image against
the origin's published checksum, installing the XCP-ng guest tools, scrubbing
the machine identity a clone must not inherit, and sealing the result. Once
built they appear in Xen Orchestra under **New → VM**, alongside any Hub
templates you already have.

Every distribution in the catalogue is buildable: AlmaLinux 8, 9 and 10,
Alpine Linux 3.24, CentOS Stream 9 and 10, Debian 12 (Bookworm) and 13
(Trixie), Fedora 43, 44 and 45, Rocky Linux 8, 9 and 10, and the three Ubuntu LTS
releases — 22.04 (Jammy), 24.04 (Noble) and 26.04 (Resolute). The full walkthrough — what each
template contains, how the boot firmware is chosen, requirements, and what to do
when a build fails — is in [docs/templates.md](docs/templates.md).

## Configuration

All settings live in `xo-config.cfg`. See
[sample-xo-config.cfg](sample-xo-config.cfg) for full documentation of every
option.

Key settings:

| Option | Default | Description |
|--------|---------|-------------|
| `HTTP_PORT` | 80 | HTTP port |
| `HTTPS_PORT` | 443 | HTTPS port |
| `INSTALL_DIR` | /opt/xen-orchestra | Installation directory |
| `SSL_CERT_DAYS` | 825 | Validity of the generated self-signed certificate, in days |
| `GIT_BRANCH` | master | Git branch (tags are not supported) |
| `NODE_VERSION` | 24 | Node.js version: a major (e.g. `24`), a pinned release (e.g. `24.15.0`), or `lts` for the newest LTS line (Node.js 26 breaks XO Proxy calls for now) |
| `SERVICE_USER` | root | Service user — root by default; any username runs XO non-root |
| `BACKUP_KEEP` | 5 | Number of backups to retain |
| `TURBO_CACHE_ENABLED` | true | Reuse turbo's local build cache on `--update` instead of rebuilding every package (`--rebuild` always builds cold) |
| `BIND_ADDRESS` | 0.0.0.0 | Bind address |
| `REVERSE_PROXY_TRUST` | false | Trust X-Forwarded headers from proxy IP (`loopback` is always trusted) |
| `PUBLIC_URL` | *(unset)* | Public URL advertised to external entities (e.g. XO Lite) |
| `ENCRYPT_REDIS_CREDENTIALS` | false | Encrypt Redis credentials at rest — XCP-ng guests only (see below) |
| `TWINSTOR_VERSION` / `TWINSTOR_SHA256` | 0.7.4 / *(its published hash)* | The TwinStor bundle `--twinstor` installs on both hosts, and its SHA-256, which is checked on each host before anything is extracted (see [docs/twinstor.md](docs/twinstor.md)) |

Each of these is covered in full, along with the environment variables, in
[docs/configuration.md](docs/configuration.md).

### `ENCRYPT_REDIS_CREDENTIALS`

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

## Default Credentials

After installation, access the web interface at `https://your-server-ip`.

- **Username:** `admin@admin.net`
- **Password:** `admin`

> [!WARNING]
> **Changing this login is highly recommended, and it is the first thing to do
> after the install finishes — not a later cleanup task.**
>
> These are Xen Orchestra's own published defaults. Every installation in the
> world starts with them, so until you change them, anyone who can reach the
> web interface is a full administrator. Xen Orchestra stores the root
> credentials for every pool you connect to it, so an unchanged default login
> hands over the hypervisors, not just the UI.
>
> 1. Sign in at `https://your-server-ip` as `admin@admin.net` / `admin`
> 2. Open **Settings → Users**, or the account menu → **Profile**
> 3. Set a strong, unique password
> 4. Enable **OTP** (two-factor) on the account while you are there
>
> The installer prints the same reminder when it finishes, and `--deploy`
> repeats it in the deployment summary.

## Supported Operating Systems

- Debian 12/13
- Ubuntu 22.04/24.04/26.04 LTS
- RHEL / CentOS Stream / AlmaLinux / Rocky
- Fedora

Ubuntu is the LTS line. Interim releases have nine-month lifespans and are not
gated, but they are not tested either.

> [!WARNING]
> **Debian 11 (Bullseye) support ends on 2026-10-01.** Debian 11 reached
> end-of-life on **2026-08-31** and no longer receives security updates. Until
> the removal date the installer runs on Debian 11 and prints a warning; from
> **2026-10-01** it refuses to run there unless you pass `--allow-eol-distro`,
> which is unsupported and untested. Upgrade to Debian 12 or 13 before then.

> [!WARNING]
> **Ubuntu 22.04 LTS (Jammy) support ends on 2027-06-01.** Free security
> maintenance for 22.04 ends on **2027-04-30**; after that, updates require a
> paid Ubuntu Pro subscription, which this installer does not assume you have.
> Until the removal date a run on 22.04 warns and continues; from **2027-06-01**
> it refuses unless you pass `--allow-eol-distro`. Upgrade to Ubuntu 24.04 LTS
> or 26.04 LTS before then.

> [!NOTE]
> Continuously smoke-tested in CI on every distribution in the catalogue:
> Debian 12/13, Ubuntu 22.04/24.04/26.04 LTS, Rocky Linux 8/9/10,
> AlmaLinux 8/9/10, CentOS Stream 9/10, and Fedora — plus Debian 11 until its
> removal on 2026-10-01, and Ubuntu 22.04 until its removal on 2027-06-01.
> RHEL uses the same `dnf` path as its rebuilds; Ubuntu interim releases use the
> same `apt` path as the LTS ones.

> [!NOTE]
> **Firewall:** On Fedora and RHEL-family systems (which enable `firewalld` by
> default and block inbound HTTP/HTTPS), the installer opens the configured
> `HTTP_PORT`/`HTTPS_PORT` automatically. Debian/Ubuntu ship no active firewall,
> so nothing is changed there. If `firewalld` is not running, the step is
> skipped — open the ports yourself if you add one later.

## Running Task Detection (Update Safety)

Before applying an update, the script queries the Xen Orchestra REST API for
active tasks (e.g. running backups, VM exports). If any are found, the update
is aborted to prevent data loss or corruption.

Only **admin-level** XO accounts can access the REST API. Authentication comes
from an auth token, from stored credentials, or from an interactive prompt, in
that order — see
[docs/authentication.md](docs/authentication.md) for how to set one up, and
which tokens an update keeps.

## Scheduled Updates (cron)

`--update` can run unattended from cron. Two things are needed:

1. **Passwordless sudo for the account that runs the script.** The script
   refuses to run as root and calls `sudo` throughout, and there is no config
   setting for a sudo password. Run this as that account. It checks the rule
   in a temporary file first, so an invalid rule is never installed:

   ```bash
   tmp="$(mktemp)"
   echo "$USER ALL=(ALL) NOPASSWD:ALL" > "$tmp"
   sudo visudo -cf "$tmp" && sudo install -m 440 -o root -g root "$tmp" /etc/sudoers.d/xo-cron
   rm -f "$tmp"
   ```

   This gives the account full sudo with no password.

2. **`--non-interactive`**, so the update never stops to ask anything:

   ```cron
   0 3 * * * cd /path/to/install_xen_orchestra && ./install-xen-orchestra.sh --update --non-interactive >> "$HOME/xo-update.log" 2>&1
   ```

If the script's own self-update cannot fast-forward (for example the checkout
has diverged), a `--non-interactive` run leaves the checkout as it is and
continues with the current version; it never resets it. Fix the checkout by
hand, or set `XO_NO_SELF_UPDATE=1` to skip self-update.

Set `XO_API_TOKEN` (or the user/password pair) in `xo-config.cfg`.
Without it, a non-interactive run skips the
[running task check](#running-task-detection-update-safety) instead of
prompting for credentials.

## Environment Variables

`XO_DEBUG=1` enables debug mode and `XO_NO_SELF_UPDATE=1` skips the script's
self-update. The `--deploy` variables — image selection, digest and host-key
pinning, and the unattended admin account — are documented in
[docs/configuration.md](docs/configuration.md#environment-variables).

## Troubleshooting

Check service logs:

```bash
sudo journalctl -u xo-server -n 50
```

If the build is broken, rebuild (takes a backup first):

```bash
./install-xen-orchestra.sh --rebuild
```

For OOM build failures, NodeSource GPG errors on offline hosts, git "dubious
ownership", and SELinux denials on RHEL-family systems, see
[docs/troubleshooting.md](docs/troubleshooting.md).

## Contributing

Pull requests go to the `dev` branch. Read [CONTRIBUTING.md](CONTRIBUTING.md)
for the setup and conventions, use the issue templates for
[bug reports and feature requests](https://github.com/acebmxer/install_xen_orchestra/issues/new/choose),
report vulnerabilities privately as described in [SECURITY.md](SECURITY.md),
and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under the [MIT License](LICENSE). Xen Orchestra
itself is licensed under
[AGPL-3.0](https://github.com/vatesfr/xen-orchestra/blob/master/LICENSE).

## Credits

- [Xen Orchestra](https://xen-orchestra.com/) by [Vates](https://vates.tech/)
- [Installation Documentation](https://docs.xen-orchestra.com/install-from-sources)
