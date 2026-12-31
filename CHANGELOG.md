# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This installer builds Xen Orchestra from source and tracks the official
[XO installation documentation](https://docs.xen-orchestra.com/install-from-sources).

## [Unreleased]

### Fixed

- **Some checks could miss what they were looking for.** When a command printed a lot,
  such as the package list on Rocky and Alma while looking for Redis, the check could stop
  reading early, count that as a failure and take the other path. Those checks now read the
  whole answer first.

## [0.10.3] - 2026-12-22

### Added

- **Builds need at least 4 GB of RAM (#133).** Vates now states that building
  Xen Orchestra from source needs at least 4 GB of RAM. Install, update,
  rebuild and restore check the machine first and, with less, stop before
  anything is changed, quoting Vates' requirement and showing the RAM installed
  next to the 4 GB required. `--deploy`'s Custom size no longer accepts less
  than 4 GB of memory: it shows the same requirement and asks again.

## [0.10.2] - 2026-11-30

### Added

- **`--deploy` offers the Vates VM sizes (#128).** Instead of asking for vCPUs
  and memory as two bare numbers, `--deploy` now shows Small (2 vCPU / 4 GB),
  Medium (4 vCPU / 8 GB) and Large (8 vCPU / 16 GB), each with what it is for
  (backup jobs, V2V, more pools), as Vates lists them for the XOA appliance.
  Pressing Enter still gives 2 vCPU / 4 GB. Custom keeps the old two
  questions. Disk size is still asked separately.
- **Fedora 45 template.** `--build-templates` can now build a "Fedora 45
  Cloud-init" template, login `fedora`. Read the same way as 44 rather than
  assumed to match it: same default user, same `lock_passwd: True`, same sshd
  `Include` line, SELinux enforcing, the same 5 GiB virtual size and
  three-entry partition table with an EFI system partition, and
  `xe-guest-utilities-latest`, `cloud-init` and `cloud-utils-growpart` all in
  its repositories. It shares `tpl_prep_fedora` with 43 and 44, and its
  checksum file name is derived from the image name as before.

### Changed

- **The default Node.js version is 24 again, not the newest LTS (#130).** Since
  0.10.0 the default `NODE_VERSION` was `lts`, which today means Node.js 26. On
  Node 26 Xen Orchestra's outgoing web requests fail. Calls to XO Proxies were
  confirmed on a real XO: the proxy was healthy, but XO showed it as
  unreachable. Vates' open fix (vatesfr/xen-orchestra#10721) lists web hooks,
  Netbox, Icinga2, OIDC discovery, patches, and URL and ESXi imports as broken
  too; those were not run here. A config with no `NODE_VERSION` line now gets
  24, and the sample config ships `NODE_VERSION=24`. **A config written by
  0.10.0 or 0.10.1 contains `NODE_VERSION=lts` and stays on Node.js 26.** To
  move it, set `NODE_VERSION=24` in `xo-config.cfg` and run `--rebuild`.
  `--update` is not enough: with no new Xen Orchestra code it stops at
  "Already up to date" and leaves Node.js alone. `NODE_VERSION=lts` still works
  for anyone who wants the newest LTS.

### Fixed

- **`--proxy` and `--deploy` now say why the login to the pool master failed
  (#129).** Any failed ssh login ended in "check your credentials", even when
  ssh had stopped on a changed host key before the password was asked for (a
  reinstalled host gets new host keys). The script now reads ssh's own error and
  says which it was: a changed host key (with the command to check the
  fingerprint on the host, `ssh-keygen -R` to forget the old one, and a warning
  to stop if the fingerprints differ), a refused user name or password, or a
  host that cannot be reached. ssh's last line is shown after it.
- **`--adjust-memory` no longer prints a fake `FATAL ERROR` (#127).** The
  explanation before the heap-size question included a copy of the node crash
  message, which looked like the tool itself had failed. It now says in plain
  words that the xo-server log will mention running out of heap memory.
- **`xo-server-nanokvm` no longer stalls on a Base URL with a long run of
  slashes (#126).** Trailing `/` were trimmed with a pattern whose time grows
  with the square of a run of slashes that is not at the end, so a badly
  pasted Base URL could hold up xo-server while the plugin loads (200,000
  slashes took over 6 seconds). They are now trimmed with a plain loop. The
  plugin's version is now 0.1.2.

## [0.10.1] - 2026-11-19

### Added

- **Alpine Linux 3.24 in the VM Template Library.** `--build-templates` can now
  build an "Alpine Linux 3.24 Cloud-init" template from Alpine's own BIOS cloud
  image, with login `alpine` / `alpine`. The image is checked against the
  `.sha512` file Alpine publishes beside it, the guest tools come from Alpine's
  `xe-guest-utilities` package, the `alpine` account gets password-free `doas`
  (Alpine has no `sudo`), and the build clears the DHCP client identity along
  with the rest of the machine identity. The image is BIOS-only, so the
  template is published as BIOS and its description says so.

### Fixed

- **A failed `--update` or `--rebuild` now says XO is stopped and how to get it
  back.** When the run failed after `xo-server` was stopped (a broken build, a
  failed Node.js or yarn install, a git error, anything else), the script ended
  with only the error and no word that XO was down or that a backup had just
  been made. It now ends with a message that says XO is stopped, names the
  backup made at the start of that run, and gives the `--restore --backup-file`
  command that puts it back, then lists what a bug report needs (installer
  version, system, Node.js version, branch, and the XO commit before and after)
  so it can be copied with the error. If the failure came before the backup, it
  says nothing was changed and to start the service again. The old "run: sudo
  systemctl start xo-server" advice is no longer printed in the case where it
  would start a half-updated install. A `--rebuild` whose clone fails still
  starts XO again, and does not say it is stopped. (#123)
- **The template picker's "already on this pool" note is on the template's own
  line** instead of a line of its own below it, where it sat a column left of
  the template names and made the list uneven. (#121)
- **Alpine template installs `sudo` and `bash`.** Alpine ships neither, so a
  cloud-config for your own user with `sudo:` did nothing, and one with
  `shell: /bin/bash` left the account unable to log in at all. Rebuild the
  Alpine template to pick it up.
- **Q in the VM Template Library goes back to the main menu** instead of
  ending the script, the same as Q in Custom Plugins. (#122)

## [0.10.0] - 2026-11-09

### Added

- **Install XOSTOR from the menu.** XOSTOR is Vates' LINSTOR/DRBD replicated
  storage for pools of three to seven hosts. XO's own XOSTOR page needs a
  licence that only XOA provides, so on XO from sources it most likely cannot
  create the SR. The new **XOSTOR \*** entry, at the bottom of the right-hand
  column, opens a sub-menu with **Install** and **Status**. Install connects
  to the pool master the way `--deploy` does, then checks, read only, that the
  pool has 3 to 7 hosts on the same XCP-ng version, no existing XOSTOR SR and
  no existing `linstor_group` volume group (it never removes one), and warns
  about non-private management addresses and under 16 GiB of RAM. You choose
  thin or thick provisioning, the disks on each host (a host may have none),
  the replication (1 to 3, which cannot be changed later) and the SR name.
  After a typed `yes` to the unsupported warning and a typed `WIPE` for the
  disks, it turns pool HA off if it is on (and back on at the end with the same
  heartbeat SR and timeout), installs `xcp-ng-release-linstor` and
  `xcp-ng-linstor` on the workers and then the master, restarts the toolstack,
  builds `linstor_group` (and the `thin_device` pool for thin) on each host
  with disks, runs `xe sr-create type=linstor`, and shows the status. If a step
  after the volume groups fails, it removes the ones it created. Status lists
  the pool's LINSTOR SRs, finds the host running the controller and shows
  `linstor node list`, `resource list`, `storage-pool list` and `advise
  resource`. `--non-interactive` is refused. The \* means Vates does not
  support XOSTOR for XO from sources and none of this has been run on a real
  pool. Update, health plugin calls and destroy are not written yet.

- **Deploy and manage TwinStor from the menu and with `--twinstor`.**
  TwinStor is Vates' tech preview that turns the local disks of a two-host
  XCP-ng pool into shared, replicated storage. Setting it up meant following
  Vates' pages by hand, host by host. The new **TwinStor** menu entry and
  `--twinstor` flag open a TwinStor sub-menu, shown before anything connects,
  with Install (fate-shared or arbitrated), Update one host at a time
  (`--twinstor-upgrade` goes straight there), Status and doctor on both hosts,
  and a Support bundle collected from both hosts. It connects to the pool
  master the way `--deploy` does, with the host key checked before the password
  is sent, and reaches the second host with the same pinned-key check. Before
  anything is installed it checks, read only, that the pool has two hosts on
  XCP-ng 8.3 at the same patch level, that every SR is plugged, and that dom0
  has the memory Vates asks for. It lists the free disks **and partitions** on
  each host, following the reasons `twinstor setup` gives for refusing a
  device (a disk that has partitions is not offered, its partitions are;
  nothing mounted, used as swap, an LVM physical volume or under a RAID array;
  on the system disk only a partition labelled `twinstor-data`), and passes the
  device to setup by its stable `/dev/disk/by-id` name, as Vates asks, turning a
  typed `/dev/sdb2` into one. The bundle is the one Vates publishes:
  `TWINSTOR_VERSION` and `TWINSTOR_SHA256` in `xo-config.cfg` pin it (0.7.4), the
  hash is checked on each host before anything is extracted, and a mismatch
  deletes the download and stops the run, so a new Vates build is a config
  change. Installing erases a disk or partition on each host and needs a typed
  `WIPE`, and `--non-interactive` is refused, as it is for `--deploy`. Setup is
  scripted the way Vates documents it for scripted installs: `twinstor setup
  --peer-ip ... --backing-device ... --chap-password ... --yes` on the first
  host, and once that host reports it is waiting, the same on the second, with
  one CHAP password this run generates for both, plus `--direct-ip` for
  arbitrated mode and `--ping-target` for extra tie-breakers. The command
  `twinstor setup` prints for the second host contains a `<disk-on-peer>`
  placeholder, which is why it does not work as printed; this script fills in
  the peer's own device. When the flags are missing from `twinstor setup
  --help`, or the arbitrated direct link has no address on the hosts yet, the
  wizard is run by hand in this terminal instead, and the script says what to
  answer. It refuses to start without a tie-breaker (a default gateway or a
  `--ping-target`), as setup does. This is a new, additive feature: no existing
  option or default changes. It has not been run against real hosts yet. (#109)

- **`NODE_VERSION=lts` follows the newest Node.js LTS line.** Xen
  Orchestra's install docs ask for "always the latest LTS version", but
  `NODE_VERSION` only took a number, so every new LTS line (Node.js 26 on
  2026-10-28) meant editing the config by hand. Setting `NODE_VERSION=lts`
  now makes the installer read nodejs.org's release list
  (`https://nodejs.org/dist/index.json`) when it installs or updates
  Node.js, pick the newest release that has an LTS codename, and install
  that major version the same way a number would be installed. The update's
  Node.js drift warning uses the same lookup. If nodejs.org cannot be
  reached, the install stops with a message that says so and names the
  alternative of setting a number; the drift check on an update only warns.
  `lts` is also the new default, matching the install docs and the script's
  own header, which already said "latest LTS by default". The default was a
  fixed `24`, which stopped being the latest LTS when Node.js 26 became LTS.
  An existing `xo-config.cfg` that sets `NODE_VERSION=24` keeps Node.js 24; a
  new install, or a config with the line removed, gets the newest LTS, and an
  update then moves Node.js to a new major version when a new LTS line is
  out. (#110)

### Fixed

- **Yarn install no longer fails after switching Node.js version.** Changing
  `NODE_VERSION` (for example 24 to 26) removed the old global `node_modules`
  but left a dangling `/usr/bin/yarn` link, so `npm install -g yarn` stopped
  with `EEXIST` (Node 25+ has no corepack). Dangling `yarn` and `yarnpkg` links
  are now removed before Yarn is installed. (#118)

- **Every yes/no question now reads the terminal.** The installer had four
  different yes/no prompts, and the one behind Continue?, Restore, Rebuild,
  Uninstall and others read standard input, so
  `echo y | ./install-xen-orchestra.sh --deploy` answered them by itself. All
  of them now use one prompt that reads the terminal, accepts `y`/`yes` and
  `n`/`no`, and asks again on anything else (a blank answer used to count as
  "no"). The "Overwrite with sample?" and "Install the editor?" questions in
  the menu no longer take a single key and now need Enter. (#117)

- **`--proxy` checks the addresses it asks for.** The pool master IP, the proxy
  IP (an address or `dhcp`) and the NTP server (a host name or address) are now
  checked at the prompt and asked again if they are not valid, instead of
  failing minutes later at the SSH test. The IPv4 pattern is now written once. (#116)

- **The installer's lock file is no longer world-writable.** The installer
  made `/var/lock/xo-install.lock` mode 666 so a non-root user could open it,
  which let any other local user take the lock and stop the installer with
  "Another instance of this script is already running", or overwrite the
  process ID stored in it. The file now belongs to the user running the
  installer with mode 600. An existing 666 file is corrected on the next run.
  (#115)

- **A backslash in a `--proxy` password or token is no longer dropped.** The
  prompts for the host password, the Xen Orchestra login password, the pool
  master and proxy addresses, the NTP server and the manual UUID and token
  fallback read their answer without `-r`, so bash removed every `\`. A
  password containing one reached the host and Xen Orchestra without it and
  the login failed as if the password were wrong. The answers are now used
  exactly as typed, like the other prompts in the script. (#112)

- **The `--proxy` proxy token no longer appears on a command line.** The
  installer registered the new proxy with `xo-cli proxy.register
  authenticationToken=<token> ...`, so any other user on the machine could read
  the proxy's token with `ps` while the command ran. The same call is now made
  from node with the token passed through the environment, which other users
  cannot read. The command printed for a manual retry after a failure still
  shows the token, on the terminal only. (#113)

- **Running two menu items in one pass no longer skips the first one's
  cleanup.** The lock release, `--proxy`, `--deploy`, TwinStor and the template
  build each set their own exit handler, and a shell keeps only one, so the
  last one set replaced the others. Ticking, for example, Deploy and the
  Template Library together left the Deploy work directory in `/tmp`, with the
  deploy key and the pinned host key in it. Every cleanup is now registered and
  all of them run when the script exits. (#114)

## [0.9.9] - 2026-11-03

### Fixed

- **Building templates through the Xen Orchestra API no longer fills `/tmp`.**
  qcow2 images were downloaded and converted in `/tmp`, which on Debian 13
  is held in RAM and capped at half of it, so on a 6 GiB XO VM Ubuntu 26.04
  failed with `No space left on device` while the disk had plenty of room.
  The download and conversion now happen in `/var/tmp`, which is on disk,
  and the free space there is checked before the download starts: if it is
  short, the build stops and says how much is free, how much is needed, and
  what to do. (#106)
- **Building templates through the Xen Orchestra API no longer runs out of
  memory on large images.** The image was handed to curl in a way that
  makes it read the whole file into memory before sending any of it, and a
  converted image is its full disk size (10 GiB for AlmaLinux). On the XO
  VM the system killed curl part-way, which showed as `Killed` or as
  `the image import failed (HTTP none)`. The image is now streamed, as the
  SSH build method already did, and Debian's raw images are streamed the
  same way whenever the mirror reports their size. The size shown before
  the conversion is now the disk's real size rather than the downloaded
  file's (it said 0.5 GiB for a 10 GiB disk), and a failed conversion now
  shows qemu-img's own error message instead of only "could not convert
  the image to raw." (#105)

## [0.9.8] - 2026-10-22

### Fixed

- **`--proxy` no longer loses the new proxy's address, UUID and token when
  the appliance download is slow.** The proxy helper stopped reading the
  installer after 10 minutes without output, and downloading and
  importing the 1.2 GB appliance can take longer than that, so the values
  were missed and you had to type them in. It now waits up to an hour
  for the installer.
- **Docs: four places that said something the script doesn't do.** API
  tokens don't need a description to survive an update: the update only
  deletes browser session tokens, which it recognises by their `client_id`,
  and keeps every other token. `docs/deployment.md` no longer tells you to
  log in with an `xo-deploy-<hostname>.key` file, which the deploy stopped
  saving; you log in with your own key. It also says the image is first
  downloaded to `/var/tmp` on the pool master (about 3.3 GB free needed)
  and streamed straight into the disk only when there isn't room. The
  NanoKVM plugin's README now explains that an `http://` Base URL lets
  anyone on the network read the password and the session cookie, and how
  to set up HTTPS, since the certificate NanoKVM makes for itself is only
  valid for `localhost`.
- **`--deploy` no longer breaks the new VM's setup when your SSH key's
  comment contains `: ` or ` #`.** The key went into the VM's cloud-init
  settings unquoted, so a comment like `me: work laptop` was read as
  something other than a key, and ` #` cut it short. Keys are now
  quoted there, so any comment works.
- **`--proxy` no longer sits for 10 minutes when the pool master accepts
  your SSH key.** The proxy helper waited only for a password prompt, so
  a key or agent login, which never shows one, ran out its 600-second
  timeout before the proxy installer started. It now goes ahead as soon as
  the shell prompt appears.
- **The menu's Edit xo-config.cfg and Rename Sample items no longer drop
  the other ticked items.** The "reload the script?" question used to come
  first, and either answer lost the rest: "No" exited and "Yes" restarted
  the menu with nothing ticked. The other items now run first, using the
  new settings, and the reload is offered afterwards. Declining the
  rename's overwrite, or closing the editor without saving a change, no
  longer counts as a change, so no reload is offered for it. A quoted
  `PREFERRED_EDITOR="vim"` (or one followed by a comment) is now honoured
  instead of falling back to nano. `--backup-file` and `--log-file` with
  no value now stop with an error; before, one at the end of the line
  stopped with no message, and one followed by another flag took that
  flag as its value (`--log-file --update` opened the menu instead of
  updating).

  An item that ends early from the menu no longer ends the whole run.
  Update with nothing new to install ("Already up to date"), and a
  Rebuild, Reconfigure or Restore you cancel, used to quit the script on
  the spot, so the items after it and the reload question after an edit
  never came. The menu now goes on to the next ticked item, then offers
  the reload.

## [0.9.7] - 2026-10-21

### Fixed

- **`xo-server-host-power-manager` no longer presses the NanoKVM power
  button on a host that may already be on.** XO shows a host as Halted while
  it boots or reboots, and the NanoKVM button toggles power, so a slow boot,
  or a reboot during patching while memory was tight, could get the button
  pressed and the host switched off mid-boot. The plugin now reads the
  NanoKVM's power LED first and presses only when it says off (not when it
  is on or can't be read), and after a power-on it waits for the host to
  show Running before trying again, for up to the new per-rule **Boot wait
  (minutes)** setting (default 10). A host XO shows as Unknown is left
  alone, and a host disabled for maintenance is no longer shut down. The
  Test button's logged result now says why an action is held back. The
  plugin's version is now 0.2.2.
- **`xo-server-host-power-manager`: settings that make the plugin misbehave
  are now refused on save.** Two rules for the same host left a background
  timer running that no later save or unload could stop, and the two rules
  could undo each other's power actions. Thresholds where power-off is not
  past power-on (CPU power-off must be lower, memory power-off higher)
  powered the host on and off in turn, and a poll interval of 0 or less
  checked about once a millisecond. XO now shows an error naming the rule
  and keeps the previous settings; the poll interval must be at least 10
  seconds and the cooldown at least 1 minute. Settings saved earlier that
  break one of these rules stop the plugin at the next xo-server start until
  they are corrected under Settings > Plugins. Also, a power-off that failed
  (a VM that could not be moved off the host) was retried on every poll,
  moving VMs back and forth each time; a failed attempt now waits for the
  cooldown like a successful one.
- **`xo-server-host-power-manager`: the "Average CPU utilization %" metric
  now works.** Every poll failed reading the hosts' CPU stats ("no such
  object undefined"), so a rule using it never acted, and its memory trigger
  never acted either. Rules using memory only or the vCPU:pCPU ratio were
  not affected. Also, a stats reading slower than the poll interval could
  let two polls act at once and press a NanoKVM power button twice (on, then
  straight back off); a poll now waits for the previous one to finish.

## [0.9.6] - 2026-10-21

### Fixed

- **The template picker's "already on this pool" label now appears.** It
  checked the pool before the script had connected to it, so the check
  always failed silently and no row was ever labelled. When the build goes
  through the XO API, the pool's templates are now fetched once before the
  picker opens (asking which pool first if XO manages several, and building
  on that same pool); the SSH build shows no label, as it would need the
  pool master's password first. The end-of-run summary also counted a
  template that was skipped because it already existed as built; skipped
  templates are now listed separately.
- **Template builds through the XO API stay on one pool.** When XO manages
  several pools, the build could take the pool from one and the default
  storage from another, and the network, base template and guest-tools ISO
  from whichever pool XO listed first. It also skipped a template as
  "already exists" when only another pool had one, and missed an existing
  one once XO held more than 500 templates. With more than one pool the
  build now asks which pool to build on (a single pool is used without
  asking, as before) and takes everything from that pool.
- **Template builds through the XO API now verify the image checksum.** The
  API build path (the default whenever an API token is set) downloaded,
  converted and uploaded each image without checking it against the
  checksum its origin publishes, although the docs and the build output said
  it did. qcow2 images are now verified after download and before
  conversion; Debian's raw images, which are streamed straight to XO, are
  hashed as they pass, and a mismatch fails the build and deletes the
  imported disk. On both paths the "checksum verified" line is now printed
  only when the image really was checked (not after the SSH path's
  streaming fallback, or when the origin publishes no checksum).

  The image transfer's progress bar no longer prints "dd.err: No such file
  or directory" when it starts.
- **`--build-templates` no longer builds for real under `--dry-run`, and
  refuses `--non-interactive`.** `--dry-run` went on to create VMs and
  templates on the pool; it now stops before anything is checked or built,
  as `--deploy` does. With `--non-interactive` the template picker opened
  anyway, read the missing keyboard as Enter and quit with "No templates
  selected"; it is now refused with a message, since the templates can only
  be chosen in the picker. The list of operations in the "`--non-interactive`
  requires an explicit operation" error now includes `--status` and no
  longer offers `--deploy`, which refuses `--non-interactive`.

## [0.9.5] - 2026-10-21

### Fixed

- **The self-signed certificate is made on machines with a long host name.**
  openssl refuses a certificate name (CN) longer than 64 characters, so on a
  machine whose full host name was longer (common on cloud VMs) no
  certificate was made and the install stopped there. The full name now goes
  in the certificate's alternative names, which is what browsers check, and
  the short host name is used as the CN.
- **The `--adjust-memory` heap size survives updates.** `--update`,
  `--rebuild`, `--reconfigure` and `--restore` rewrite the xo-server service
  file, which dropped the heap size and brought back the out-of-memory crash
  it was set to fix. The value is now read from the file and written back.
  An install that already lost it needs `--adjust-memory` run once more.
- **Following the certificate renewal advice no longer leaves XO without
  HTTPS.** The expiry warning, `--status` and the sample config say to
  delete the files in `SSL_CERT_DIR` and run `--reconfigure`, but
  `--reconfigure` never issued a certificate, so xo-server was left pointing
  at files that no longer existed. `--reconfigure` now issues a new
  self-signed certificate when `SSL_CERT_DIR` has none, which also covers
  changing `SSL_CERT_DIR` to an empty folder. An existing certificate,
  including one you supplied, is never replaced.
- **Running the script once with sudo no longer breaks self-update.** The
  script checked for updates (`git fetch`/`pull` in its own folder) before
  refusing root, so a sudo run left root-owned files in `.git` and every
  later normal run reported "Could not check for script updates (network
  unavailable?)". Root is now refused before the update check. An install
  already affected needs `sudo chown -R "$USER": .git` once, run in the
  script's folder.
- **`--restore` and `--list-backups` work when `SERVICE_USER` is not root.**
  Backups of such an install can be read only by root, and the checks ran as
  the user running the script, so every backup was listed as
  `[INCOMPLETE/CORRUPT]` without its commit and the restore was refused. The
  checks now go through sudo. Installs with the default `SERVICE_USER=root`
  were not affected.
- **`--uninstall`'s "purge Redis data" no longer stops Redis from starting.**
  It deleted `/var/lib/redis` itself, which Debian's Redis can't start
  without, so a later reinstall stopped at "Redis/Valkey is not running". It
  now empties the data directory instead, and stops the service actually in
  use first (Valkey was never stopped, so it could write its data back) and
  starts it again afterwards. If the service can't be stopped, nothing is
  deleted.
- **`--uninstall` stops and disables xo-server.** The check for the service
  never matched, so the uninstall removed the unit file and the install
  directory while xo-server kept running and holding ports 80/443, and left
  a dangling link in `multi-user.target.wants`.
- **`--rebuild` no longer deletes XO when it can't clone it again.** It
  removed the install first and cloned afterwards, so a failed clone left XO
  deleted and stopped. It now clones next to the install and swaps only once
  the clone has worked; if it fails, the old install is kept and started
  again. On an install cloned from a tag, the clone always failed (it asked
  for a branch called `HEAD`).
- **`GIT_BRANCH` must be a branch; a tag is refused.** The docs said a tag
  works, but `--update` could never update one (it stopped with "Could not
  fetch remote commit"). Install, `--update` and `--rebuild` now check
  `GIT_BRANCH` against GitHub before doing anything and stop with a clear
  message for a tag or a branch that doesn't exist. `stable` was dropped
  from the sample config: Xen Orchestra has no branch by that name.

## [0.9.4] - 2026-10-20

### Security

- **The pool master's host key is checked properly before the root password
  is sent.** `--deploy` showed or compared only the ED25519 fingerprint but
  then trusted every key in the scan, so a different key type answering on
  that address was accepted without being checked. Only the checked key is
  trusted now. `--proxy` checked nothing: whatever answered on that address
  on first contact received the password. It now shows the fingerprint for
  confirmation, honours `XO_DEPLOY_POOL_FINGERPRINT`, and holds both its own
  ssh connections and the proxy helper's to the checked key.
- **Passwords and tokens kept out of `ps`, the debug trace and the log file.**
  Any other user on the machine running the script could read these while
  they were in use:
  - the XO API token, which every REST call put on curl's command line, and
    the template builder put inside xo-cli's `--url`;
  - the XO password, which `--proxy` passed as an argument to its xo-cli login
    helper;
  - the token given to `xo-cli register --token`, which `--proxy` now writes
    straight into xo-cli's settings file (mode 0600) instead.

  `XO_DEBUG=1` claimed to mask secrets but printed them all, from the config
  file onward. The trace now leaves out the parts that handle a password or
  token and warns you to read it before sharing. `--proxy` no longer writes
  the proxy's full token to `--log-file` when registration fails; the manual
  command is shown on screen only. Still visible for about a second:
  `xo-cli proxy.register`, which accepts the proxy's token on its command
  line only.
- **Templates no longer keep the build's temporary SSH key.** The build key
  cloud-init installs for the template's default user (and root) is now
  removed before the template is sealed; previously every built template
  carried that entry in `authorized_keys`. Templates built with an earlier
  version still have it: delete the line ending `xo template build
  (temporary)` from `~/.ssh/authorized_keys` in VMs made from them, or rebuild
  the template. The private half is also no longer left in
  `/tmp/xo-templates-*/` when Custom Plugins is ticked in the same menu pass
  as the Template Library: the plugin picker replaced the build's cleanup on
  exit instead of running after it.

### Fixed

- **The running-task check works with a password containing a backslash.**
  With `XO_TASK_CHECK_USER`/`XO_TASK_CHECK_PASS` (or the password typed at
  the prompt), a backslash in the password was altered on the way to XO
  (`\n` became a newline), the login failed with 401, and under
  `--non-interactive` the check was skipped, so an update could go ahead
  while tasks were running.

## [0.9.3] - 2026-10-19

### Added

- **`XO_PROXY_CHANNEL`: choose the update channel for an XO Proxy.** A proxy
  deployed with `--proxy` sits on Vates' frozen `xo-proxy-appliance` channel,
  where the updater stops at 0.31.10. Registering the proxy with a
  free xen-orchestra.com account does not change that channel. Moving it
  to `xo-proxy-appliance-latest` made 0.33.1 available and a delta backup then
  ran through it. Setting `XO_PROXY_CHANNEL=latest` (the default) or `stable`
  in `xo-config.cfg` makes `--proxy` print, at the end of the install, the steps for
  that channel: set the proxy's `xoa` password and reboot it from the pool
  master (with the proxy VM's uuid filled in), then `register`,
  `configure-channel` and `upgrade` (run twice; the first run only updates `xoa-updater`) on
  the proxy. The value
  is validated, and the key needs no config migration: a file without it
  behaves as `latest`. It only changes the printed instructions; an existing
  proxy is switched by running the same two commands on it, and `latest` to
  `stable` offers older versions (0.33.1 to 0.31.10) which `upgrade` installs.

### Fixed

- **`xo-server-host-power-manager`: a rule could not be saved with only one
  trigger set up.** XO's settings form sends a rule's CPU or memory section
  only if it was opened, but the plugin's settings required both, so a rule
  that used only the memory trigger (or only CPU) was rejected unless the
  unused section was opened too. Each trigger is now optional, and one left
  out is treated as off (`none`), the same as choosing `none` in its Metric
  dropdown. The plugin's version is now 0.2.1.

- **XO Proxy install: three faults found on a real deploy.** (1) The proxy's
  IP was never captured: Vates' deploy script prints
  `Your XO Proxy Appliance IP address is:` with the address on the next line,
  and the helper only matched `IP address: <ip>`, so a DHCP proxy always made
  the installer ask for the address (no wait for guest tools was needed; the
  address was already on screen). It now matches both forms. (2) With
  `XO_API_TOKEN` set the installer still asked for an XO username and
  password; it now skips those prompts and answers Vates' account prompts with
  empty values, which only ever filled the proxy's updater credentials and are
  replaced by `xoa-updater register` on the proxy anyway. (3) `xo-cli` was
  always registered against `http://localhost`, so on any machine that is not
  the XO host `proxy.register` failed `ECONNREFUSED` after the proxy was
  already deployed. It now registers against `XO_URL` (or `PUBLIC_URL`, else
  this machine's HTTPS port) with `--au` for self-signed certificates.

- **README: XO Proxy needs a registered appliance and a Vates license to run
  backups.** The 0.9.2 note on removing the license patch said proxy backups
  no longer need a license (upstream `d0645598b`) and that connecting XO to a
  proxy never needed one. That change first ships in `@xen-orchestra/proxy`
  0.32.0 or later, but the proxy VM `--proxy` deploys comes from Vates' frozen
  `xoa.io/proxy/xva` image and, on a free xen-orchestra.com account, the
  updater stops at 0.31.10, which still refuses backups with
  `no valid proxy license`. The deploy script also stores the XO web login as
  the updater's credentials, so the updater fails `AuthenticationFailed` and
  the proxy stays on the image's 0.28.14 (backups then fail on `jobData`) until
  the appliance is registered with `sudo xoa-updater register` on the proxy.
  The README now says this and gives the registration steps.

  The license claim was wrong. Moving the proxy to the
  `xo-proxy-appliance-latest` channel took it to 0.33.1, and a delta backup
  then ran through it with no license installed; only the old channel's
  0.31.10 refuses. The README now lists `configure-channel` as a step instead
  of warning against changing the channel (the warning stays for the bare
  `latest` channel).

- **XO Proxy install: accounts with MFA, and a false "registered" message.**
  Registering `xo-cli` with the local Xen Orchestra used only the username and
  password, so an account with MFA enabled was always rejected with
  `invalid credentials`, and the later `proxy.register` step then failed with
  "Please use `xo-cli register` first". When `XO_API_TOKEN` is set in
  `xo-config.cfg`, the installer now registers `xo-cli` with that token
  instead, which works with MFA; without a token it still uses the username
  and password. The same step also exited 0 whatever `xo-cli` said, so a
  rejected login was reported as "xo-cli registered with Xen Orchestra"; it now
  fails when `xo-cli` does. Uses `xo-cli register` instead of the deprecated
  `--register`.

## [0.9.2] - 2026-10-08

### Added

- **README: running `--update` unattended from cron.** A new "Scheduled
  Updates (cron)" section covers the two things an unattended run needs:
  passwordless sudo for the account running the script (it refuses to run as
  root, and there is no config setting for a sudo password), and
  `--non-interactive`. It also notes that without `XO_API_TOKEN` or a
  user/password pair in `xo-config.cfg`, a non-interactive run skips the
  running task check.

### Removed

- **`DISABLE_LICENSE_CHECK` and the XO Proxy license patch.** The patch ran
  over SSH on the pool master, but the proxy runs in its own VM, so it never
  found `appliance.mjs` and changed nothing — while still reporting "License
  check disabled". Xen Orchestra has also stopped refusing proxy backups
  without a license (upstream `d0645598b`), so there is nothing left to
  disable. Connecting XO to a proxy never needed a license. A leftover
  `DISABLE_LICENSE_CHECK` line in `xo-config.cfg` is ignored.

### Fixed

- **An unattended update could discard local changes in the script's own
  checkout.** When the self-update fast-forward failed (for example a diverged
  branch), `confirm_or_skip()` auto-confirmed the "Reset to origin?" prompt
  under `--non-interactive`, so a cron run went on to `git reset --hard` and
  `git clean -fd` with nobody there to see it. Under `--non-interactive` the
  self-update now leaves the checkout untouched, warns, and carries on with the
  current version. Interactive runs still ask first.

- **The cron sudoers example installed the rule before validating it.** The
  README wrote `/etc/sudoers.d/xo-cron` first and ran `visudo -c` afterwards,
  so an invalid line would already be live when the error showed. It now
  checks a temporary file with `visudo -cf` and installs it only if that
  passes.

- **Unattended runs failed the sudo check for sudo/wheel-group accounts.**
  `check_sudo()` used only `sudo -v`, which asks for a password unless every
  sudoers rule matching the user is `NOPASSWD`. An account in the `sudo`
  (Debian/Ubuntu) or `wheel` (Fedora/RHEL) group still matches that group's
  password rule, so adding `NOPASSWD:ALL` for it was not enough and a cron run
  stopped with "You need sudo privileges to run this script." It now tries
  `sudo -n true` first and falls back to `sudo -v`, so interactive runs are
  still prompted for a password as before.

- **The running task check ignored `XO_API_TOKEN`.** `check_active_xo_tasks()`
  read only the old `XO_TASK_CHECK_TOKEN` name, although the sample config
  documents `XO_API_TOKEN` as covering the task check. A config that set only
  `XO_API_TOKEN` got the pre-update VM snapshot but no task check: under
  `--non-interactive` the check was skipped, and interactively it prompted for
  credentials. It now reads `XO_API_TOKEN`, falling back to
  `XO_TASK_CHECK_TOKEN`, the same as `snapshot_xo_vm()`.

## [0.9.1] - 2026-09-30

### Fixed

- **Setting `REVERSE_PROXY_TRUST` to a list of IP addresses hid the real
  client IP from XO's internal proxies.** Xen Orchestra now defaults
  `useForwardedHeaders` to `['loopback']` (upstream `f187b7931`), because its
  internal proxies such as `/v5/api` forward requests to xo-server through
  localhost and need loopback trusted to pass the client's IP on — to the
  audit log, for instance. The list this installer wrote into `config.toml`
  replaced that default without `loopback` in it. `'loopback'` is now always
  written as the first entry. Existing installs using an IP list pick this up
  with `--reconfigure`; `false` and `true` were never affected.

- **A failed template build's "left running for inspection" message could
  not actually be inspected.** When the preparation boot times out, or
  finishes without the guest agent reporting in, the build VM is
  deliberately left running rather than destroyed, and the error names its
  prep log inside the guest. But the SSH key that authorises access to that
  guest lives under the run's temporary working directory, which is either
  overwritten by the next template's key generation (in a multi-template
  run) or shredded and deleted by the script's own exit-trap cleanup —
  both of which happen before an operator reading the message can use it.
  The key never left the guest reachable in practice. `tpl_wait_for_prep`
  and the guest-agent check in `tpl_build_one` now call a new
  `tpl_save_inspection_key()`, which copies the build's current key pair
  into its own directory outside the working directory before either
  failure path returns, and the error message now prints the actual `ssh`
  command to read the log with. Surfaced building the Fedora 44 template
  from the catalogue, whose entry had only been checked by reading the
  image's metadata against Fedora 43's, never by an actual build run — the
  preparation boot ran past its 900s timeout, and there was no way to see
  why.

### Added

- **`xo-server-host-power-manager` can trigger on the tightest single
  host's free memory, not only the pool-wide total.** A pool-wide figure
  can look comfortable while one host is under pressure — one host at 10 GB
  free and another at 40 GB free average out to a healthy-looking pool. The
  memory trigger's Metric dropdown gains two options, **Lowest free memory %
  on any one running host** and **Lowest free memory GB on any one running
  host**; the existing two are relabelled as pool-wide. `getMemory()` in
  `lib/metrics.js` now also returns the per-host minimum, and
  `computeMemoryValue()` in `lib/rule-runner.js` uses it for the new
  metrics. Existing rules keep their metric and behave as before. The
  plugin's version is now 0.2.0, and both plugins now ship `node --test`
  suites.

- **`xo-server-nanokvm` and `xo-server-host-power-manager` are now also
  maintained standalone in [xo-plugins](https://github.com/acebmxer/xo-plugins),**
  for anyone who wants them without the rest of this project. Content is
  identical in both places — code, version numbers, license, and (after
  rewording the plugin READMEs' install instructions to be accurate
  either way) the docs too. `xo-plugins` has `dev` and `main` branches
  mirroring this repo's own workflow, so unreleased plugin work never
  reaches its `main` early. Both copies stay in sync via `git subtree` and
  a pair of wrapper scripts (`scripts/plugin-push.sh` /
  `scripts/plugin-pull.sh`), each syncing whichever branch (`dev`/`main`)
  is currently checked out. While adding this, ShellCheck (once actually
  run against the new scripts, which CI wasn't yet checking) found both
  scripts' branch-guard used `=~` with a quoted right-hand side (SC2076),
  which matches literally rather than as the regex the syntax implies —
  harmless here since a literal match was the intent, but fragile and
  confusing to read; switched to a plain glob match instead. CI's
  ShellCheck step now also covers `scripts/*.sh`, and
  `tests/unit/test_plugin_sync_scripts.bats` exercises both scripts
  end-to-end against throwaway local repos, so a regression in the sync
  logic itself (or in the branch guard) fails the build instead of going
  unnoticed. The two manual sync scripts have also been wired into CI on
  both sides: pushing a `plugins/**` change here now runs
  `scripts/plugin-push.sh` automatically instead of relying on someone to
  remember to run it, and a matching change made directly in `xo-plugins`
  is pulled back here the same way, via a `repository_dispatch` from
  `xo-plugins`' own workflow that this repo's new
  `sync-plugins-in.yml` listens for. `plugin-push.sh`/`plugin-pull.sh`
  still exist and behave the same when run by hand; the new
  `sync-plugins-out.yml` / `sync-plugins-in.yml` workflows are just
  automated callers of them, each guarded to only commit when the sync
  actually produced a diff, so a round trip between the two repos can't
  create empty commits or loop. While this was live, two plugins updated in
  `xo-plugins` close together fired two `repository_dispatch` events for the
  same branch at once; each triggered its own `sync-plugins-in.yml` run, and
  the second one's `git push` was rejected as a non-fast-forward once the
  first had already moved the branch, silently leaving that branch missing
  one plugin's sync. `sync-plugins-in.yml`'s commit-and-push step now retries
  on a rejected push, fetching and rebasing onto the branch's new tip before
  trying again (up to 5 attempts), instead of failing outright. Separately,
  `sync-plugins-out.yml`'s auth step started failing outright: it set
  `GH_TOKEN` in the step's own env and then ran `gh auth login --with-token`,
  which current `gh` refuses to do while `GH_TOKEN` is already set (it exits
  1 rather than log in over an existing env token). The login call was never
  actually needed — `gh auth setup-git` alone wires up a credential helper
  that reads `GH_TOKEN` from the environment at the moment git invokes it, no
  prior login required. `GH_TOKEN` is now set at job level (so it's also
  present later, when `plugin-push.sh`'s `git push` actually runs) and the
  `gh auth login` call is gone.

### Changed

- **The installer no longer sets up anything for VMware/ESXi V2V import.**
  Upstream Xen Orchestra (`master`, the default `GIT_BRANCH`) replaced its
  VDDK/nbdkit/`nbdinfo` import path with `vectura`, a binary bundled inside
  `@xen-orchestra/vmware-explorer`, and dropped the root-only check that
  guarded the old path. The non-root `nbdinfo` package install
  (`libnbd-bin`/`libnbd`) and the `/usr/local/lib/vddk` directory are gone,
  and `docs/configuration.md` and `sample-xo-config.cfg` no longer say V2V
  import needs root. An existing `/usr/local/lib/vddk` or `libnbd` package
  is left in place; neither is used by current XO.

## [0.9.0] - 2026-09-20

### Added

- **A new `--custom-plugins` command (and "Custom Plugins" menu entry)
  installs optional `xo-server-*` plugins onto an already-running XO.**
  These are ordinary Xen Orchestra plugins — `xo-server` discovers and
  configures them itself, the same way it discovers `xo-server-auth-ldap` or
  `xo-server-load-balancer` — this project just ships a growing set of them
  in a new `plugins/` directory and gives a one-command way to copy one onto
  the box (`/usr/local/lib/node_modules/<name>`, outside `/opt/xen-orchestra`
  so `--update`'s `git pull`/rebuild never touches it) and restart
  `xo-server` so it loads. Running it again shows already-installed plugins
  pre-checked — unchecking one removes it, checking a new one installs it,
  leaving an already-checked one checked refreshes it if this repo's
  checkout has changed since it was installed (new `custom_plugin_needs_update()`,
  a `diff -rq` between the checkout and what's on disk) — all three in the
  same pass, so there's no separate uninstall or update path to remember.
  Before this, refreshing an already-installed plugin's code needed an
  uncheck-then-recheck round trip across two runs, since the picker only
  acted on a selection that actually changed.
  `--install` never installs any of these on its own; it's a separate,
  opt-in step, and configuration itself still happens in XO's own
  **Settings > Plugins**. Two plugins ship initially:
  `xo-server-nanokvm` (power control for hosts fitted with a Sipeed NanoKVM
  device, over its REST API — not its MCP endpoint, which only exposes
  keyboard/mouse/screenshot tools) and `xo-server-host-power-manager` (powers
  an extra pool host on when CPU or memory is tight and back off, evacuated
  first, once it isn't needed — power-on can go through NanoKVM or XO's own
  built-in iLO/DRAC/Wake-on-LAN). From the interactive menu, pressing `q` in
  the picker backs out to the main menu instead of quitting the script.
  The picker also reuses the header info (commit/version) the main menu just
  gathered rather than re-fetching it — opening it right after the main menu
  no longer pauses on a second round of `git`/network lookups — and no
  longer draws narrower than the main menu just did merely because it has
  far fewer rows, which previously made it read as a different, smaller
  screen loading rather than a continuation of the same menu. See
  [docs/custom-plugins.md](docs/custom-plugins.md).

  While adding this, found and fixed a real bug in `manage_custom_plugins()`:
  after the picker returned, it reset `MENU_PRESELECTED` to an empty array
  (so the array doesn't leak into the main menu, which doesn't use
  preselection) and only *then* diffed the picker's selections against that
  same now-empty array to work out what changed — reading an unset array
  index under `set -u`, which crashed with `MENU_PRESELECTED[$i]: unbound
  variable` on every run of the picker, selecting any plugin at all. The
  picker's preselection is now snapshotted into a local variable before the
  reset, so the diff runs against the real values.

  Also while adding this: `xo-server-nanokvm`'s config form example text
  named a specific `host3` and a real domain (`pozzatech.com`) instead of
  generic placeholders. Both `plugins/xo-server-nanokvm/index.js` and its
  `README.md` now use `host` and `host.example.com`.

  Also found and fixed a real bug in `xo-server-host-power-manager`:
  the CPU and memory triggers' threshold fields were required, so once a
  metric was selected in the form there was no way to clear it back out —
  a rule was forced to always use both CPU and memory, with no way to use
  only one. Both triggers' thresholds are now optional, so a rule can use
  CPU only, memory only, or both. The first attempt at this made "not used"
  an implicit state (leave both threshold fields blank), which left the
  Metric dropdown still showing a real selection ("Average CPU utilization
  %") with nothing on screen indicating the trigger was actually off — so
  each Metric dropdown now has its own explicit `Not used` option (the
  default for a new rule), and that, not blank thresholds, is what a trigger
  being off actually means. `cpuTriggerActive()`/`memoryTriggerActive()` in
  `lib/rule-runner.js` now check the metric as well as the thresholds;
  `decide()`, `computeCpuValue()` and `computeMemoryValue()` treat an
  inactive trigger as never wanting power-on and always "comfortable" for
  power-off. `configure()` logs a warning for a rule left with neither
  trigger active, and a second warning (new `cpuTriggerIncomplete()`/
  `memoryTriggerIncomplete()`) for a rule with a real metric picked but a
  threshold still missing — both also included in the Test button's result
  object (`cpuTriggerActive`, `cpuTriggerIncomplete`, and their memory
  counterparts). The Rule label's example text was also changed from a generic host
  name (`"host3"`) to one that reflects what the label is actually for
  (`"Power on/off extra host"`). The README's **Behavior** section states
  what a single-trigger rule does: that one trigger alone decides both
  power-on and power-off, with the unset one ignored entirely — and that
  same OR/AND behavior is stated directly in the plugin's own config form
  (the **Rules** field description in Settings > Plugins), so it's visible
  right where a user is changing the thresholds, not only in the README.

- **`xo-server-host-power-manager`'s power-off is now HA-aware.** Asked
  whether the plugin accounted for the pool's HA failover plan before
  powering a host off, the answer was no — nothing in it checked HA at all.
  `powerOff()` in `lib/rule-runner.js` now catches XAPI's
  `HA_OPERATION_WOULD_BREAK_FAILOVER_PLAN` error (raised when disabling/
  evacuating this host would leave the pool without enough spare capacity
  for its configured "host failures to tolerate") and turns it into a clear
  log message naming the host and pointing at **Pool > Advanced > HA**,
  instead of a generic failure. The pool's own HA failover math (which
  depends on live capacity and every VM's resource needs) isn't
  re-implemented here — XAPI already computes it accurately on every
  attempt, so the plugin defers to that rather than approximating it
  client-side and drifting out of sync. On rejection the rule just leaves
  the host running and retries on its next poll; it never forces the
  evacuation through. Power-off was also confirmed to already do what was
  separately asked for: it never touches NanoKVM or IPMI — power-off always
  goes through XO's own `shutdownHost()`, which disables the host and
  evacuates its VMs via live migration (the exact same `xapi.clearHost()`
  path XO's own "enable maintenance mode" uses) before shutting it down;
  NanoKVM is only ever used for power-**on**. README and
  `docs/custom-plugins.md` now say both of these explicitly.

  While testing that against a live pool, found and fixed a serious bug:
  saving settings on an already-running `xo-server-host-power-manager`
  silently killed it. xo-server's plugin framework calls `configure()`
  again on every settings save, passing `{ loaded: true }` — but only ever
  calls `load()` once, at initial activation; it does **not** call `load()`
  again just because settings changed. This plugin's `configure()` called
  `clearTimers()` but only `load()` called `startTimers()`, so the first
  settings save after startup (a threshold, the cooldown, anything) tore
  down every rule's timer and never rescheduled it — every rule went
  silently inert until the next `xo-server` restart, with no error anywhere
  to point at why. `configure()` now takes that second `{ loaded }`
  argument xo-server already provides and calls `startTimers()` itself when
  `loaded` is true, so a live settings change reschedules polling
  immediately instead of going dark. Verified against xo-server's real
  lifecycle (`configure(loaded:false)` → `load()` → `configure(loaded:true)`,
  the exact sequence an initial activation followed by a settings save
  produces): exactly one timer running throughout, never zero, never
  duplicated.

  Also found, while using the Test button to chase the timer bug above: XO's
  own "Test plugin" dialog discards whatever a plugin's `test()` method
  returns and always shows a static "The test appears to be working."
  message on success — it never displays the payload. This plugin's `test()`
  had just been given a detailed diagnostic return value (trigger states,
  computed CPU/memory values, `wouldDo`), and an earlier entry in this same
  changelog claimed those were "surfaced through the Test button's result" —
  true of the API response, but not of anything a user actually sees when
  clicking that button in XO, which made that data effectively invisible.
  `test()` now also logs its full result via this plugin's own logger before
  returning it, so `sudo journalctl -u xo-server` shows exactly what a Test
  click computed — trigger states, values, and what it would do — which is
  otherwise the only way to see it.

  Checked `xo-server-nanokvm`'s `test()` for the same gap: it doesn't have
  the discarded-data problem (it only checks the URL/credentials work and
  throws on failure, which XO's dialog does show), but it read the power
  LED's GPIO state and threw that reading away without logging it either —
  a working test told you nothing about what it actually found. It now has
  the same small logger this project's other plugins use (new
  `plugins/xo-server-nanokvm/lib/log.js`) and logs the device label and
  power LED reading on a successful test.

- **`xo-server-host-power-manager`'s CPU/memory thresholds now measure the
  whole pool, including the managed host itself.** They previously excluded
  it (`getAlwaysOnHosts()`), on the reasoning that its own (lack of) load
  shouldn't influence the decision to power it on. In practice this made
  the plugin's numbers diverge from XO's own pool dashboard — reported as
  "backwards" when a dashboard reading of 68.57% free didn't match the
  plugin's own Test result of 57.00% free for the same pool, because the
  Test result was computed from only 2 of the pool's 3 running hosts.
  Pointed at directly: the real guarantee that a power-off won't strand VMs
  is XAPI's own evacuation (`host.evacuate`, via `shutdownHost()` ->
  `clearHost()`), which already refuses and leaves the host running if its
  VMs can't actually be placed elsewhere — this plugin's thresholds only
  ever decided *when to try*, never *whether it's safe*, so excluding the
  managed host bought no real safety, just a smaller and more confusing
  number. `getAlwaysOnHosts()` is now `getRunningHosts()` in
  `lib/metrics.js`, dropped the exclusion parameter, and includes every
  running host in the pool — a host being considered for power-on is
  already not running, so it's still naturally excluded from its own
  trigger's calculation, with no special-casing needed. The Test button's
  result field for this was also renamed from `alwaysOnHostCount` to
  `runningHostCount`, since it no longer excludes the managed host.

- **Rocky Linux 8/10, AlmaLinux 8/10 and CentOS Stream 10 join the CI
  integration matrix.** The RHEL family was represented by one release each
  (Rocky 9, AlmaLinux 9, CentOS Stream 9), even though the deploy catalogue in
  `install-xen-orchestra.sh` has built all three Rocky, all three AlmaLinux,
  and both CentOS Stream releases for some time — so five of those eight were
  claimed as supported with nothing in CI actually running the installer
  against them. New Dockerfiles
  (`Dockerfile.almalinux8`, `Dockerfile.almalinux10`, `Dockerfile.rockylinux8`,
  `Dockerfile.rockylinux10`, `Dockerfile.centosstream10`) mirror the existing
  same-family images, changing only the `FROM` line — except Rocky 10, which
  has no image yet under the `rockylinux` Docker Hub namespace and pulls from
  `rockylinux/rockylinux:10` instead. Verified locally before landing: all
  five images build and pass the integration smoke suite. The README's CI
  coverage note is updated to match — it now names every distribution in the
  catalogue instead of one release per RHEL family.

## [0.8.0] - 2026-09-13

### Added

- **Pre-update/pre-rebuild VM snapshots are now pruned automatically, and a
  new `--status` command reports on the install without changing anything.**
  `snapshot_xo_vm()` (added in an earlier unreleased change) had no cleanup at
  all — every `--update`/`--rebuild` added another snapshot, forever. Vates'
  own XOA updater documents a similar "delete after 7 days on a successful
  update" policy for its own safety snapshots, but that isn't reliable in
  practice: confirmed against a real production XOA where snapshots from 11
  and 13 days earlier were still present, and Vates' own docs don't say what
  mechanism is actually supposed to delete them. So this prunes with its own
  deterministic pass instead, synchronously, right after every successful
  snapshot: two new config keys, `SNAPSHOT_KEEP` (default 3) and
  `SNAPSHOT_RETENTION_DAYS` (default 14), both enforced together and both
  kept well under XO's own Health-view thresholds (it flags a VM with more
  than 5 snapshots, and separately flags any snapshot older than 30 days) so
  a default install never trips either warning even if updates are
  infrequent. Only ever touches snapshots this project's own naming scheme
  created — a snapshot made by hand or by a backup job is never a candidate,
  however old. New config schema version 5; existing configs get both keys
  appended on the next run, uncommented, since they're active defaults.

  While adding this, found and fixed a real bug in `snapshot_xo_vm()` itself:
  it read `XO_TASK_CHECK_TOKEN` directly instead of the already-resolved
  `XO_API_TOKEN` that every other API call in this script uses (`load_config`
  resolves `XO_API_TOKEN` from either key), so a user who had only set
  `XO_API_TOKEN` — the name the config migration itself documents as current
  — got silently skipped snapshots with no explanation. Now checks
  `XO_API_TOKEN` first, falling back to `XO_TASK_CHECK_TOKEN`.

  `--status` is a new, read-only command: current script/XO commit and how
  far behind master, the running Node.js version, whether the xo-server
  service is active, TLS certificate expiry, free disk space and swap,
  how many file backups and VM snapshots exist against their retention
  limits, and whether the script's own git checkout is clean. It makes no
  changes and needs no lock, so it can be run any time, including while
  another operation is in progress.

- **`--update` and `--rebuild` now snapshot the XO VM itself before touching
  anything, alongside the existing file backup.** `create_backup()` only ever
  copied `$INSTALL_DIR` (the source/build tree) — it never covered the VM's
  disk as a whole, including Redis, where pool connections, users, jobs and
  settings actually live. The new `snapshot_xo_vm()` calls XO's REST API
  (`POST /vms/{id}/actions/snapshot`, matching
  docs.xen-orchestra.com/automation/restapi and checked against a live
  instance's own swagger.json) to take a normal VM snapshot, visible in XO's
  UI under the VM's own Snapshots tab like any other. This only works when
  XO is itself a Xen guest — bare metal and other hypervisors have nothing to
  snapshot — and reuses whichever `XO_TASK_CHECK_TOKEN` is already configured
  for the pre-update task check, so it needs no new credentials. The VM's own
  UUID is read from `/sys/hypervisor/uuid`, a stable Linux kernel sysfs ABI
  present since 2.6.30 that needs no guest-tools package — XCP-ng/XO forum
  guidance points at this exact file as the one that reliably matches the
  UUID XO's own API uses, unlike `dmidecode`'s product UUID, which can
  disagree with it over byte-order. Best-effort throughout: not a Xen guest,
  an unreadable `/sys/hypervisor/uuid`, no configured token, or an
  unreachable API all just skip the snapshot silently and let the existing
  file backup run alone, exactly as every prior version did. It does **not**
  necessarily cover `ENCRYPT_REDIS_CREDENTIALS`'s XenStore key half — whether
  a XAPI snapshot preserves `vm-data` is undocumented upstream, so this is
  not claimed as a fix for that; the config export already documented under
  `ENCRYPT_REDIS_CREDENTIALS` remains the only confirmed recovery artifact
  for the key. This is this project's own safety net on top of XO's
  documented update procedure (`git pull && yarn && yarn build`), which does
  not itself call for a pre-update backup or snapshot.

- **A warning when the TLS certificate is close to expiring.** `SSL_CERT_DAYS`
  stays 825 by default (the CA/Browser Forum's historical ceiling for a
  public certificate — still the right default and unchanged by this), but
  nothing previously told an operator their self-signed cert was approaching
  that date. `check_cert_expiry()` runs as part of `load_config()`, so it
  fires on `--update`, `--restore`, `--rebuild`, `--reconfigure`, `--proxy`
  and `--build-templates` without a separate hook, and warns once the
  certificate has fewer than 30 days left (or has already expired), naming
  the exact remediation already documented for `SSL_CERT_DAYS`: delete the
  files in `SSL_CERT_DIR` and run `--reconfigure`.

- **Rocky Linux 8, 9 and 10 templates.** All three rows already named a
  published image but had no preparation script, so the menu drew them as
  **Coming Soon...** and refused to build them. They now run `tpl_prep_rhel`,
  the same script the AlmaLinux and CentOS Stream rows use rather than a copy,
  since it is the same family. Each image was read: 8.10, 9.8 and 10.2 all have
  a 10 GiB virtual disk, default user `rocky` with `lock_passwd: True`, and an
  EFI system partition, so nothing about them is a special case — 8 takes the
  same no-`Include`-line sshd handling as AlmaLinux 8, 9 and 10 the drop-in
  branch. Every row in the catalogue is now buildable; nothing is marked
  **Coming Soon...**. Rocky 8 was built and booted on a real pool; 9 and 10
  were verified from their images only.

- **`--build-templates` works from any common workstation distro.**
  `detect_package_manager` recognised only `apt`, `dnf` and `yum` and `exit`ed
  otherwise, so on Arch, CachyOS, openSUSE or Alpine the `xorriso` auto-install
  died and — with the change below — so would the `qemu-img` one. It now also
  detects `pacman`, `zypper` and `apk`, and reports failure instead of exiting
  so a caller that can carry on (the API build path falls back to SSH) is not
  taken down with it.

### Fixed

- **A successful pre-update/pre-rebuild snapshot could abort the entire
  update or rebuild immediately afterward, before the service was even
  stopped.** `prune_xo_vm_snapshots()`'s last statement was
  `[[ $deleted -gt 0 ]] && log_success ...` — under this script's
  `set -euo pipefail`, a `[[ ]] && cmd` whose test is false returns a nonzero
  exit status even though nothing actually went wrong, and since that was the
  last command in the function, its nonzero status became the function's own
  return status. On the very first snapshot ever taken (nothing yet old
  enough to prune, so `deleted` stayed `0`), that propagated straight out of
  the uncaught call in `snapshot_xo_vm()` and killed the whole script right
  after printing "VM snapshot created" — before `systemctl stop xo-server`,
  before the backup, before the update itself ran. `prune_xo_vm_snapshots()`
  now ends with an explicit `if`/`return 0`, and the call site also guards
  with `|| true` so pruning can never take the caller down with it.

- **The pre-update and pre-rebuild VM snapshot always failed with "HTTP 000"
  and silently fell back to file backup only.** Both `update_xo()` and
  `rebuild_xo()` called `snapshot_xo_vm()` *after* `systemctl stop xo-server`,
  but the snapshot request goes to XO's own REST API on `localhost` — with
  the service already stopped, nothing was listening on either port and every
  connection attempt failed at the transport level (curl's `000`), not with a
  real HTTP error. So the pre-update/pre-rebuild snapshot could never
  succeed, on any run, for anyone. `snapshot_xo_vm()` is now called before
  the service is stopped in both flows, while xo-server is still up to
  answer the request.

- **Opening the interactive menu now migrates `xo-config.cfg` to the latest
  schema immediately, instead of waiting for an operation to be picked from
  it.** `run_menu()` read the config with a plain `source` for header display
  only, bypassing `load_config()` (and therefore `migrate_config()`) entirely
  — every other entry point (`--update`, `--rebuild`, `--reconfigure`,
  `--proxy`, `--build-templates`, `--status`) already calls `load_config()`
  and migrates on the spot, but a menu session that never selected one of
  those stayed on whatever schema version the file was already at. Now
  `run_menu()` calls `load_config()` when `xo-config.cfg` exists, same as
  every other operation; a missing config still falls back to sourcing
  `sample-xo-config.cfg` so the menu remains reachable for a first-time setup
  with no config file yet.

- **CI's ShellCheck job was failing on `dev`** (SC2155, "declare and assign
  separately to avoid masking return values") at two call sites this
  session's own changes added: the snapshot name in `snapshot_xo_vm()` and
  the config backup path in `reconfigure_xo()` both declared a `local` and
  assigned it from a command substitution on the same line. Both now declare
  first and assign on the next line, matching the pattern already used
  everywhere else in the file. Verified against the exact ShellCheck version
  CI runs (0.9.0): zero warnings.

- **`--restore` now checks a backup is actually complete before destroying
  the current installation to make room for it, and can list backups
  without restoring.** A backup is a plain directory copy, not an archive, so
  nothing previously caught an interrupted copy (disk full, process killed
  mid-`cp`) until partway through a restore that had already deleted the
  current install. `verify_backup_integrity()` now checks for `package.json`
  at the backup's root (present in any complete XO checkout, absent if the
  copy never finished) and, if the backup has a `.git` directory, that `git
  rev-parse HEAD` actually resolves rather than hitting a truncated object
  store — and refuses the restore before anything is touched if either check
  fails. The existing backup listing (both interactively and via
  `--list-backups`, new, which lists and exits without prompting to restore)
  now tags any backup that fails this check right in the list, so a bad
  backup is visible before it's ever selected.

- **Node.js binary downloads are now checksum-verified; two temp files used
  by XO Proxy install could leak on a mid-run failure.** Found in a follow-up
  security audit. `install_nodejs_binary()` downloaded the Node.js tarball
  straight from `nodejs.org` and extracted it as root with no integrity check
  at all — every other download in this script (VM template images) verifies
  against a published checksum, but this one path had no equivalent. It now
  fetches nodejs.org's own `SHASUMS256.txt` for that release and verifies the
  tarball's SHA-256 against it before extraction, the same way
  `deploy_verify_image_checksum()` already verifies template images; a
  mismatch or corrupted download is refused rather than installed. The
  `NODE_VERSION` fallback default was also bumped from a stale pinned patch
  (24.15.0) to the current latest LTS (24.21.0) — this only affects a config
  with `NODE_VERSION` unset entirely, since the shipped sample config already
  pins the major version only. Separately, `install_xo_proxy()` created two
  temporary `expect` scripts (`xo-proxy-XXXXXX`, `xo-cli-XXXXXX`) and removed
  them with a plain `rm -f` later in the function; under `set -euo pipefail`,
  any failure in between (a parsing error, a signal) skipped that line and
  left a copy of the helper script behind in `/tmp`. Both now use an `EXIT`
  trap for cleanup, matching the pattern `deploy_cleanup`/`tpl_cleanup`
  already use elsewhere in the script.

- **Hardened credential and file-permission handling found in a security
  audit.** The XO Proxy helper (`xo-proxy-helper.exp`) received the pool
  master's SSH password and the XO web UI password as command-line
  arguments, which are readable by any other local user via `ps` or
  `/proc/<pid>/cmdline` for as long as the process runs; it now reads them
  from the environment (`XO_HELPER_HOST_PASSWORD`, `XO_HELPER_XO_PASSWORD`),
  matching the `SSHPASS`/`-e` pattern the rest of the script already uses.
  The same helper piped Vates' XO Proxy installer straight into `bash` on
  the pool master (`bash -c "$(wget -qO- ...)"`); it now downloads it to a
  file and runs that, so there is a copy on disk to inspect, the same
  reasoning already applied to the NodeSource setup script. `/etc/xo-server/
  config.toml`, which can hold a Redis URI with an embedded password, was
  written with no explicit mode and inherited `tee`'s default (typically
  world-readable); it and its timestamped backup copy are now `chmod 600`
  immediately after being written. The swap file created under low-memory
  conditions was `fallocate`/`dd`-written before being `chmod 600`'d,
  leaving a window where it was readable by any local user while being
  filled with process memory contents; it's now created pre-locked with
  `install -m 600` before anything is written into it. Self-update
  (`self_update_script`, `git pull --ff-only` / `reset --hard` from
  `origin`) now documents in a comment that it trusts `origin` with no
  commit/tag signature verification, since this repo doesn't currently sign
  either — no behaviour change, this closes a gap where the trust boundary
  was undocumented.

- **The API build path failed on any workstation without `qemu-img`, after the
  build had already started.** That path converts each qcow2 image to raw
  locally before uploading (XO's import endpoint takes raw and VHD only), but
  `qemu-img` was only checked at the import step — so the operator got through
  the token check, the `xo-cli` install, the summary and the build confirmation
  before being told to install a package, and the message only named the
  Debian and RHEL package names. It is now checked in the same preflight as
  `xo-cli`: if the selected templates include a qcow2 image and `qemu-img` is
  missing, the build offers to install it with the detected package manager
  (`qemu-utils`, `qemu-tools` or `qemu-img` depending on the distro) and, on a
  decline or under `--non-interactive`, uses the SSH path — which converts on
  the pool master — rather than failing. A Debian-only selection skips the
  check, since those images are raw.

- **Every built template shipped the hostname `xo-template-build`.** The prep
  drive gives the build VM `local-hostname: xo-template-build` via cloud-init,
  and the machine-identity scrub cleared machine-id, SSH host keys and saved
  network connections but never `/etc/hostname` — so the sealed template, and
  any clone deployed without a `hostname:` in its cloud-config, came up as
  `xo-template-build`. The scrub in all three prep scripts (`tpl_prep_debian`,
  `tpl_prep_rhel`, `tpl_prep_fedora`) now truncates `/etc/hostname` and clears
  the static hostname, the same as `virt-sysprep` does, so a clone takes its
  hostname from cloud-init or DHCP instead. Present since templates first became
  buildable; not specific to any distribution.

- **Rocky Linux images would have imported unverified.** `deploy_checksum_source`
  fell through to Debian's `SHA512SUMS` for `dl.rockylinux.org`, so the fetch
  would have 404'd and the build would have warned and imported anyway. The
  mirror publishes a `CHECKSUM` in the BSD tag shape `SHA256 (<file>) = <hash>` —
  the same as `cloud.centos.org`, with an entry for the `.latest` name the
  catalogue requests on all three releases — so it needs only a
  `deploy_checksum_source` case and no new parser: the BSD branch added for
  CentOS Stream already reads it.

## [0.7.2] - 2026-09-06

### Fixed

- **Two transfers still used curl's repainting progress bar.** The 0.7.1 fix
  converted the local download and the upload to a bar drawn here, and left the
  other two on `curl --progress-bar` because neither has a local file to
  measure. So a deploy — which stages the image on the pool master — still
  showed the cursor scribbling back and forth on its longest step, the same
  complaint the fix was for.

  Both now draw the shared renderer. The pool-master download reads the size of
  the file as it lands on the host, polled over the SSH connection `dom0_exec`
  already keeps open, so the count costs a `stat` rather than a handshake. The
  streaming import has no file at either end, so its bytes are counted in the
  middle of the pipe by `dd status=progress` — the mechanism the upload already
  used, and no third copy of the drawing code.

  Failures still fail the build: the remote download recovers curl's status with
  `wait`, and the stream checks both ends of its pipeline, since a mirror that
  404s and an XO that refuses the body are different failures and either one
  means no image was imported.

## [0.7.1] - 2026-09-06

### Added

- **Fedora 44 template.** Read the same way as 43 rather than assumed to match
  it: same default user, same `lock_passwd: True`, same sshd `Include` line,
  same 5 GiB virtual size, and `xe-guest-utilities-latest`, `cloud-init` and
  `cloud-utils-growpart` all present in its repositories. It shares
  `tpl_prep_fedora` with 43 rather than getting a copy. Its partition table
  carries three entries to 43's four, with no separate `/boot`, which changes
  nothing — the build looks for the EFI system partition and never assumes a
  partition count. The checksum filename needed no work: it is derived from the
  image name, so `Fedora-Cloud-44-1.7-x86_64-CHECKSUM` resolved already.

- **Fedora 43 template.** The row already named a published image but had no
  preparation script, so the menu drew it as **Coming Soon...** and refused to
  build it. It now runs `tpl_prep_fedora`, a script of its own rather than the
  RHEL rebuilds' one: the ISO's `install.sh` recognises Debian, CentOS, RHEL,
  SLES and Ubuntu by name and refuses Fedora, and Fedora packages
  `xe-guest-utilities-latest` in its own `updates` repository where the rebuilds
  package nothing. Keeping it separate leaves the five rows already building on
  `tpl_prep_rhel` untouched. Guest tools are installed in the tiers
  `linux_util`'s installer already uses — the ISO with the documented
  `-d fedora -m 43` override, then the ISO's `xe-guest-utilities_*_all.tgz`
  unpacked by hand, then Fedora's package — each confirmed by finding
  `xe-daemon` on disk rather than by an exit status, with the service enabled
  and started afterwards because the package does not enable it. It builds with
  a 5 GiB disk rather than the 4 GiB default, which is the image's virtual size,
  and logs in as `fedora`.

  The shipped password login needs more than setting a password: the image
  declares `lock_passwd: True` for its default user, and cloud-init re-locks
  that account on every boot, so a clone would come up with the password
  already locked. The build now writes an `/etc/cloud/cloud.cfg.d` drop-in
  setting `lock_passwd: False` and `ssh_pwauth: True`, which deep-merges over
  the image's own block and leaves the username untouched. Delete that file
  once you have installed your own SSH keys.

- **CentOS Stream 9 and 10 templates.** Both rows already named a published
  image but had no preparation script, so the menu drew them as **Coming
  Soon...** and refused to build them. They now run `tpl_prep_rhel`, the same
  script the AlmaLinux rows use rather than a second copy, since it is the same
  family. Both build with a 10 GiB disk rather than the 4 GiB default, which is
  the virtual size of the images, and log in as `cloud-user`.

- **AlmaLinux 8, 9 and 10 templates.** All three rows already named a published
  image but had no preparation script, so the menu drew them and refused to
  build them. They now run `tpl_prep_rhel`, the `dnf` counterpart to
  `tpl_prep_debian`, named for the family because Rocky Linux and CentOS Stream
  will share it. Each row builds with a 10 GiB disk rather than the 4 GiB
  default, which is the virtual size of every image in this family.

### Fixed

- **The download progress bar redrew itself on every update, dragging the
  cursor across the line.** `curl --progress-bar` rewrites the whole line each
  time — carriage return, every block, the padding and the percentage — and
  leaves the cursor sitting in it, which over SSH is a cursor visibly
  scribbling back and forth rather than a bar filling up. It also draws a line
  exactly as wide as the terminal, so the cursor ends in the final column where
  terminals disagree about wrapping, and a wrapped cursor sends the next redraw
  to the wrong line.

  The image download now draws its own bar: the line is emitted between the
  terminal's save- and restore-cursor controls, so the cursor returns to where
  it started and never sits inside the bar, and it is drawn one column short of
  the terminal so it cannot wrap. Cleared with `\033[K` rather than padded
  over, the same way the menu repaints. The transfer runs in the background and
  its exit status is recovered with `wait`, so a failed download still fails the
  build.

  The upload draws the same bar. It cannot measure progress by watching a file
  grow, because the bytes are leaving rather than arriving, and curl offers no
  live machine-readable progress — `--write-out` fires only at the end, and its
  own meter is block-buffered when stderr is not a terminal. So the body is fed
  through `dd status=progress`, which counts what it has written, with curl
  reading from a fifo and an explicit `Content-Length` because a fifo has no
  length to discover. `status=progress` rather than `kill -USR1`: the signal is
  a race, and one arriving before `dd` installs its handler kills it and aborts
  the upload.

  Both transfers share one renderer rather than carrying a copy each. The
  download on the pool master and the streaming fallback keep curl's bar, since
  neither has a local file to measure, and take the width fix alone. The API
  download also no longer passes `curl -C -`, which had nothing to resume — the
  file is deleted immediately before it.

- **The AlmaLinux and CentOS Stream templates shipped a password that was
  locked on first boot.** Every image in this family declares
  `lock_passwd: True` for its default user, and cloud-init's user module
  re-locks that account on every boot, so the password the build set was
  already locked by the time a clone came up and password login failed however
  sshd was configured. The prep script now writes an `/etc/cloud/cloud.cfg.d`
  drop-in setting `lock_passwd: False` and `ssh_pwauth: True`, which
  deep-merges over the image's own block and leaves the default user's name
  untouched — confirmed on cloud-init 23.4 (AlmaLinux 8) and 25.2. Key
  authentication was never affected. Delete that file once you have installed
  your own SSH keys.

- **Fedora images would have imported unverified.** `deploy_checksum_source`
  fell through to Debian's `SHA512SUMS` for this origin, so the fetch would have
  404'd and the build would have warned and imported anyway. Fedora is the one
  origin here that does not publish a fixed filename — the sums file carries the
  release and compose, as in `Fedora-Cloud-43-1.6-x86_64-CHECKSUM` — so a
  constant cannot name it and pinning today's compose would break at the next
  respin. The filename is now derived from the image's own name. The digest
  parse needed no change: Fedora publishes the BSD tag shape the CentOS Stream
  work already added, and its PGP clearsigned envelope does not obstruct it,
  though that signature is not itself verified.

- **CentOS Stream images would have imported unverified, for two reasons.**
  `deploy_checksum_source` fell through to Debian's `SHA512SUMS` for this
  origin, so the fetch would have 404'd; and even with the right filename the
  digest would not have been found, because `cloud.centos.org` publishes the BSD
  tag shape `SHA256 (<file>) = <hash>` and the only parser read the digest from
  the first field. Either one alone gives a warning and an unverified import
  rather than an error. `deploy_checksum_source` now resolves
  `cloud.centos.org` to `CHECKSUM` with SHA-256, and
  `deploy_verify_image_checksum` tries the BSD parse when the coreutils one
  finds nothing — in that order, so existing rows keep taking the proven
  branch.

- **AlmaLinux images would have imported unverified.** `deploy_checksum_source`
  fell through to Debian's `SHA512SUMS` for unrecognised origins, so the fetch
  would have 404'd and the build would have warned and imported anyway. It now
  resolves `repo.almalinux.org` to `CHECKSUM` with SHA-256.

- **A template menu test asserted that the first catalogue row was a
  placeholder**, which stopped being true once AlmaLinux 8 became buildable. It
  now checks that the cursor lands on the first buildable row without depending
  on which distro sorts first.

## [0.7.0] - 2026-09-05

### Added

- **`--build-templates` can now reach the pool through Xen Orchestra's own API
  instead of SSH to the pool master.** Template building has always driven `xe`
  over an SSH connection to dom0, which means the pool master's root password.
  Everything it does by hand, though, XO now exposes over its API — creating
  the VM, importing the disk, building the cloud-init drive — and where this
  runs from decides which is the natural choice. Installed by `--deploy`, this
  repo lives inside the XO VM and is where `--update` is run from, so XO is on
  localhost and the operator already keeps an API token in `xo-config.cfg` for
  the pre-update running-task check; that same token now serves both. Run from
  a workstation against a pool with no XO on it yet, none of that holds and SSH
  remains the only way in, so it stays.

  `TEMPLATE_BUILD_METHOD` picks between them: `auto` (the default) uses the API
  when it is reachable and authenticated and otherwise falls back to SSH,
  saying which and why; `api` refuses to fall back; `ssh` is the previous
  behaviour exactly. The decision is made by a preflight check before anything
  is created on the pool — XO reachable, token accepted, `xo-cli` present — so
  a fallback costs nothing but a different credentials prompt. Once a build is
  under way the method is fixed: switching partway would mean asking for dom0's
  root password ten minutes into an image download with a half-built VM already
  on the pool, and that VM is cleaned up by `tpl_cleanup_failed_build` as
  before.

  Every build step has an implementation on both paths, reached through a small
  dispatch layer, so the sequence of a build — its progress messages, its
  checks, its cleanup — is written once and shared. On the API path the image
  streams from its mirror straight into XO's import endpoint without being
  staged to a file, XO builds the cloud-init drive from the document it is
  handed (so no ISO writer is needed on the machine running this), and the
  preparation payload is generated by the same function the SSH path uses, so
  the two cannot drift. A qcow2 image is converted to raw before upload, since
  XO's import endpoint takes raw and VHD only — so the API path needs
  `qemu-img` on the machine running the build, where the SSH path needs it on
  the pool master.

  Creating the VM takes one workaround that is worth knowing about, because
  nothing in the API's shape suggests it. XO builds the cloud-init drive during
  `create_vm` and refuses outright when the new VM has no disk yet — `Can't
  create cloud init config drive for VM without disks` — but the imported root
  disk cannot be supplied in that same call, since `vdis` takes a size and a
  name and *creates* blank disks, with no field naming an existing VDI. Nor can
  the drive be added afterwards: `create_vm` is the only endpoint that accepts
  `cloud_config` at all. So the VM is created holding one 8 MiB placeholder
  purely to satisfy that check, and it is destroyed before the imported disk is
  attached. Before, and not after, for a reason: XAPI gives each new VBD the
  lowest free slot, so a placeholder still occupying slot 0 pushes the root
  disk down the list, and destroying it later frees the slot without moving
  anything into it. That left the root disk at `userdevice` 2 behind the
  cloud-config drive, where the BIOS looked at slot 0, found nothing bootable
  and sat at the boot menu until the preparation boot timed out.

  A template comes out the same whichever way the pool was reached — choosing
  a different connection is not a reason for the result to differ — so the API
  path reads the VM settings out of `tpl_create_build_vm`, the SSH function
  that already defines them, rather than restating them: cores-per-socket,
  viridian off, and the std/8 MiB VGA device. It applies most of them in one
  `PATCH /vms/{id}`, with two exceptions found by comparing a finished template
  against an SSH-built one on a live pool. `viridian` is accepted in the PATCH
  body, answered 200, and then left untouched — the same request's `vga`,
  `videoram` and `coresPerSocket` all applied — so it goes through `vm.set`,
  which does set it. Boot order goes through `vm.setBootOrder`, REST having no
  route for it at all. A unit test fails if the API
  path ever grows its own copy of a value.

  The network the build VM is attached to is the management network, found
  through the management PIF exactly as the SSH path's `pif-list
  management=true` does. This previously asked XO for `networks?limit=1` and
  took whatever came back first, under a comment claiming it matched the SSH
  path — it did not. On a live pool that returned "Host internal management
  network" on one run and "Pool-wide network 3" on the next, neither of which
  has a physical interface, so the VM booted with no route anywhere and the
  preparation boot — which installs the guest tools and updates packages from
  the distribution's mirrors — hung until it timed out, with nothing pointing
  at the network as the cause. Where no management PIF is found the fallback is
  the first network that has an uplink, rather than the first network of any
  kind, and a pool with no such network is reported as an error naming why a
  build needs one.

  Matching that PIF also needed `tpl_json_field_where` to handle unquoted JSON
  scalars: `management` is a bare `true`, and the matcher only ever compared
  quoted strings, so the lookup returned nothing and fell through silently.

  `tpl_json_id_matching` accumulates each JSON object with awk instead of
  splitting the body on `}`. The split assumed a collection arrives as a single
  line, so the chunk it matched carried both the object's name and its id; XO
  pretty-prints across lines, which left the matched line holding the name
  alone and the following `sed` finding no id. It returned empty, callers read
  that as "no such object", and the cloud-init drive was therefore never
  detached from a finished template — leaving a used seed on it, so a VM cloned
  from that template would skip the operator's own cloud-config entirely.

  Two properties cannot be matched, neither of which affects how a template's
  VMs run.

  Memory's static-min stays at the base template's 128 MiB where an SSH build
  sets it to the template's RAM figure, and this does reach the VMs: XO's
  Advanced tab shows `Static: 128 MiB/2 GiB` against an SSH build's
  `2 GiB/2 GiB`. XO will not set it through either interface — `memoryMin` over
  REST, and through `vm.set` as a number, as a `2GiB` string, on a halted
  template and on a running VM, alone and beside `memoryStaticMax` — every
  attempt answers success and changes nothing. Only `xe vm-memory-limits-set`
  moves it, which needs the pool master. It is inert in practice: static-min is
  the floor XAPI may shrink a guest to under ballooning, dynamic min and max
  are both set to the full figure so ballooning never engages, and the VMs on
  the pool this was checked against run static-min values well below their
  dynamic allocation with no effect.

  `other-config:base_template_name` is left unset, where an SSH build writes
  the template's own name over the scaffolding's. Nothing in XO's API writes
  `other_config` — absent from `PATCH /vms/{id}`'s 36 properties and from
  `vm.set`'s 35 named fields. XO does not surface the field in its UI: a VM
  created from an API-built template still shows that template by name, and the
  field only steers behaviour on the PV install path, which an HVM guest never
  takes.

  One decision the API cannot make the way SSH does: the SSH path reads the
  imported disk's partition table for an EFI system partition and publishes the
  template as UEFI or BIOS accordingly, which is the right way round since that
  is a property of the image rather than of the distribution. No XO endpoint
  gives block access to a VDI, so the API path takes an optional eighth
  catalogue field instead, defaulting to `uefi` — correct for every current
  entry, since they all ship an ESP alongside a BIOS boot partition. The SSH
  path is unchanged and still reads the disk.

  The API path still needs `xo-cli` for two steps, and the preflight offers to
  install it. Verified against a live instance running REST API 0.39.0 by
  reading its own OpenAPI document: of 224 paths, none seals a VM into a
  template (`/vm-templates` is read, delete and tags only, and `PATCH /vms/{id}`
  takes 34 properties with no `is_template` among them) and none inserts the
  guest-tools ISO. Both exist in XO's JSON-RPC API, which `xo-cli` speaks, as
  `vm.convertToTemplate` and `vm.insertCd`. Vates is actively growing the REST
  API — `POST /pools/{id}/actions/create_vm`, which this path depends on, is
  itself recent — so both are expected there eventually, at which point the
  `xo-cli` dependency can go.

- **`XO_API_TOKEN` and `XO_URL` config keys.** `XO_API_TOKEN` is the token for
  XO's API, now used by both the pre-update running-task check and the template
  builder. It replaces `XO_TASK_CHECK_TOKEN` in name only: that key was named
  when the task check was its only consumer, and it is still read whenever
  `XO_API_TOKEN` is unset, so a configuration written before this release keeps
  working with no edit at all. `XO_URL` names the XO instance the API path
  talks to and can be left unset when running on the XO VM itself, where
  localhost and the configured `HTTPS_PORT` are correct.

### Fixed

- **The API preflight now honours `PUBLIC_URL`, and says what it actually
  tried.** Two problems in one message. It only ever reported the *last* base
  URL attempted, so an XO serving HTTPS reported as "could not reach XO at
  http://localhost:80" -- naming a port nobody had configured and hiding that
  the HTTPS attempt had failed first. And it ignored `PUBLIC_URL`, which
  already records where an instance is reachable (it is what becomes
  `publicUrl` in `config.toml`), so an operator who had set it was still asked
  for the same answer again under `XO_URL`. `PUBLIC_URL` is now the fallback
  when `XO_URL` is unset, and an unreachable-XO message lists every base tried.


- **Duplicate implementations across the script collapsed into one each.** An
  audit of all 10,769 lines found seven operations written more than once, five
  introduced by the template-builder work and two older. Each is now a single
  function that both callers use, with a comment saying why it must stay shared:

  - The cloud-init preparation payload and the throwaway build SSH key existed
    as two byte-identical copies, one per build path — and a comment above one
    of them claimed they were shared when they were not. The next edit to
    either would have changed one path's templates and not the other's. Now
    `tpl_cloud_config` and `tpl_build_ssh_key`.
  - The wait-for-preparation loop was two loops. The second silently omitted
    the guest-agent observation and backed off on a different schedule, so the
    same wait behaved differently depending on how it had connected. Now one
    loop, with the path-specific reads in `tpl_power_state` and
    `tpl_agent_version`.
  - Extracting an object id from a REST collection was written four times, one
    of them a helper written for exactly that and then not used by the other
    three. Now `tpl_json_id_matching`.
  - Talking to XO's REST API was four separate `curl` invocations with four
    ideas of the URL, the auth header and the timeout. Now one
    `tpl_api_request`, modelled on the long-standing running-task check, plus
    the streaming image import, which cannot share a timeout or buffer its
    body and says so.
  - `deploy_vdi_ref` hand-rolled an XML-RPC envelope instead of calling
    `deploy_xapi_call`, which builds and sends exactly the same thing — and
    the hand-rolled copy was missing the shared helper's `--max-time`.
  - The `import_raw_vdi` URL was assembled at three call sites and the
    `export_raw_vdi` URL at two. Now `deploy_import_url` and
    `deploy_export_url`, so the task id is appended by construction rather
    than by each caller remembering to.

  The one remaining pair — `deploy_xapi_login` and `deploy_xapi_logout` — is
  deliberate and now documented: the login carries the host password through
  stdin under suppressed tracing, and has no session to pass because it is the
  call that creates one.

- **`DEPLOY_SR_UUID` and `DEPLOY_NETWORK_UUID` were never declared.** Every
  other piece of deploy state is declared empty at the top of the script;
  these two were only ever assigned by the functions that resolve them, so
  `tpl_api_vm_create_body` -- which reads both while assembling the create_vm
  request -- died under `set -u` with "unbound variable" whenever it ran
  before a resolve. Caught by the unit tests, which exercise the body
  directly. Both are now declared with the rest, and a test asserts the
  resolved values actually reach the body, so the empty default cannot quietly
  stand in for a resolve that never happened.

- **The build key path was spelled at three call sites.** `tpl_build_ssh_key`
  is captured with `$( )`, so it cannot export the path -- but every caller
  needs it too, in order to read the key back. The response had been to repeat
  `"${DEPLOY_WORKDIR}/tpl_key"` at each site, including one inside the
  function body that a comment described as being outside it and that the
  subshell made dead. Now `tpl_ssh_key_path`, with a test that fails if any
  caller respells it.

- **CI could not generate an SSH key.** The unit job installed `bats`,
  `genisoimage` and `python3`, but the three tests covering the per-template
  build key need `ssh-keygen`, which is not in the base image. It is present
  on GitHub's runner, so this surfaced only when the suite was run in a clean
  container. `openssh-client` is now installed alongside the rest, and those
  tests skip rather than fail where it is absent.

- **A build key path lost to a subshell.** `tpl_build_ssh_key` is captured with
  `$( )`, so the `TPL_SSH_KEY` it assigned never left the subshell and callers
  were left pointing at nothing. Caught by an existing test during the
  refactor; the path is now assigned in the caller.


- **`--build-templates` now reads `xo-config.cfg`.** Neither the flag nor the
  menu item called `load_config`, which was correct while the SSH path was the
  only one: it prompts for the pool address and credentials and reads nothing
  locally. The new build-method keys broke that assumption without the call
  being added, so `TEMPLATE_BUILD_METHOD`, `XO_URL` and the API token were
  never read — a correctly configured token reported as "no XO_API_TOKEN (or
  XO_TASK_CHECK_TOKEN) in xo-config.cfg" and every run silently took the SSH
  path. Both entry points are separate call sites and both were affected.

### Changed

- **The upgrade notice in the README said schema v2 when the schema is v4, and
  never said the script writes to `xo-config.cfg`.** The notice had not been
  touched since the v2 migration, so it described two `config.toml` bugs as
  though they were this release's news and listed keys two schema versions out
  of date. Worse, it called the migration "automatic and non-destructive" and
  left it there — which reads as reassurance, not as notice that the file gets
  edited. An operator running `--build-templates` to test a build had no way to
  know from the docs that their config would be appended to, and found the new
  lines afterwards.

  The notice now leads with the fact that the script edits the file by itself:
  what triggers it (any command that reads the config, `--build-templates`
  included, which is new in this release), that it asks nothing, takes no
  backup and has no skip flag, and that it is one write per upgrade rather than
  every run. A table maps each schema version to the keys it appends. The
  `config.toml` guidance is kept but scoped to files older than v2, where it
  actually applies.

  `docs/configuration.md` — where the README sends people for every config
  option — gains the same migration note, the three v4 keys in its settings
  table, and a section on `TEMPLATE_BUILD_METHOD`. All three were missing, so
  the page did not document the keys this release adds.

- **A template's `static-min` is now 1 GiB rather than the template's whole RAM
  figure.** `vm-memory-limits-set` was given the same value for all four
  limits, which made the floor XAPI may shrink a guest to equal to its
  allocation and left no headroom below it. `static-min` is not the memory a VM
  gets — that is `dynamic-min`/`dynamic-max`, both still the full figure — so
  pinning it that high served no purpose. 1 GiB matches the VMs already running
  on the pool this was checked against, which carry a 1 GiB floor beneath a
  much larger allocation. `TPL_STATIC_MIN_GB` holds the value, and a floor
  configured above the RAM figure is clamped rather than sent, since XAPI
  requires `static-max >= dynamic-max >= dynamic-min >= static-min`.

  This applies to the SSH build path, which is the only one that can set it:
  XO's API accepts `memoryMin` and discards it, so an API-built template keeps
  the base template's 128 MiB. Either way it is adjustable at or after VM
  creation.

- **Config schema version 4.** Existing configuration files gain
  `TEMPLATE_BUILD_METHOD`, `XO_URL` and `XO_API_TOKEN` on the next run, written
  commented-out with their explanations, so the file documents the new options
  without any behaviour changing on the strength of a migration. Keys already
  present are left alone, and an existing `XO_TASK_CHECK_TOKEN` is never
  rewritten or removed.

## [0.6.1] - 2026-09-05

### Fixed

- **The unit test job no longer fails on a missing ISO writer.** Three tests
  that build a real cloud-init drive — the two covering per-template key and
  account isolation, and the one building a drive twice in a row — failed in CI
  with "could not build the cloud-init drive". The cause was not in the script:
  `tpl_build_prep_drive` uses `genisoimage`, falling back to `xorriso`, and the
  unit job installs neither. Every integration image installs one of the two,
  which is why only the unit job was affected, and the three neighbouring tests
  that inspect the function's text rather than running it kept passing — so the
  failure looked like a regression in code that had just been changed. The unit
  job now installs `genisoimage` alongside `bats`.

- **A multi-template build no longer stalls on the second template.** This is
  the cause of a build that printed "Building: Debian 13 (Trixie) Cloud-init"
  and then sat with no further output, no CPU and no network activity on the
  pool. `tpl_build_prep_drive` generated its throwaway SSH key at a fixed path
  in the working directory, and that directory is shared by every template in a
  run — so on the second build the key was already there. `ssh-keygen` will not
  write over an existing key: it asks "Overwrite (y/n)?" and waits. Because the
  command was run with `>/dev/null 2>&1`, the question was invisible, so the
  build appeared to hang for no reason with the prompt swallowed. (With stdin
  closed rather than a terminal it exits 1 instead, and the build silently
  carried on and baked the *previous* template's key and preparation script
  into this template's config drive — which for an Ubuntu template built after
  a Debian one meant shipping Debian's user and `apt` script.) Neither failure
  was noticed, because the exit status was never tested.

  The key is now removed before it is regenerated, and both the key generation
  and the ISO build have their results checked — as does the call to
  `tpl_build_prep_drive` itself, which previously ignored its return value
  entirely. A build that cannot produce its preparation drive now stops and
  says so, rather than booting a VM with no instructions in it and waiting out
  the full fifteen-minute timeout to report a cause that is not the real one.

- **A multi-template build no longer looks like it has hung between
  templates.** Four steps in each build ran with no output at all: the
  "does this template already exist" check (`xe template-list`, a round trip to
  the pool master that can take tens of seconds on a busy pool), building the
  cloud-init preparation drive, confirming the guest agent installed, and
  sealing the finished template. The first template hid this, because the
  connection banner and the storage and network lines print immediately before
  it — but on the second and later templates of a multi-template run the gap
  falls directly after "Building: ...", so the screen sits unchanged with no
  indication anything is happening. That is the same failure `--progress-bar`
  already exists to prevent on the image download, and it is worse than
  cosmetic: an operator who cannot tell a working build from a stuck one kills
  it, and killing one halfway leaves a build VM and a multi-gigabyte disk to
  clean up by hand. Each of those steps now announces itself before it runs, so
  every template in a run prints the same progression as the first. Guarded by
  a test that walks the build function and asserts each slow call is preceded
  by output, and by one asserting the messages live in the per-template
  function rather than the one-time setup around it — where they would appear
  only before the first build.

- **Nothing is installed onto dom0 or the operator's workstation to work around
  a missing convenience.** Two places did, and both were wrong in the same way.

  The template build offered to install `qemu-img` on the pool master with
  `yum install --enablerepo=base`. That command should never have been written:
  XCP-ng's documentation makes "never enable additional repositories" rule 1 of
  its additional-packages guidance, because the update process assumes only
  XCP-ng repositories are enabled, and CentOS and EPEL carry higher version
  numbers than XCP-ng's own packages — so yum will overwrite core dom0 packages
  and break the host. The remedy was more dangerous than the problem. It was
  also unnecessary: dom0 runs QEMU to emulate device models for HVM guests, so
  `qemu-img` is part of the base system, and it is not in XCP-ng's supported
  extras list (`reports.xcp-ng.org/8.3/extra_installable.txt`) because it does
  not need to be. A missing `qemu-img` now stops the build with an explanation
  pointing at the host, noting that raw-image templates still build fine, and
  explicitly warning against installing it from CentOS or EPEL.

  Separately, `--deploy` installed `sshpass` — in one path after asking, in
  another with no prompt at all — purely to avoid typing the pool master
  password a second time. It saves one prompt and changes nothing else, so its
  absence is now reported rather than fixed, and the connection is made with
  plain `ssh`, which asks for the password itself. That branch deliberately
  keeps stderr, since redirecting it would hide the prompt and read as a hang.

  Guarded by tests that assert no `--enablerepo` appears anywhere in the script
  and that `sshpass` is never installed, so neither can come back unnoticed.

- **The image conversion no longer understates the expanded disk size.** The
  progress line divided the virtual size straight to GiB in integer
  arithmetic, so Ubuntu 24.04's 3,758,096,384-byte disk was reported as
  "3 GiB expanded" rather than 3.5 GiB. Nothing downstream reads the figure —
  the space check works in MiB and was unaffected — but it is the number
  someone reads back when a build runs out of room mid-conversion, and
  rounding it down is the wrong direction for that.

  Now reported to one decimal place, rounded rather than truncated. The first
  fix kept the truncation one digit further along, which had the same fault in
  miniature: Ubuntu 22.04 is 2.199 GiB and printed as "2.1" while `qemu-img`
  and every other tool says 2.2. Rounding is applied to tenths before the value
  is split into its whole and decimal parts, so a carry works — 2.99 GiB prints
  as "3.0" rather than the "2.10" that rounding each part separately would
  give. Both were caught in real builds on a live pool that otherwise completed
  end to end.

- **A template test no longer fails on Ubuntu 22.04's older bats.** "the debian
  prep script is valid shell" wrote its scratch file to `$BATS_TEST_TMPDIR`, a
  variable introduced in Bats 1.4. Ubuntu 22.04 ships Bats 1.2.1, where it is
  simply unset — and because the suite runs under `set -u` that is a fatal
  "unbound variable" rather than an empty path, so the test failed outright on
  that image while passing on every other one, which carries Bats 1.8 or newer.
  It had never worked there: the test and the Ubuntu 22.04 image arrived in the
  same commit, and the failure stayed hidden only because the image was missing
  the tools that let the suite get that far. `tests/unit/test_vm_templates.bats`
  now creates its own scratch directory with `mktemp -d` in `setup()` and
  removes it in `teardown()` — the pattern the other three unit test files
  already use, and one that behaves identically on every bats version.
  Verified across the full range in the integration images: Bats 1.2.1
  (Ubuntu 22.04), 1.8.0 (AlmaLinux 9), 1.11.1 (Debian 13) and 1.13.0
  (Fedora, Ubuntu 26.04) all run 230 of 230 with no failures and nothing
  skipped.

- **The integration test images now install the tools the unit suite needs, so
  it actually runs inside them instead of skipping most of itself.** All ten
  `tests/integration/Dockerfile.*` images installed `bats` but not `openssl`,
  `genisoimage` or `ssh-keygen`. The visible symptom was two failing
  password-validation tests: `deploy_hash_password` needs `openssl passwd -6`
  (or `mkpasswd`) to hash the admin password on the machine running `--deploy`,
  so without it the function bailed early with "hashing one needs openssl or
  mkpasswd" rather than reaching the missing-password and minimum-length errors
  the tests assert on.

  The larger problem was invisible. The deploy tests guard themselves with
  `command -v ssh-keygen || skip` and an equivalent check for an ISO writer, so
  in these images **22 of them skipped and reported green without running** —
  including the tests covering config-drive generation, password hashing and
  SSH key handling. A skip is not a pass, and an image that skips two dozen
  tests is not the test environment it claims to be.

  All ten images now install `openssl`, an ISO writer, an SSH client and
  PyYAML (`genisoimage`, `openssh-client` and `python3-yaml` on Debian and
  Ubuntu; `xorriso`, which provides a `genisoimage` binary on EL9,
  `openssh-clients` and `python3-pyyaml` on the RPM images). PyYAML backs a
  test that parses the generated cloud-init user-data, which had been skipping
  everywhere. The four RPM images additionally needed `diffutils`: unlike the
  Debian base images they ship no `diff`, which two config-comparison tests
  call directly, and those failed with status 127 once they stopped being
  skipped. Verified by rebuilding and running the full unit suite inside the
  images: AlmaLinux 9 goes from 2 failures and 22 skips to **230 of 230
  passing with nothing skipped**. This did not break CI, which runs the unit
  suite on the Ubuntu runner rather than in these images.

### Changed

- **The README's interactive menu no longer needs a horizontal scrollbar.**
  The block was drawn at the terminal's own 129 characters, which is just past
  what GitHub's README column can show. A repository cannot widen that column —
  `style` attributes, `<style>` blocks and even `class` names are stripped from
  rendered markdown, so the overflow could only be fixed in the block itself.
  Primer sets `.container-lg` to `max-width:1012px`, and a `markdown-body pre`
  takes 16px of padding each side at 85% of the 16px body font, which leaves
  room for about 120 monospace characters. The block is now 118: the banner and
  rules are redrawn to match, and the gap between the two menu columns is
  closed from seventeen spaces to two. All eleven entries keep their full text
  apart from two that could not fit at any gutter — "wipe & reinstall maintain
  settings" reads "wipe & reinstall, keep settings", and "creates the VM for
  you" reads "creates the VM". This is the README's depiction only — no menu
  code changed, and the script still prints the full text.

- **The README now shows the VM Template Library screen.** The
  `--build-templates` section described the catalogue in prose — which
  distributions are buildable, which are marked "Coming Soon..." — but nothing
  showed what the operator actually sees when the option is chosen, so the
  shape of the screen, the tick boxes and the per-template login had to be
  inferred from the paragraph. It is now drawn as a fenced ASCII block matching
  the one already used for the main menu, rather than as a screenshot: the same
  content renders identically in either GitHub theme, stays searchable, and is
  a one-line edit when a distribution moves out of "Coming Soon..." instead of
  a re-shot binary. The note about a template already present on the pool is
  called out beneath it, since that line only appears on a re-run and would
  otherwise never be visible in the documented screen.

- **The template menu's arrow keys now skip the "Coming Soon..." entries.** The
  cursor already opened on the first buildable row, but moving from there
  stepped through every placeholder in between — and with twelve of the
  fifteen catalogue entries currently unbuildable, reaching Ubuntu 24.04 from
  Debian 13 meant six presses through rows where SPACE does nothing. Navigation
  now moves between the entries that can actually be selected, wrapping in both
  directions, so the three buildable templates are three presses apart. The
  skip is bounded by the row count rather than by finding a match, so a
  catalogue of nothing but placeholders returns the cursor unmoved instead of
  spinning forever. The placeholder rows also no longer carry a cursor-pointer
  branch, which had become unreachable.

- **`--deploy` now boots the appliance under UEFI instead of BIOS.** The
  deployed VM had been coming up as a BIOS guest for no better reason than
  nothing ever setting the parameter: XAPI reads an absent
  `HVM-boot-params:firmware` as BIOS, and `deploy_create_vm` set the boot
  *policy* — `HVM-boot-policy='BIOS order'`, which is the string every HVM
  guest requires regardless of firmware and is not the firmware selector — and
  then never touched the firmware itself. The template builder had been getting
  this right since it was written, so a VM deployed by `--deploy` and a VM
  cloned from a template built by `--build-templates` came out of the same
  script with different firmware. The deploy path now makes the same decision
  the same way, by calling `tpl_disk_supports_uefi` on the disk it just
  imported: UEFI when the image carries an EFI system partition, BIOS when it
  does not. It is probed rather than hardcoded because `XO_DEPLOY_IMAGE_URL`
  can point the deploy at any raw image, and UEFI firmware with no bootloader
  to load does not fall back to BIOS — it fails to boot outright. The step sits
  between the image import and `vm-start`, which is the only window that works:
  an empty VDI has no partition table to read, and firmware cannot change under
  a running domain. The stock Debian cloud images the deploy defaults to carry
  both an ESP and a BIOS boot partition, so they take the UEFI branch and an
  operator who wants BIOS can still select it. `tpl_attach_tools_iso` grew a VM
  uuid parameter so both paths can share it rather than keeping two copies;
  its behaviour for the template builder is unchanged.

### Added

- **Ubuntu 22.04 LTS (Jammy) and 26.04 LTS (Resolute) are now buildable too.**
  They were held back as placeholders only until the Ubuntu code path was proven
  on a real pool, which 24.04 has now done — build, qcow2 conversion, boot under
  both firmware modes, console, and a guest agent reporting an IP in XO. Both
  new entries share that path and the same `apt` preparation script, so this is
  a catalogue change rather than new code.

  Each image was verified rather than assumed to match 24.04: the published
  SHA256 checksum confirmed against the downloaded file, qcow2 confirmed from
  the magic bytes rather than the `.img` name, a GPT carrying both an EFI system
  partition and a BIOS boot partition (so the firmware probe publishes UEFI and
  BIOS still works), and a `-generic` kernel rather than a `-cloud` one — the
  latter being the trap that renders a UEFI console as scrambled colour.
  22.04 carries `vmlinuz-5.15.0-190-generic` and 26.04 `vmlinuz-7.0.0-30-generic`.

  That check earned its keep on the disk size: 22.04's image expands to only
  2.2 GiB, so it keeps the 4 GiB default, while 26.04 expands to the same
  3.5 GiB as 24.04 and declares 6 GiB. Copying 24.04's figure across the family
  would have inflated every VM cloned from a 22.04 template for no reason —
  which is exactly what the per-row disk field exists to avoid.

  Ubuntu 22.04's free security maintenance ends on 2027-04-30 and its catalogue
  entry is still scheduled for removal on 2027-06-01; it is buildable until
  then.

- **`--build-templates` can now build an Ubuntu 24.04 LTS (Noble) template, and
  can import cloud images that are not raw.** Ubuntu had been listed in the menu
  as **Coming Soon...** since the template library landed, blocked on three
  things. Two of them were never Ubuntu-specific and are now solved for every
  image:

  **The image format.** Debian publishes `raw`; almost everyone else publishes
  qcow2. The build imports straight into a VDI over XAPI's `/import_raw_vdi`,
  which takes raw bytes and nothing else — so a qcow2 sent to it is accepted
  without complaint and written to the disk as a qcow2 *file*, producing a
  template whose VMs simply do not boot with nothing reporting an error.
  `deploy_import_vdi_staged` now converts a non-raw image to raw with
  `qemu-img` on the pool master, after the checksum has been verified and
  before the import. This is decided by `deploy_needs_conversion`, which treats
  anything that is not `.raw` as needing conversion — deliberately including
  `.img`, because Ubuntu's cloud images carry that extension and are qcow2
  (verified from their magic bytes, `QFI\xfb`, not inferred from the name). An
  unknown extension converts rather than assuming raw: `qemu-img` detects the
  real format itself, so converting an already-raw image costs a copy, while
  guessing wrong costs a template that does not boot.

  Two consequences follow from that and are handled explicitly. A non-raw image
  **cannot use the streaming fallback** — there is nothing to convert in a pipe
  — so `deploy_import_vdi_from_url` now refuses to stream one and says why,
  rather than importing bytes that will not boot when `/var/tmp` is short. And
  the free-space check now budgets for the *expanded* disk rather than the
  download: a qcow2 is compressed and sparse, so Ubuntu 24.04 is 596 MiB on the
  wire and 3.5 GiB once converted, and budgeting only for what arrives would
  pass the check and then fill `/var/tmp` mid-conversion.

  **The checksum format.** Verification had `SHA512SUMS` hardcoded, which is
  Debian's. The file and the algorithm are now chosen from the image's own URL
  by `deploy_checksum_source`, and the digest length follows from it — 64 hex
  characters for SHA-256, 128 for SHA-512 — so Ubuntu's `SHA256SUMS` is read
  and checked with `sha256sum` while Debian's behaviour is unchanged. Both are
  in coreutils' `<hash>  <file>` shape, so one parse serves both; Ubuntu marks
  every entry with the binary-mode `*`, which the existing parse already
  handled. An unrecognised origin still falls back to `SHA512SUMS`, so it
  attempts verification and warns rather than silently skipping it. A pinned
  `XO_DEPLOY_IMAGE_SHA512` stays SHA-512 whatever the origin publishes, since
  the variable names its own algorithm. The RHEL family and Fedora publish
  `SHA256 (file) = hash`, a different parse that is still unhandled and is part
  of why those entries remain placeholders.

  **The third, guest preparation, turned out not to be a blocker for Ubuntu.**
  The `apt`-based script is shared unchanged — confirmed rather than assumed:
  Ubuntu packages `xe-guest-utilities` (which Debian 13 does not), so the guest
  tools install from the ISO with a working `apt` fallback behind it. The RHEL
  family and Fedora still need a `dnf` equivalent, which is now the main thing
  standing between them and a working entry.

  Two supporting changes came with this. The catalogue gained a **seventh
  field, an optional per-row disk size**: the VDI has to clear the image's
  *virtual* size, and Ubuntu's 3.5 GiB leaves almost no margin against the
  4 GiB default. Raising that default for everyone was the wrong fix, because a
  clone starts at its template's size, so it would have inflated every VM built
  from every template; Ubuntu declares 6 GiB in its own row instead and the
  Debian rows are untouched. And **`qemu-img` is checked for on the pool master
  before anything is downloaded**, offering to install it from XCP-ng's base
  repository (`yum install --enablerepo=base -y qemu-img`) — dom0 is minimal
  and does not always carry it, and discovering that after a multi-gigabyte
  download would report as a conversion failure rather than a missing tool.

  Ubuntu 22.04 and 26.04 stay listed as **Coming Soon...** deliberately: they
  share this code path entirely, and are held back only until 24.04 is proven
  on a real pool. Verified against the live upstream images while building
  this: all three publish qcow2 under `.img`, Ubuntu 24.04's published
  `SHA256SUMS` digest matches the downloaded image, it converts to a 3.5 GiB
  raw disk carrying a GPT with both an EFI system partition and a BIOS boot
  partition (so the existing firmware probe publishes it as UEFI and BIOS still
  works), and it ships `vmlinuz-6.8.0-138-generic` — a full kernel, not a
  trimmed cloud one, so it avoids the scrambled-console trap that makes the
  `genericcloud` images unusable under UEFI. The unit suite covers the new
  behaviour with 23 further tests, 254 passing in total.

- **`--deploy` now installs the XCP-ng guest tools into the appliance.** A
  deployed VM had no guest agent at all, so the Xen Orchestra it was itself
  hosting could not report its IP address, memory or disk usage, and could not
  shut it down cleanly — the VM ran perfectly while appearing half-blank in the
  very interface it served. The pool's `guest-tools.iso` is now attached to a
  CD drive on device 3 (free in both paths, which use 0 for the root disk and 1
  for the config drive) and installed on the first boot by a
  `/usr/local/sbin/xo-install-guest-tools.sh` script written through cloud-init
  `write_files`. It comes from the ISO rather than `apt` for the reason the
  template builder already documents: Debian 13 — the deploy default — ships no
  `xe-guest-utilities` package, and a failed package install does not stop
  cloud-init, so an apt-only path yields a VM that looks fine and never reports
  an IP. The `apt` route is kept as a fallback for releases that do package the
  agent. Unlike the template builder, a pool with no tools ISO is a warning
  rather than a fatal error: a template without an agent is a defect stamped
  into every clone, whereas the appliance still installs and serves XO, and
  aborting a deploy after the 3 GB image download would cost far more than the
  missing telemetry. The in-guest script tolerates the disc being absent
  entirely — the config drive is built before the VM exists, so it cannot know
  whether there was an ISO to attach — and retries the drive for thirty seconds
  before giving up, since it may not be ready the moment cloud-init reaches it.
  Once the install finishes, the ISO is ejected alongside the config drive so
  clones do not inherit a mounted tools disc; the VDI itself is left alone,
  because it is the pool's shared copy and destroying it would break guest
  tools installs pool-wide. Verified on a Debian 13 container: the generated
  user-data passes `cloud-init schema` as valid, and the extracted guest script
  passes both `bash -n` and `shellcheck`. Eleven unit tests cover the two
  changes, including the ordering constraint on the firmware probe and the
  eject-never-destroy rule for the shared ISO.

## [0.6.0] - 2026-09-04

### Added

- **Ubuntu 22.04 and 26.04 LTS join the CI integration matrix.** Ubuntu was
  represented by 24.04 alone, so the two releases at either end of the
  supported range — the one being deprecated and the newest one — were claimed
  as supported without anything checking they still ran. Both now build and run
  the integration smoke tests on every push, from
  `tests/integration/Dockerfile.ubuntu2204` and `Dockerfile.ubuntu2604`, each
  differing from the existing 24.04 file only in its `FROM` line. The 22.04
  entry carries a comment and a matrix label naming its 2027-06-01 removal
  date, the same way Debian 11's does, so the entry and its Dockerfile are
  deleted together when that date arrives. Verified locally before landing:
  both images build, all four smoke tests pass on each, and the end-of-life
  gate was exercised against a real Ubuntu 22.04 container — warning and
  continuing today, refusing with the correct upgrade advice past the cutoff —
  with 24.04 and 26.04 silent. This takes the tested-distribution count from
  eight to ten, and the README badge with it.

- **The template menu now lists the planned distributions as "Coming Soon...",
  instead of showing only what is buildable today.** `--build-templates`
  offered Debian and nothing else, so the question it could not answer was
  whether a given distribution was ever going to appear — and the only way to
  find out was to read the catalogue in the source. Thirteen planned entries
  are now listed alongside the two real ones: AlmaLinux 8/9/10, CentOS Stream
  9/10, Fedora 43/44, Rocky Linux 8/9/10, and Ubuntu 22.04/24.04/26.04 LTS.
  Every one of those URLs was checked against its origin and returns a live
  image with a published checksum beside it, so each placeholder names
  something real that is waiting on code rather than on an upstream release.
  Ubuntu is the LTS line only, since an interim release's nine-month lifespan
  would expire before VMs cloned from such a template were retired.
  A placeholder is marked in `TPL_CATALOG` by a prep function of `-` — the one
  field a buildable row cannot do without — and `tpl_is_placeholder()` is the
  single place that is decided. Such a row draws with no tick box and cannot be
  selected, and `tpl_build_one()` refuses one outright as a second line of
  defence, so a selection arriving from anywhere other than the menu still
  cannot start a download the rest of the build could not use. The menu's
  cursor now opens on the first *buildable* row rather than the first row,
  because the catalogue sorts alphabetically and AlmaLinux would otherwise take
  the cursor on a line where the space bar does nothing.
  What stands between these and real entries is three things shared across all
  of them, now written down in the catalogue comment and in
  `docs/templates.md`: every non-Debian origin publishes qcow2 rather than raw,
  and the disk import writes the file into the VDI verbatim; the checksum
  reader understands only Debian's `SHA512SUMS` layout, where Ubuntu uses
  `SHA256SUMS` and the RHEL family and Fedora use `SHA256 (file) = hash`; and
  the preparation script is `apt`-only, so the RHEL family and Fedora each need
  a `dnf` equivalent.

- **A Debian 12 (Bookworm) VM template, built by exactly the same path as the
  Debian 13 one.** `--build-templates` previously offered a single entry, so a
  pool that wanted a Bookworm guest — to match an existing fleet, or because an
  application is not yet validated on Trixie — had no route to one short of
  building the VM by hand. The template catalogue was already written as a table
  of one row per distribution, with every consumer looping over it rather than
  naming a row, so this is a one-line addition to `TPL_CATALOG` and no change at
  all to the build: the same `tpl_prep_debian` prep script, the same guest-tools
  install from `guest-tools.iso`, the same identity scrub, the same sealing, and
  the same firmware decision read from the imported disk rather than declared in
  the table. The image is `debian-12-generic-amd64.raw` from `cloud.debian.org`
  — the `generic` variant, not `genericcloud`, for the same reason Debian 13
  uses it: the cloud kernel omits the framebuffer drivers a graphical console
  needs and produces a VM that works perfectly while rendering as scrambled
  colour in XO. Checksums stay unpinned, as `tpl_verify_checksum` fetches the
  `SHA512SUMS` published beside whichever image the row names. The multi-select
  template menu sizes itself from the catalogue, so both entries appear with no
  menu change, and either or both can be built in one run.

- **VMs created by the "Deploy Xen Orchestra VM" menu option are now stamped
  with their provenance, so a deployed appliance can be identified as this
  script's work after the fact.** Nothing on a deployed VM previously recorded
  where it came from. `deploy_create_vm` set only the operator's own choices
  (vCPU count, memory, disk size) and three platform corrections to the "Other
  install media" scaffolding — `viridian=false`, `vga=std`, `videoram=8` — and
  left `name-description` as whatever XAPI writes for `xe vm-install`, which is
  the generic "Installed via xe CLI". Those corrections do distinguish a
  deployed appliance from an untouched stock-template VM, but only
  circumstantially: they are ordinary parameters, and anyone setting the same
  three by hand produces a byte-identical record. Asked to confirm that a
  running appliance had come from the deploy path, the honest answer off the
  XAPI record was "consistent with, but not provable" — and the template
  builder, which does stamp its output via `other-config:base_template_name`,
  made the omission on the deploy side the inconsistent half. The deploy path
  now writes three `other-config` keys — `xo_deployed_by`, holding the script
  name; `xo_deploy_version`, the `git describe` revision resolved the same way
  `show_version` resolves it, falling back to `unknown` outside a checkout; and
  `xo_deploy_date`, a UTC ISO-8601 timestamp — plus a real `name-description`
  identifying the VM as a Xen Orchestra appliance deployed by this script. The
  keys are deliberately distinct from the template builder's
  `base_template_name` so the two paths are never conflated, and every write is
  `|| true` so a XAPI that rejects one cannot fail a deployment that has already
  imported its disks. The VM is also tagged `xo-deployed`, which is the only
  part of the stamp Xen Orchestra puts on screen: tags render as chips on the VM
  and are filterable in the VM list, whereas `other-config` is returned by the
  API but has no view anywhere in XO, so on its own it would have been invisible
  to anyone not querying XAPI directly. The tag is written with `vm-param-add`
  rather than `vm-param-set` because `tags` is a set and `param-set` would
  discard any tags the operator had already applied. Existing appliances are
  unaffected; the stamp applies to VMs deployed from this version onward.

### Changed

- **The deployment-key warning in the post-deploy summary is now boxed and
  colour-highlighted.** It was one bullet in a run of similar-looking advisory
  items, and it is the only one that is not advisory: the others are settings to
  tighten at leisure, while this one reports a live unencrypted credential that
  opens a root-capable session on an appliance holding the pool's root password.
  It now carries a red border and an "ACTION REQUIRED — DEPLOYMENT KEY STILL
  LIVE" header, and the `sed` command that fixes it is set off on its own
  highlighted line rather than buried at the end of a paragraph.

- **The README's clone badge now reports unique cloners (57) rather than the raw
  clone count.** The raw count for the same 14-day window was 433 against only
  57 unique cloners, and the view figures show the same shape — 434 views from 20
  unique visitors, 148 of them referred from github.com by a single visitor, with
  individual repository pages each drawing 20-38 views from one visitor. Totals
  on that traffic graph are dominated by automated and repeat clients, so the
  unique figure is the one that means anything to a reader. The badge remains
  static text baked into its shields.io URL — GitHub does not expose clone
  traffic to shields.io, and the window is rolling rather than cumulative, so the
  number has to be edited by hand and goes stale on its own.

### Deprecated

- **Ubuntu 22.04 LTS (Jammy) support is deprecated and will be removed on
  2027-06-01.** Free security maintenance for 22.04 ends on 2027-04-30; past
  that date updates require a paid Ubuntu Pro subscription, and this installer
  should not imply a security posture that most operators running a stock
  22.04 do not actually have. Canonical's own `meta-release` marks 22.04
  supported until 2032, but that figure counts ESM, which is why the date here
  is taken from the end of free support rather than from that flag. The staging
  matches Debian 11's: until 2027-06-01 a run on 22.04 warns and proceeds
  exactly as before, and from that date it refuses and exits 1, pointing at
  24.04 or 26.04, with `--allow-eol-distro` still available for operators who
  accept an untested configuration. **Ubuntu 24.04 and 26.04 are unaffected**,
  verified silent past the cutoff. The template catalogue's `ubuntu2204` row
  carries the same date, so the planned template and the install target retire
  together.

- **The end-of-life gate is now a table rather than one distribution's special
  case.** `check_eol_distro()` was written around Debian 11 specifically —
  hardcoded version test, hardcoded messages, three `XO_DEBIAN11_*` constants —
  so adding a second deprecation would have meant either a duplicated function
  body or a second function that could drift from the first. The dates, display
  names and upgrade advice now live in an `XO_EOL_DISTROS` array, one row per
  release, and the function loops over it; the message wording, the override
  behaviour and the `YYYYMMDD` comparison against the local clock are all
  unchanged. Debian 11's behaviour was re-verified at both sides of its own
  cutoff and is identical. The gate now has test coverage it previously had
  none of — 15 tests across the table's shape, both boundary dates for each
  entry, the override, major-version matching against point releases such as
  `22.04.5`, near-miss versions that must not match, and the wrong-clock
  fallback that degrades to a warning rather than locking an operator out.

- **Debian 11 (Bullseye) support is deprecated and will be removed on
  2026-10-01.** Debian 11 left Debian LTS on 2026-08-31 and receives no further
  security updates, so the platform no longer meets the bar this installer
  claims for a supported OS — and Xen Orchestra's own build dependencies are
  increasingly unlikely to resolve there regardless of what this script does.
  The removal is staged rather than immediate so nobody running Bullseye today
  finds their install broken without notice. Until 2026-10-01 a run on Debian 11
  prints a warning naming both dates and then proceeds exactly as before; from
  2026-10-01 the same check refuses to run and exits 1, pointing at Debian 12 or
  13, and the run can still be forced with the new `--allow-eol-distro` flag for
  operators who accept an untested and unsupported configuration. The check is
  in a new `check_eol_distro()`, called from `install_dependencies()` after
  `detect_os()`, and is the first consumer of `OS_VERSION_ID` — which until now
  was parsed and read by nothing, as the comment above it said. The cutoff is
  compared as a `YYYYMMDD` integer against the local clock, so a machine whose
  date is badly wrong degrades to the warning rather than to a hard stop.
  **Debian 12 and 13 are entirely unaffected**: the gate matches only
  `ID=debian` with `VERSION_ID` 11, verified silent on both in containers built
  from this repo's own CI images with the clock set past the cutoff. Debian 11
  stays in the CI matrix, and its integration smoke test still passes, until the
  removal date; the matrix entry and `tests/integration/Dockerfile.debian11` are
  both commented with the date they are to be deleted.

### Fixed

- **The Debian 11 CI image stopped building, because Bullseye's security mirror
  is being decommissioned mid-flight.** Debian 11 left LTS on 2026-08-31 and
  `deb.debian.org` now serves `bullseye-security` inconsistently: the package
  index still advertises `sudo 1.9.5p2-3+deb11u4` and
  `libperl5.32 5.32.1-4+deb11u5`, but some Fastly edges have already dropped the
  `.deb` files from the pool and return 404. Whether the build succeeded came
  down to which cache node the runner happened to reach — it failed on CI while
  the same image built cleanly elsewhere, and re-running was a coin flip rather
  than a fix. The image now installs from `archive.debian.org`, where Bullseye
  lives permanently, using the `bullseye` and `bullseye-updates` suites only;
  the archive carries no `bullseye-security` at all, so security is dropped
  rather than repointed. That leaves the archive's `perl-base`
  (`5.32.1-4+deb11u3`) older than the `+deb11u5` baked into the base image from
  security, and apt will not downgrade it implicitly to satisfy `perl`'s
  exact-version dependency, so it is pinned explicitly with
  `--allow-downgrades`. `Acquire::Check-Valid-Until` is disabled because
  archived `Release` files are past their expiry by design. The image builds
  from a cold cache and passes all four integration smoke tests. This affects
  the test image only — nothing about how the installer runs on Debian 11, which
  is deprecated and refuses to run from 2026-10-01 regardless.

- **The deployment-key revocation tests were calling the revoke script the old
  way, failing six tests on every run since the quoting fix landed.** When
  `deploy_revoke_deploy_key` was repaired, the remote program's contract
  changed: the script now arrives on the guest's stdin via `sh -s --` with the
  key to remove as the first positional argument, where before it was embedded
  in a quoted `sh -c` string with the key piped in. The `_revoke` helper in
  `tests/unit/test_deploy_helpers.bats` was not updated with it, so it went on
  piping the key into `sh -c "$(deploy_revoke_script)"` — leaving `$1` unset,
  which the script's own empty-pattern guard correctly treats as a fatal error
  rather than matching every line. The six revocation tests therefore failed
  against production code that was working, which is the worst way round: the
  suite reported a fix as broken. The helper now invokes the script exactly as
  the caller does, and is the only place in the tests that runs it.

- **`--deploy` never actually removed the temporary deployment key, leaving a
  passphraseless root-capable credential on every appliance it built.** The
  revocation step sent its program to the guest as `sh -c '<script>'`, embedding
  the script inside a single-quoted argument. Three of the script's own comments
  contain apostrophes — `grep's`, `operator's`, `caller's` — and the first of
  them closed that quoting early, so the guest received a truncated program that
  died on `unexpected EOF while looking for matching '`, having never reached
  the line that writes the edited `authorized_keys` back. The failure was
  invisible in the code because the revoke logic itself is correct: run
  directly, it removes exactly the intended line and preserves the operator's
  own keys. Only the transport was broken, and it broke silently on every
  deploy, with `2>&1` discarding the parse error and the caller reporting the
  generic "could not remove" warning. The script is now piped to `sh -s` on
  stdin, where nothing re-parses it, and the key to match moves to a positional
  argument single-quoted with embedded `'` escaped as `'\''`. Verified against
  the real key format plus keys containing apostrophes, double quotes, `$`,
  backticks, semicolons and globs. **Appliances deployed before this fix still
  have the key**; remove it with `sed -i '/install-xen-orchestra deploy
  (temporary)/d' ~/.ssh/authorized_keys` in the VM.

## [0.5.0] - 2026-09-04

### Added
- **A "VM Template Library" menu entry and `--build-templates` flag that build
  cloud-init VM templates on an XCP-ng pool.** Xen Orchestra's Hub — the curated catalogue of
  ready-to-deploy Linux templates — is inert on an install from sources, and
  cannot be unlocked. The gate is not the plan check in the web client but the
  `cloud.*` API behind it: `xo-web` calls `cloud.getResourceCatalog` and
  `cloud.downloadAndInstallResource`, and neither has an implementation
  anywhere in the open-source tree. The `xo-server-cloud` package that provides
  them is not among the 37 packages published in the repository, so patching
  the client's `getXoaPlan() === 'Community'` check would render the Hub page
  and then fail on an unknown API method. The catalogue is served from Vates'
  own infrastructure, and the XVAs it distributes are hosted there too — the
  same mechanism `proxies.mjs` uses to fetch the proxy appliance streams a real
  image out of `requestResource`, not a redirect to an upstream mirror.

  This builds the equivalent from upstream instead. The catalogue lives in
  `TPL_CATALOG`, one row per distribution naming the image URL, the default
  account and the in-guest preparation function. **Debian 13 (Trixie) is the
  first distribution shipped, and is a starting point rather than the intended
  limit** — further distributions are additive, each one a row in that table,
  and need no change to the build itself. Images come from the distribution's
  own mirror, so nothing is redistributed and the operator can pin a version.
  Checksums are not written into the table: every origin listed publishes a
  `SHA512SUMS` beside the image, and the existing
  `deploy_verify_image_checksum` reads it at build time, so upstream releases
  are picked up without the table being edited.

  A template is not a file that can be copied onto a pool — it is a VM object
  whose disk has been prepared and which is then flagged as a template — so
  each build imports the image, boots it exactly once, and seals the result.
  The boot is not avoidable: XCP-ng's guest agent has to be installed *inside*
  the image for XO to report a VM's IP address, and no amount of API work
  installs it from outside. That single boot also runs the scrub that stops
  clones sharing an identity — `cloud-init clean --logs --seed`, truncating
  `/etc/machine-id` and dbus's copy, and deleting the SSH host keys — without
  which every VM built from the template collides on DHCP leases and presents
  the same SSH fingerprint. `cloud-initramfs-growroot` is installed in the same
  pass so a larger disk requested at deploy time is actually filled.

  The guest agent is installed from the guest tools ISO rather than from the
  distribution's package. On Debian 13 there is no `xe-guest-utilities` package
  at all, and the failure is silent: cloud-init does not abort on a failed
  package install, so an apt-first ordering produces a template that looks
  correct and never reports an IP. The ISO path is also what XCP-ng's own
  documentation prescribes; the package remains as a fallback for releases that
  do ship it.

  One template serves both BIOS and UEFI rather than two being built. The
  generic cloud images carry an EFI system partition *and* a BIOS boot
  partition on the same disk, so the same template boots either way and the
  operator flips "Boot firmware" in New VM's advanced settings. The build runs
  under BIOS deliberately: a UEFI VM boots from entries recorded in its own
  NVRAM, written on first boot, so building under UEFI would bake the build
  VM's boot entries into the template. Templates are also given
  `platform:vga=std` with 16 MiB of video memory instead of the stock 4 MiB
  cirrus adapter, and both settings are inherited by every VM cloned from them.

  Choosing what to build is its own submenu rather than a numbered prompt,
  driven by the same keys as the main menu — arrows, space, enter — so the two
  do not teach different habits for the same job. It draws its own rows instead
  of reusing `draw_menu`, which is bound to the main menu's two-column grid and
  its parallel `MENU_*` arrays, and it marks each entry that is already present
  on the pool so a re-run is not a guess about what a build would do. Backing
  out with Q returns success with an empty selection: a non-zero return would
  be caught by the script's `ERR` trap and printed as a failure on what is a
  normal way to leave a menu.

  The feature reuses the `--deploy` path's pool connection, host-key pinning,
  SR and network pickers, and resumable checksum-verified image import rather
  than introducing a second way to reach the pool. Like `--deploy` it takes no
  sudo on the local machine and does not touch the local XO install. A template
  whose name already exists is skipped rather than rebuilt, and a build that
  fails partway destroys its own half-built VM — except when the preparation
  boot times out, where the VM is deliberately left running because it holds
  the log at `/var/log/xo-template-prep.log` that says why.

- **Documentation for `--build-templates`.** A new
  [docs/templates.md](docs/templates.md) covering what a built template
  contains, why the Hub cannot be unlocked on an install from sources, how the
  boot firmware is chosen from the image, the requirements on the pool, and what
  to do when a build fails. The README gains a section, a Read-next row, an
  Available Functions row, and the menu entry.
- **Three repository-activity badges in the README.** The badge row now also
  shows GitHub star and fork counts, both read live from the shields.io GitHub
  endpoints and linking to the stargazers and forks pages, plus a clone-count
  badge. GitHub does not expose clone traffic to shields.io — it is visible only
  to the repository owner through an authenticated call to the traffic API and
  is a rolling 14-day figure rather than a running total — so the clone badge is
  a static `brightgreen` badge hard-coded to 263, the current 14-day count, and
  will not update on its own. It links to the repository's traffic graph. A
  scheduled workflow to keep it current was considered and deferred.

### Changed

- **The main menu is now always two columns, with no full-width centered row.**
  With an odd number of entries the grid split the list into two equal columns
  and drew the leftover item full-width and centered beneath them, so the menu
  changed shape every time an entry was added or removed. `menu_derive_layout`
  now gives the extra item to the left column instead — the left column runs at
  most one row longer than the right, and `MENU_CENTER_COUNT` is always 0. The
  drawing and navigation code already handled unequal columns and an absent
  centered row, so the grid, the cursor mapping and the up/down wrap all follow
  from the new counts without a special case.

- **Settings inherited from the scaffolding template are now set deliberately,
  in both `--build-templates` and `--deploy`.** Both start from
  `Other install media`, whose defaults target an unknown guest; anything not
  explicitly overridden travelled into the finished template — and, in
  `--deploy`'s case, into the XO appliance itself, permanently. Found by
  comparing a built template against the VMs already running on a live pool:
    - `platform:vga=std` with `platform:videoram=8`. Both halves are needed:
      `vga=std` on its own leaves videoram at the base template's 4 MiB. The
      stock 4 MiB cirrus adapter is what leaves XO's console at 640x480, and
      every working VM on the pool surveyed runs `std` with 8. XAPI accepts any
      videoram value without complaint, so a wrong one fails silently. This was
      *not* the cause of the scrambled UEFI console — see the image-variant
      entry above — but 8 is the correct value regardless. `--deploy` had never
      set `vga` at all.
    - `platform:viridian=false`. Viridian is Hyper-V enlightenment, meant for
      Windows guests; the base template enables it and nothing turned it back
      off, so every template produced here advertised itself to Linux as a
      Hyper-V machine. On the pool surveyed, the only VMs with it enabled are
      the Windows ones and the ones this script built.
    - `platform:cores-per-socket` now matches the vCPU count. The base template
      leaves it at 1, so a 2-vCPU VM arrived as a two-socket machine; guests
      licence and schedule per socket, and every VM on the pool not built from
      this path has the two equal.
    - `other-config:base_template_name` is set to the template's own name at
      seal. Otherwise every VM cloned from it reports "Other install media" in
      XO's General tab — the scaffolding rather than the template the operator
      chose. Cosmetic: the field only steers behaviour on the PV install path,
      which an HVM guest never takes.

  `--deploy` carried the first three of these too and had never set `vga` at
  all, so the appliance it builds ran with viridian enabled, one core per
  socket, and the stock 4 MiB cirrus console. It now sets the same three.
- **Templates are published as UEFI when the image supports it, instead of
  always as BIOS.** XO's New VM form takes its "Boot firmware" default straight
  from the template (xo-web's new-vm form: `hvmBootFirmware: defined(() =>
  template.boot.firmware, '')`), and the templates were leaving it unset, which
  reads as BIOS. Whether UEFI works is a property of the image rather than of
  the distribution, so it is now read off the disk that was actually imported:
  after the build boot, the GPT is scanned for an EFI system partition
  (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`) and the template is sealed as `uefi`
  when one is present and `bios` when it is not. Debian's cloud images carry an
  ESP *and* a BIOS boot partition, so an operator who wants BIOS still gets a
  working VM from the same dropdown; the reverse does not hold, since UEFI
  firmware with no bootloader to load does not fall back. The build boot itself
  still runs under BIOS, so no NVRAM from the build VM is baked into the
  template. The catalogue carries a note for whoever adds the next image: judge
  from the disk, never from the distribution name, and do not read a garbled
  early-boot console as a missing ESP — that clears once the kernel takes over
  the framebuffer, and XO's own Hub templates do the same.
- **The default template disk is 4 GiB rather than 8 GiB.** The 8 GiB came from
  a belief that a VDI sized close to the image left the raw import "no margin"
  and made it fail — the same mistaken reading that treated a correctly
  imported sparse disk as an empty one. XO's own Hub template for this image is
  3,223,322,624 bytes against a 3,221,225,472-byte image, about two megabytes
  of headroom, and imports fine. A clone starts at the template's size unless
  the operator asks for more, so the oversized default inflated every VM built
  from it.


### Fixed

- **The XO console rendered as scrambled colour on UEFI guests, because the
  images used a kernel with no framebuffer driver.** Debian publishes
  `genericcloud` and `generic` side by side — same size, nearly the same name —
  and they do not carry the same kernel. Read out of the images themselves:
  `genericcloud` ships `vmlinuz-6.12.107+deb13-cloud-amd64` and `generic` ships
  `vmlinuz-6.12.107+deb13-amd64`. The cloud kernel is trimmed for headless
  virtual machines and includes neither the `bochs` driver for the VGA card
  Qemu emulates nor a compiled-in `efi-framebuffer`, so the guest falls back to
  `simple-framebuffer`, which OVMF's VGA initialisation does not agree with.
  XCP-ng documents exactly this, at https://xcp-ng.org/docs/guests.html under
  "Distorted display console on Ubuntu UEFI VMs". Under BIOS the guest uses
  plain VGA text mode and the problem never appears, which is what made it look
  like a firmware or video-memory issue rather than a missing driver — the VM
  boots, gets an IP and runs the guest agent either way, so nothing reports an
  error. Both `--build-templates` and `--deploy` now use the `generic` image;
  the checksum source is unchanged, since Debian's `SHA512SUMS` covers both.
  `platform:vga=std` and `platform:videoram=8` are applied identically to BIOS
  and UEFI templates and were never the cause.

- **Raw disk imports were not following XAPI's redirect on a multi-host pool.**
  A real defect, though not the cause of the empty-disk symptom it was found
  while chasing. XAPI's import handler checks whether the host
  being asked can actually see the target SR, and when it cannot it answers a
  302 redirect naming the host that can (`ocaml/xapi/import_raw_vdi.ml`, via
  `Importexport.check_sr_availability` and `return_302_redirect`). The import
  calls did not pass `-L`, and `curl -f` fails on 4xx and 5xx only — a 302 is a
  successful response to it. So curl exited 0 having sent the image nowhere at
  all, XAPI never started an import and so never recorded a failure, and the
  only trace was a VDI containing the few kilobytes XAPI writes before the
  redirect. On a single-host pool, or one whose SR is local to the master, the
  redirect never fires and the same code works. All three import paths now
  follow redirects, with `--post301`, `--post302` and `--post303` so the PUT
  survives the hop as a PUT, and the staged path records `num_redirects` and
  says when a hop was taken. Affects `--deploy` as much as `--build-templates`;
  they share the import helpers.

- **Raw disk imports now report failures instead of silently producing an empty
  disk.** XAPI's `/import_raw_vdi` answers the HTTP request as soon as it has
  accepted the stream; whether the import then succeeded is reported on a task
  object and nowhere else. With no task in play, an import that died inside
  XAPI still returned 200 and still let `curl` exit 0, so the caller believed it
  had worked. What it left behind was a VDI holding about 19 KB of header — a
  failure that reads as a disk too small for its image and sends the reader off
  to fix a sizing problem that does not exist. Every import path now creates a
  task, passes its reference as `task_id`, and reads `task.get_status` and
  `task.get_error_info` back afterwards, printing XAPI's own error code and
  description rather than a guess made from the outside. A task that cannot be
  created or read is not treated as a failure: the template build still verifies
  the imported disk's partition table behind it, and a missing task should not
  turn a good import into a reported one. This affects `--deploy` as much as
  `--build-templates`; both share the import helpers.
- **Opaque references containing anything but hex are no longer truncated.** The
  pattern used to pull an `OpaqueRef` out of an XML-RPC reply matched only
  `[a-f0-9-]`, so a reference whose body used any other character was cut short
  at `OpaqueRef:`. XAPI accepts such a value on an import URL and then ignores
  it, leaving a disk holding only the few kilobytes of header it wrote before
  stopping — and reporting success. The session login, the
  VDI reference resolver and the new task helpers all match the full reference.
- **The test asserting that every import sends an opaque reference was checking
  two paths, not three.** It iterated over a function name that no longer
  existed (`deploy_stream_import`; the streaming import lives in
  `deploy_import_vdi_from_url`) and `continue`d silently past it, so the
## [0.4.2] - 2026-09-02

### Changed
- **Expanded the README badge row.** The README carried only CI and licence
  badges. It now also shows the current release tag (read live from the
  repository's tags, linking to the changelog), last commit, open issues, the
  shell and platform it targets, the unit test count, the number of
  distributions the container matrix covers, and ShellCheck status. The last
  three reflect what this project's CI actually enforces on every push and have
  no equivalent in the sibling projects, which run no workflow. The licence
  badge was recoloured from yellow to blue for consistency across the projects.
  Both asserted numbers were verified rather than estimated: 118 unit tests by
  running `bats tests/unit/`, and 8 distributions by cross-checking the CI
  matrix against `tests/integration/`. The ShellCheck badge was confirmed by
  running `shellcheck -S warning install-xen-orchestra.sh`, which is the exact
  invocation CI uses. The test and ShellCheck badges link to the workflow that
  proves them rather than to a directory listing.
- **Split the README into topic pages under `docs/`.** The README had grown to
  704 lines, roughly triple the front page of the sibling projects, with the
  `--deploy` walkthrough alone taking over 200 of them — so the things a
  first-time reader needs (what it does, quick start, the menu, supported
  systems) were buried behind reference material they had not asked for yet.
  Four sections moved out to `docs/deployment.md`, `docs/configuration.md`,
  `docs/authentication.md` and `docs/troubleshooting.md`, and the README now
  carries a `Read next` table pointing at them plus a short summary of each,
  bringing it to 332 lines. No documentation was removed; the moved text is
  unchanged apart from heading levels and link paths.
  `ENCRYPT_REDIS_CREDENTIALS` is deliberately kept in full in both places — it
  is the section a reader most needs to meet without going looking for it, and
  `docs/configuration.md` is meant to stand alone as the complete configuration
  reference.

## [0.4.1] - 2026-08-30

### Added
- **Preflight check for the Xen guest utilities when credential encryption is
  enabled.** `ENCRYPT_REDIS_CREDENTIALS=true` previously only checked that
  `systemd-detect-virt` reported `xen`. A Xen guest without
  `xenstore-read`/`xenstore-write` installed passed that check and then failed
  at xo-server startup, because there was no way to store the key half that
  lives in XenStore. The installer now names the missing tools and the package
  that provides them.
- **`--backup` says what it does not cover.** With credential encryption on,
  the backup now warns that it contains neither half of the encryption key and
  points at the passphrase-protected XO config export as the actual recovery
  artifact. The backup copies the install directory only; an in-place
  `--restore` is unaffected, but a backup alone cannot bring an encrypted
  database back onto a rebuilt VM.
- **`--uninstall` warns before destroying the on-disk key half.** Removing
  `/var/lib/xo-server` deletes this host's half of the encryption key while
  leaving Redis in place, so the records survive as unreadable ciphertext. The
  confirmation prompt now says so when a key file is present.

### Changed
- **Documented why plaintext credentials in Redis are expected, not a defect.**
  The credential xo-server stores is the one it uses to log into XAPI, and it
  is replayed on every connect and auto-reconnect, so it must be reversible and
  cannot be hashed. The README and sample config now explain that the perimeter
  on a default install is localhost-bound Redis plus root on the XO VM, and
  what enabling encryption does and does not buy. This was the single most
  common question about the setting and the docs did not answer it.
- **Documented the credential-encryption recovery caveats.** The README, the
  sample config, the comments written into migrated `xo-config.cfg` files, and
  the generated `/etc/xo-server/config.toml` now all carry the same warnings:
  the key is split between XenStore and `/var/lib/xo-server/data`, losing
  either half while encryption is on makes the records permanently
  undecryptable (do not restart xo-server in that state), and the config export
  requires a passphrase once encryption is enabled.
- **Flagged the network exposure of a remote `REDIS_URI`.** The sample config
  offered `redis://redis.company.lan:6379/42` as an example with no comment.
  Redis speaks an unencrypted protocol and holds the pool credentials, so
  pointing it off-host sends them over the network in cleartext and moves them
  outside XO's trust boundary. The example is still there, now with the warning
  it needed and the loopback/socket alternatives listed first.
- Softened an unverified claim that a non-root xo-server without XenStore
  access "rejects logins (degraded mode)"; the observable behaviour documented
  is now that credential encryption fails at startup.

## [0.4.0] - 2026-08-23

### Changed
- **The cloud image is staged on the pool master by default instead of being
  streamed.** Staging is the only path that can resume a broken download, retry
  a transient failure, and check the downloaded size before anything reaches the
  VDI; streaming can do none of those, because a pipe already feeding a
  fixed-`Content-Length` PUT cannot be rewound. On a link that drops the
  occasional TLS record — which any multi-gigabyte transfer eventually meets —
  streaming failed every attempt while staging rode it out. Streaming is now
  what it should always have been: the fallback for a host without the few
  gigabytes of scratch space staging needs.

### Fixed
- **A stalled streaming import no longer has to be interrupted by hand.** When
  the download end died, the upload sat waiting for a response XAPI would never
  send. `--speed-time` could not help — by that point curl is waiting, not
  transferring, so the speed meter has stopped ticking and only `--max-time
  3600` would eventually fire. The two transfers now run as separate processes
  with the download's exit status watched, and the upload is killed the moment
  it fails.
- **A pool master short on scratch space no longer fails the whole deploy.**
  The staged path signalled "no room" with a plain non-zero return, which under
  `set -e` took the script down before the fallback could be reached.
- **A failed cloud-image download no longer looks like a successful import.**
  The streaming import piped one `curl` into another, and the remote shell
  reported only the *upload* side's exit status. A download that died partway —
  a transient `SSL_read ... bad record mac` on a 3 GB transfer is the usual
  cause — therefore produced a truncated disk that the deploy reported as
  imported, and a VM that booted into a corrupt filesystem. The pipeline now
  runs under `bash -o pipefail`.
- **A broken image download no longer hangs the deploy for an hour.** When the
  download end died, the upload `curl` had already promised XAPI an exact
  `Content-Length` and sat waiting to send bytes that were never coming, with
  XAPI waiting alongside it until `--max-time 3600` expired — the visible
  symptom being a XAPI task frozen at partial progress and a script that had to
  be interrupted. Both ends now abort after 60s below 1 KiB/s.
- **The staged image download resumes instead of starting over.** It now uses
  `-C -` with `--retry 5 --retry-delay 3 --retry-all-errors`, so the transient
  TLS failures that a multi-gigabyte single-connection download eventually hits
  are ridden out rather than failing the deploy. The streaming path deliberately
  does *not* retry: `curl` re-issues from byte 0, and piped into a
  fixed-`Content-Length` PUT those bytes would be appended to the ones already
  sent, corrupting the image while appearing to succeed.
- **A short staged download is refused rather than imported.** The file's size
  is now checked against the length the server advertised before anything is
  written into the VDI.
- **The staged download reports progress.** It was silent for several minutes
  on the longest step of the deploy, which reads as a hang worth killing.
- **A failed deploy names the VM it left behind**, with the `xe vm-destroy`
  command, instead of leaving a half-built VM to be rediscovered later in the
  pool's VM list. Nothing is destroyed automatically.
- **`--update`/`--reconfigure`/`--rebuild` no longer abort on a root install.**
  Reading `User=` from a systemd unit that has no such line (which is what a
  root install looks like) failed the pipeline under `set -o pipefail` and took
  the script down before the fallback could run.
- **Deploy prompts validate values, not just their shape.** `999.999.999.999`
  was accepted as an address and `70000` as a port; both were only rejected
  after the VM existed, by an unreachable guest or by the installer inside it.
- **Prompted settings are no longer lost when the base config omits the key.**
  The generated `xo-config.cfg` was patched with `sed`, which silently does
  nothing for a key that is not there — so the VM installed on the default
  while the summary showed the value you typed. Missing keys are now appended.
- **An `$EDITOR` with arguments works.** `code --wait` passed the availability
  check and then failed with "No such file", since the whole string was treated
  as one executable path.
- **Values edited into the config are validated.** An unusable port or branch
  was silently ignored, leaving the summary showing one thing and the VM
  installing another.
- **Troubleshooting commands point at a key that still exists.** The `ssh -i`
  lines printed on a failed install and on a non-200 health check named the
  temporary key, which the exit trap had already deleted.
- **A second VM with the same hostname no longer overwrites the first one's
  SSH key**, which was the only way into that machine.
- The disk-space check before staging an image on the pool master is derived
  from the image's actual size instead of a hard-coded 4 GiB, which rejected
  small images and let large ones fill `/var/tmp` mid-download.
- `tests/probe-xapi-deploy.sh` acquires its XAPI session from the pool master,
  the way `--deploy` does, so a firewall that blocks port 443 from your
  workstation no longer skips the HTTP transport probes that matter. It also
  validates `--host`, `--user`, `--sr`, `--image` and `--payload-mb` before
  they reach a shell, drops the `eval` in the workstation-side transport, and
  exits non-zero when any probe failed rather than whenever one transport
  worked.
- The menu example in the README and the layout comment above `MENU_NAMES`
  described the old fixed 5/4/centered grid; with ten items the menu draws five
  entries in each column.
- Passwords containing `&`, `<` or `>` are XML-escaped before being sent to
  XAPI, instead of producing a malformed request and an unexplained login
  failure. Same fix in `tests/probe-xapi-deploy.sh`.

### Security
- **The cloud image is verified against its published checksum.** The size
  check catches a download that was cut short; it cannot catch one that arrived
  complete from the wrong place, because a substituted image has a perfectly
  consistent `Content-Length`. The staged image is now checked against the
  `SHA512SUMS` its origin publishes beside it — which is what Debian ships —
  and a mismatch aborts before anything reaches the disk. An origin that
  publishes no sums warns and continues, so a custom `XO_DEPLOY_IMAGE_URL`
  keeps working. Set `XO_DEPLOY_IMAGE_SHA512` to require a specific digest
  instead: that makes the check mandatory, aborting rather than continuing
  unverified, and refuses the streaming import outright because a pipe fed
  straight into the VDI leaves no file to hash. Fetching sums over the same
  connection as the image is not a detached signature — it defends against a
  bad mirror or a stale cache, not an attacker holding the TLS session for
  both requests.
- **A pinned pool-master fingerprint is now enforced instead of advised.**
  `deploy_verify_host_key` fingerprinted the host key and then returned success
  on every path that could not complete the check — so with
  `XO_DEPLOY_POOL_FINGERPRINT` set, a `ssh-keyscan` that timed out meant the
  host password was sent to whatever answered on that address, which is exactly
  what pinning exists to prevent and the easiest outcome for an on-path attacker
  to arrange. A pin that cannot be checked is now a hard failure.
- **The verified host key is bound to the connection that carries the password.**
  The scanned key was fingerprinted, shown, and then discarded, while
  `dom0_exec` connected with `StrictHostKeyChecking=accept-new` against the
  default `known_hosts` — verifying one transaction and trusting another.
  Nothing stopped a different key, or the host's RSA key when the ED25519 one
  had been displayed, being accepted at connect time. The whole scan is now
  pinned into a run-scoped `known_hosts` that `dom0_exec` enforces with
  `StrictHostKeyChecking=yes`, the same way `deploy_wait_for_guest` already
  treated the guest.
- **A hostile pool master can no longer run commands on the workstation.** The
  free-space probe in `deploy_import_vdi_staged` fed the host's reply straight
  into `(( ))`, which expands an array subscript before evaluating it — so an
  answer of `PATH[$(...)]` executed locally rather than being rejected. It is
  now checked against `^[0-9]+$` first, matching the guards already applied to
  `size` and `got` in the same function. Note that `set -euo pipefail` does not
  cover this: `set -u` blocks only the unbound-variable form of the payload.
  This mattered more after staging became the default import path, because the
  probe went from rarely reached to running on every deploy.
- **The pool master's root password is no longer visible in `ps`.** Three calls
  predating `dom0_exec` still used `sshpass -p "$HOST_PASSWORD"`, putting the
  password in the process list where any other user on the workstation could
  read it. They now use `sshpass -e` with `$SSHPASS`, as `dom0_exec` does.
- **The admin password hash is kept out of `XO_DEBUG=1` output.**
  `deploy_harden_guest_sudo` and `deploy_build_config_drive` were missing the
  `local -` / `set +x` guard the rest of the script uses, so the hash was
  printed by xtrace. Previously masked on automated runs only because
  `--non-interactive` left the hash empty; requiring a password made it
  reachable on every deploy.
- **Revoking the deployment key can no longer empty `authorized_keys`.** A
  `grep` failure — no space for the temporary file, an unreadable source — was
  swallowed by `|| true` and the empty result written back, taking the
  operator's own key with it. grep's "nothing matched" (a legitimate empty
  result) is now distinguished from a real error, which aborts and leaves the
  file untouched.
- **The streaming import's FIFO is created inside a private directory.**
  `mktemp -u` returns a name without creating anything, leaving a window in
  dom0's world-writable `/tmp`. The FIFO now lives in a `mktemp -d` directory.
- **DSA public keys are rejected.** `ssh-dss` was accepted by
  `deploy_load_pubkey`, but OpenSSH has refused DSA since 7.0 and removed it in
  9.8, so it only installed a key that silently never worked.
- **The cloud-init cache scrub covers `cloud-config.txt`.** The rendered config
  holds `hashed_passwd` just as the raw user-data does; only the latter was
  being redacted.
- **The deployment SSH key is destroyed at the end of a deploy.** It used to be
  saved next to the script as `xo-deploy-<hostname>.key` and handed to the
  operator as the way into the VM — an unencrypted, passphraseless private key
  granting root-equivalent access, sitting in a git working tree for the life
  of the machine. It is now a throwaway credential for the install only: the
  private half never leaves the run's mode-700 temporary directory and is
  shredded on exit, and the public half is removed from the guest's
  `authorized_keys` as the deploy's last step, with the removal verified by a
  connection attempt that must fail. **Any `xo-deploy-*.key` left by an earlier
  version still works against its VM** — remove its line from that VM's
  `authorized_keys` and delete the file.
- **`--deploy` installs a public key you own instead.** A prompt offers your
  `~/.ssh/id_ed25519.pub` (or ECDSA/RSA equivalent), accepts any path, and takes
  `XO_DEPLOY_ADMIN_SSH_KEY` under `--non-interactive`. Private keys are rejected
  rather than embedded into cloud-init's user-data, where they would be readable
  by anyone on the guest. Declining is supported and leaves a console-only VM,
  which the summary states plainly along with how to add a key later.
- **The VM's admin password is now required, minimum 12 characters.** It was
  optional, and skipping it produced an account reachable only by the generated
  key — which is now destroyed, so such an account would be unreachable and its
  `sudo` could not be hardened. `--non-interactive` takes it from
  `XO_DEPLOY_ADMIN_PASSWORD` and refuses to run without it, rather than silently
  creating a passwordless account. A missing `openssl`/`mkpasswd` is now a hard
  error instead of a quiet downgrade.
- **`--deploy` revokes the passwordless sudo it needed for the install.**
  cloud-init grants `ALL=(ALL) NOPASSWD:ALL` because the unattended install runs
  over SSH with no TTY to answer a password prompt, but that grant used to
  outlive the install, turning the (passphraseless) deploy key into
  unauthenticated root on the appliance. The rule is now rewritten to the
  ordinary `ALL=(ALL:ALL) ALL` once the install returns, validated with `visudo`
  before and after and rolled back if the sudoers tree stops parsing. It is
  skipped for a key-only admin account, where requiring a password would be a
  lockout rather than hardening, and the summary says which mode the VM is in.
- **The admin password hash no longer survives the config drive.** Destroying
  the cloud-init VDI left the copies cloud-init had already cached in the guest
  (`/var/lib/cloud/instance/user-data.txt` and friends) plus any occurrence in
  the DEBUG-level cloud-init log Debian ships enabled. Both are now redacted
  after the install.
- **Deployed VMs are patched on first boot and stay patched.** The stock cloud
  image is only current to its build date, so the web UI came up on a package
  set that could be a month or more behind. `--deploy` now performs a full
  package upgrade during cloud-init and installs `unattended-upgrades`, with
  `/etc/apt/apt.conf.d/20auto-upgrades` written explicitly rather than left to
  a debconf default that varies between releases.
- **The pool master's SSH host key is checked on first contact.** The host
  password is sent over that connection, and while `ssh` rejects a *changed*
  key on its own, first contact had nothing to compare against. The fingerprint
  is now shown for confirmation, or verified without a prompt against
  `XO_DEPLOY_POOL_FINGERPRINT`, aborting before the password is sent on a
  mismatch.
- **Self-signed certificates are no longer issued for ten years.** The default
  lifetime drops from 3650 days to 825, the ceiling most security policies
  inherited from the CA/Browser Forum, and is configurable through the new
  `SSL_CERT_DAYS` setting. Existing certificates are untouched; delete them and
  run `--reconfigure` to reissue.
- **The default web login is called out as a first-run task.** `admin@admin.net`
  / `admin` are Xen Orchestra's published defaults, and this appliance holds the
  root credentials of every pool connected to it. The install summary, the
  `--deploy` summary, and the README now spell out what is at stake and give the
  steps to change it, including enabling OTP. The deploy summary also warns that
  the saved SSH key has no passphrase and shows how to add one.
- **`--deploy` no longer writes the pool password to dom0's disk.** The XAPI
  login body went to a fixed `/tmp` path on the pool master, readable by any
  other local account for the duration of the request and liable to collide
  with a concurrent deploy. It is now piped straight into `curl` over the
  existing SSH connection, so it exists only in memory on both ends.
- **`XO_DEBUG=1` no longer traces passwords.** Tracing was switched back on
  immediately after the pool password was read, so `set -x` then printed it on
  every `sshpass` call and in the XAPI request body, contradicting the "sensitive
  values are masked" note at the top of the script. Every function that handles
  the pool password or the guest's console password now keeps tracing off for
  its duration.
- **Credentials and SSH remotes are no longer copied into the guest.** The VM
  clones from this checkout's `origin`; an HTTPS remote carrying a token would
  have put that token in the guest's world-readable cloud-init data, and an SSH
  remote would simply have failed to clone in a VM that has none of your keys.
  Origins are now rewritten to a plain HTTPS URL with any userinfo stripped.
- **The guest's SSH host key is pinned after the first connection.** The
  installer used to accept any host key on every connection to the new VM,
  leaving a window in which something else at that address could receive
  `xo-config.cfg`.
- **An aborted deploy no longer abandons the cloud-init config drive.** It
  carries the guest's private key and, if you set one, the admin password hash.
  When the VM was never started the drive is removed outright; once it is
  running (where destroying the drive could break a machine you are about to
  debug) the exact removal commands are printed.
- **Switching `SERVICE_USER` to root now fully revokes the old account's
  XenStore access.** Removing the udev rule left the previous user in the
  `xenstore` group and left `/dev/xen/xenbus` group-owned by it; both are now
  undone.

## [0.3.0] - 2026-08-22

### Added
- **`--deploy`: create a VM and install Xen Orchestra into it.** Aimed at
  newcomers who have a XenServer/XCP-ng pool but no Linux VM to install onto,
  and the only operation here that runs on your workstation instead of on the
  target machine. It opens one multiplexed SSH connection to the pool master
  and drives `xe` over it, so nothing beyond `ssh`/`sshpass` and an ISO writer
  is needed locally. A stock Debian 13 cloud image is streamed from
  `cloud.debian.org` directly into the new VM's disk *by the pool master*, so
  the 3 GB never crosses your link and never lands on dom0's root filesystem —
  and there is no appliance image for this project to build, host, or keep
  patched. Disk import goes through XAPI's `/import_raw_vdi` HTTP endpoint
  rather than `xe vdi-import`: on XCP-ng 8.3 the latter fails with
  `VDI_IO_ERROR` when fed a pipe, because XAPI needs a seekable source of
  known length. The endpoint also rejects chunked encoding, so the length is
  read from the image server and supplied by hand, and the body is streamed
  with `curl -T -` rather than `--data-binary @-` — the latter buffers the
  whole body in RAM and dies with "out of memory" well below a 3 GB image.
  A cloud-init config drive creates the admin user, installs a
  generated SSH key, applies the static address, and clones this repository
  into the guest — either `/opt/install_xen_orchestra` or the admin's home
  directory, whichever you pick at the prompt. The admin account can also be
  given a password (hashed locally with `openssl passwd -6`, or `mkpasswd`):
  it is optional, since the account always gets the SSH key, and exists for the
  VM's console where no key can be offered. SSH stays key-only unless you
  answer yes to the follow-up prompt. The config drive is detached and
  destroyed once the install succeeds — cloud-init has cached its result and
  netplan's config lives on the root disk by then, so keeping it would only
  leave the password hash readable to anyone who can attach a VDI, and re-seed
  cloud-init (static IP included) on any clone of the VM. The VM's
  `xo-config.cfg` is built from `sample-xo-config.cfg`, or from your own
  `xo-config.cfg` if you keep one beside the script and pick it when asked;
  either way `--deploy` then offers to open the generated file in an editor
  before anything is created on the pool, which is the only way to set the
  options it does not prompt for (`INSTALL_DIR`, `SERVICE_USER`,
  `NODE_VERSION`, SSL and backup paths) without editing the tracked sample.
  Editing happens on a copy in the work directory, so neither the sample nor
  your own config is touched, and any ports changed there are read back so the
  review screen, post-install check and summary agree with the file. The
  install itself then runs over SSH as
  `--install --non-interactive` with its output streamed to your terminal, so
  failures are visible instead of buried in the guest's cloud-init log.
  Available as `--deploy` or from the interactive menu. A static IP is
  required: a stock cloud image has no `xe-guest-utilities`, so a DHCP lease
  cannot be read back from the host. Guest image selection is overridable via
  `XO_DEPLOY_IMAGE_VERSION`, `XO_DEPLOY_IMAGE_RELEASE`, and
  `XO_DEPLOY_IMAGE_URL`.
- `tests/probe-xapi-deploy.sh`, a diagnostic that checks `--deploy`'s XAPI
  assumptions against a real pool master — the parts the BATS suite cannot
  reach without a hypervisor. Verifies SR/network enumeration, the host's
  outbound internet access, `vdi-import` from both a dom0-local pipe and SSH
  stdin (round-tripped through `vdi-export` and checksummed, since an exit code
  of 0 does not prove the bytes landed), the `/import_raw_vdi` HTTP fallback,
  and VM creation with the boot/CPU/memory parameters deploy sets. Everything
  it creates is tagged `xo-probe-<run id>` and torn down on exit including on
  failure; it never modifies or starts anything it did not create.
- `TURBO_CACHE_ENABLED` config option (default: `true`). Enables turbo's local
  build cache so `--update` reuses unchanged packages' build output instead of
  rebuilding all 25 packages every time. `--rebuild` always does a clean,
  cache-free build regardless of this setting. Set to `false` to restore the
  previous always-cold-cache behavior.
- Migration cleanup when `SERVICE_USER` is switched to `root`. Previously every
  service-user cleanup branch was guarded by `[[ "$SERVICE_USER" != "root" ]]`,
  so switching to root skipped them all and left the old account's
  `/etc/sudoers.d/xo-server-<user>` grant (NOPASSWD mount/umount/findmnt) and
  the `40-xen-xenbus-xo.rules` udev rule in place. `--update`, `--reconfigure`,
  and `--rebuild` now read the outgoing user from the systemd unit before
  rewriting it and remove both. The account itself is reported, not deleted —
  it may own unrelated files — with the exact `userdel` command to run.

### Changed
- The menu's two-column grid is derived from the item list instead of being
  written down beside it. An even number of items now fills two equal columns;
  an odd number splits them evenly and centers the leftover item beneath, as
  the layout always intended. Ten items previously drew as 5/4 with one
  stranded in the middle, because the counts were hardcoded when the list was
  shorter. Column wrapping follows suit: with no centered row, up from the top
  of a column now returns to its bottom rather than refusing to move.
- **`SERVICE_USER` now defaults to `root`** (was `xo-service`). Running as root
  avoids permission problems with privileged ports, NFS/CIFS remote mounts,
  XenStore access, and VMware/ESXi V2V import, and matches what the XOA
  appliance and other from-source installers do. Non-root remains fully
  supported and is still what the official XO docs recommend — set
  `SERVICE_USER` to any username and the installer configures the sudoers
  rule, `CAP_NET_BIND_SERVICE`, `xenstore` group, and udev rule as before.
  **Existing installs are unaffected** unless you edit `xo-config.cfg`: the
  value in your existing config is preserved.
- `build_xo`'s `TURBO_CACHE` now defaults to `local:rw` (was `remote:r`, which
  disabled all caching since no `TURBO_TOKEN`/`TURBO_TEAM` is configured).
- `--update` no longer forces a clean build (`build_xo clean` → `build_xo`),
  so it can benefit from the local cache. `--rebuild` is unchanged and still
  wipes the cache for a guaranteed fresh build.

### Fixed
- The interactive menu crashed on launch with
  `MENU_SELECTED[$idx]: unbound variable`. Adding the "Deploy Xen Orchestra to
  a new VM" entry took the menu to ten items and grew the `MENU_SELECTED`
  declaration to match, but `run_menu` reset the same array to a hardcoded
  nine zeroes, so drawing the tenth item read past the end of it. The reset is
  now sized from `MENU_TOTAL`, and `tests/unit/test_menu_layout.bats` asserts
  the parallel menu arrays stay in step.
- XO 5's About page reported the *previous* commit after a successful update
  and kept claiming the install was behind master. `xo-web`'s build bakes the
  commit into its bundle (`GIT_HEAD=$(git rev-parse HEAD)` in its `build`
  script, read as `process.env.GIT_HEAD` and inlined by `loose-envify`), but
  turbo hashes a package's files rather than the checked-out commit — so any
  update whose diff didn't touch `packages/xo-web/` restored a cached `dist`
  carrying the old commit. `build_xo` now exports `GIT_HEAD` and writes an
  untracked `packages/xo-web/turbo.json` adding it to that task's cache key,
  so xo-web rebuilds whenever the commit changes while the rest of the
  workspace stays cached. Only the displayed commit was ever wrong; the code
  in a cache-hit `dist` was correct.

## [0.2.1] - 2026-07-29

### Added
- Menu header: the `Master XO Commit` line now shows how many commits the
  installation trails master by (e.g. `efbfb (Branch: master) - 12 commits
  behind`). Shown only when the installed commit is behind; the count is
  computed locally from the install directory's git history.

### Fixed
- Swap check no longer deletes and recreates the swap file on every build:
  `free -m` reports a 2048MB swap file as 2047MB (mkswap header + rounding), so
  the exact `>= 2048` comparison failed by 1MB forever. The check now tolerates
  a 16MB shortfall.
- Build concurrency limit is now passed via the `TURBO_CONCURRENCY` environment
  variable instead of `yarn build --concurrency=N`. Yarn 1 appends extra args to
  the end of the script string, and upstream's `build` script now ends with
  `&& yarn build:doc` (xen-orchestra commit `ada3cf7`, PR #10154), so the flag
  cascaded into `docusaurus build` — which rejects it with
  `error: unknown option '--concurrency=1'` and aborted low-memory updates —
  while turbo itself never received the limit.

## [0.2.0] - 2026-07-15

### Added
- `--version` flag: prints the script's release (via `git describe`) and branch.
- Firewall: on Fedora/RHEL-family hosts running `firewalld`, the installer now
  opens the configured `HTTP_PORT`/`HTTPS_PORT` automatically (no-op where
  firewalld is absent or stopped). Applied on install, `--reconfigure`, and
  `--rebuild`.
- CI: expanded the integration matrix to Debian 11/13, AlmaLinux 9,
  CentOS Stream 9, and Fedora (alongside the existing Debian 12, Ubuntu 24.04,
  and Rocky Linux 9) so every supported distro family is smoke-tested.
- Added `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, and Dependabot for
  GitHub Actions.

### Changed
- CI ShellCheck now runs at `-S warning` (was `-S error`); intentional
  suppressions live in `.shellcheckrc` and narrowly-scoped inline directives.

### Fixed
- Guard the `free`-based memory/swap detection so a missing `free` (e.g. minimal
  images without `procps-ng`) can't abort the script under `set -e`; falls back
  to the conservative low-memory path. Fixes the Rocky Linux integration test.
- Server-IP detection for the install/reconfigure summaries no longer aborts on
  minimal hosts without `hostname`/`ip` (new `detect_server_ip` helper always
  succeeds, falling back to a placeholder). Fixes the Fedora integration test.
- Fedora: no longer runs the RHEL-only `epel-release` install and
  `dnf config-manager --enable devel` (both error on Fedora); Valkey is
  installed straight from Fedora's base repositories.
- Fedora: `setup_redis` now detects and starts the `valkey` service reliably
  (previously failed with "Neither redis nor valkey service found"), with a
  `valkey-cli` fallback and clearer diagnostics on failure.
- systemd unit now orders `xo-server` after `valkey.service` in addition to
  `redis.service` (applies to new installs and `--reconfigure`).

## [0.1.3] - 2026-06-04

### Added
- Support for a non-root `SERVICE_USER` with Redis credential encryption,
  including XenStore access via a `xenstore` group and a udev rule.
- `nbdinfo` (libnbd) installation for a non-root `SERVICE_USER` so ESXi/VMware
  (V2V) imports work without running xo-server as root.
- Config schema **v2**: `PUBLIC_URL` and `ENCRYPT_REDIS_CREDENTIALS` options,
  with automatic, non-destructive migration of an existing `xo-config.cfg`.
- `--adjust-memory` to raise the xo-server Node heap (`--max-old-space-size`).
- `--flush-tokens` flag plus orphaned-token diagnostics.
- Auth retry on HTTP 401 during the pre-update task check, with credential
  re-entry.

### Changed
- Preserve API tokens (those with a description) when flushing stale session
  tokens from Redis during updates; classify tokens by `client_id`.
- Reload the script after a config rename or edit.
- Removed the `configure_redis_persistence` function.

### Fixed
- Skip systemd capability hardening when the service runs as root (avoids
  stripping capabilities root needs).
- Regenerate `config.toml` correctly when both `REDIRECT_TO_HTTPS` and
  `REVERSE_PROXY_TRUST` are set (previously produced a duplicate `[http]`
  section). Apply the fix with `--reconfigure`.
- Handle the XO 6 dual web UI and stale Redis index keys.
- Avoid `chown -R` over active mount points under `/run/xo-server`.
- Add timeouts to `redis-cli` and `systemctl stop` calls.
- Use `sudo` for filesystem checks in `verify_xo_web_build`; add diagnostics
  for missing XO 6 web UI build artifacts.

## [0.1.2] - 2026-04-25

### Changed
- Default Node.js bumped to 24.15.0 LTS.

## [0.1.1] - 2026-04-25

### Added
- Automation flags (`--non-interactive`/`--yes`, `--dry-run`/`--check`,
  `--log-file`, `--json-logs`), `--uninstall`, a run lockfile, and CI
  (ShellCheck, BATS unit tests, multi-distro integration).
- Token- and credential-based auth for the pre-update XO task check.
- Restore Backup option in the interactive menu.

### Changed
- Pin `actions/checkout` to v4.2.2 in CI.

### Fixed
- Patch the `@xen-orchestra/rest-api` prebuild hook for npm 11 compatibility.
- Use Corepack for the Yarn install; clear the npm cache.
- Prevent self-update failure caused by an untracked `xo-config.cfg`.
- Expand `CapabilityBoundingSet` so sudo and NFS/CIFS mounts work under a
  non-root service user; add `LimitNOFILE`/`LimitMEMLOCK`.

## [0.1.0] - 2026-03-24

### Added
- Interactive two-column TUI menu with keyboard navigation.
- Script self-update from the current branch.
- XO Proxy installation (`--proxy`).

### Changed
- README rewritten as a concise reference guide.

## [0.0.2-alpha] - 2026-02-23

### Added
- Reverse-proxy support (`REVERSE_PROXY_TRUST`).

## [0.0.1-alpha] - 2026-02-22

### Added
- Initial public release: install / update / restore / rebuild Xen Orchestra
  from source with a self-signed certificate and a systemd service;
  configurable service user.

[Unreleased]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.10.3...HEAD
[0.10.3]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.10.2...v0.10.3
[0.10.2]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.9...v0.10.0
[0.9.9]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.8...v0.9.9
[0.9.8]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.7...v0.9.8
[0.9.7]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.6...v0.9.7
[0.9.6]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.5...v0.9.6
[0.9.5]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.0.2-alpha...v0.1.0
[0.0.2-alpha]: https://github.com/acebmxer/install_xen_orchestra/compare/v0.0.1-alpha...v0.0.2-alpha
[0.0.1-alpha]: https://github.com/acebmxer/install_xen_orchestra/releases/tag/v0.0.1-alpha
