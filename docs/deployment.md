# Deploying to a new VM (`--deploy`)

[← back to the README](../README.md)

If you don't already have a Linux VM to install into, `--deploy` builds one for
you. Run it **from your own workstation** — it is the only operation in this
script that does not run on the machine Xen Orchestra ends up on:

```bash
git clone https://github.com/acebmxer/install_xen_orchestra.git
cd install_xen_orchestra
./install-xen-orchestra.sh --deploy
```

It will ask for your pool master's address and root password, let you pick a
storage repository and network from what the pool actually has, then ask for
the VM's size, admin account (with a required password), where to clone this
repository inside the guest, and its static address. From there it:

1. Creates the VM and downloads a stock **Debian 13 cloud image** from
   `cloud.debian.org` into its disk. The download runs *on the pool master*,
   so the 3 GB never crosses your workstation's link. It is staged in
   `/var/tmp` on the pool master first (`/var/tmp/xo-image-<disk uuid>.raw`),
   which needs the image's size plus 256 MB free there, about 3.3 GB for the
   default image: the staged copy can resume a broken download and is checked
   for size and checksum before it is copied into the disk, then deleted. If
   `/var/tmp` is too small, the image is streamed straight into the disk
   instead, which needs no space on the pool master but cannot resume or
   verify the download; with `XO_DEPLOY_IMAGE_SHA512` set (see below) the
   deploy stops instead.
2. Sets the VM's **boot firmware to UEFI**, after checking the imported disk
   really carries an EFI system partition — the stock Debian cloud images do.
   An image without one gets BIOS instead, because UEFI firmware with no
   bootloader to load does not fall back, it simply fails to boot.
3. Attaches a cloud-init config drive that creates your admin user, installs a
   freshly generated SSH key, applies the static address, and clones this
   repository into the guest — either `/opt/install_xen_orchestra` or
   `/home/<admin>/install_xen_orchestra`, whichever you pick. It also attaches
   the pool's `guest-tools.iso` and installs the **XCP-ng guest agent** from it
   on the first boot, so XO reports the appliance's IP address, memory and disk
   usage and can shut it down cleanly. (The agent comes from the ISO rather
   than `apt` because Debian 13 ships no `xe-guest-utilities` package.) If the
   pool has no tools ISO you get a warning and a VM without the agent, not a
   failed deploy.
4. SSHes in and runs `--install --non-interactive`, streaming the output to
   your terminal so you see the build as it happens.
5. Verifies XO answers on `/signin`, then detaches and destroys the cloud-init
   config drive — it has served its purpose, and it holds the admin password
   hash. If the guest refuses the hot-unplug, you get the `xe` commands to
   remove it by hand rather than a failed deploy. The guest tools ISO is
   ejected at the same point; the VDI itself is left alone, since it is the
   pool's shared copy.

**Choosing the VM size**

`--deploy` offers the three sizes Vates publishes for the XOA appliance (see
[XOA VM specifications](https://docs.xen-orchestra.com/getting-started/requirements#xoa-vm-specifications)),
with what each is for:

| Size | vCPUs | RAM | For |
|---|---|---|---|
| Small (default) | 2 | 4 GB | A few pools, no backup jobs, no V2V |
| Medium | 4 | 8 GB | Backup jobs, V2V, more pools |
| Large | 8 | 16 GB | Large infrastructures with backup jobs |

Pressing Enter picks Small. Choose Custom to type your own vCPU and memory
numbers; memory must be at least 4 GB, which Vates requires for building Xen
Orchestra from source, and a smaller number is asked again. The disk size is a separate question (default 20 GB) because Vates gives
one disk figure for every size. The VM can be resized later: shut it down,
change the vCPUs and RAM, and start it again.

**Changing settings the prompts don't cover**

`--deploy` only asks about the HTTP/HTTPS ports and the git branch. Everything
else the VM is installed with — `INSTALL_DIR`, `SERVICE_USER`, `NODE_VERSION`,
SSL and backup paths — comes from a base config, and you get to see it before
anything is created on the pool:

- The base is `sample-xo-config.cfg` from the repo. If you also keep an
  `xo-config.cfg` beside the script, you are asked which of the two the VM
  should start from. (Check its paths first — they were written for whatever
  machine it came from, not a fresh Debian VM.)
- Right after the prompts, `--deploy` offers to open the generated config in
  your editor (`$EDITOR`/`$VISUAL`, else the base config's `PREFERRED_EDITOR`,
  else nano/vim/vi — including one with arguments, such as `code --wait`).
  Save and quit and the VM is built with exactly what you left there.

The edit happens on a throwaway copy in a temp directory, so neither the
tracked sample nor your own `xo-config.cfg` is modified. Changing the ports in
the editor is picked up too — the review screen, the post-install check and the
summary all follow what the file ends up saying. If the file comes back with a
port or branch the install could not use, the problem is named and the editor
reopens; nothing has been created on the pool at that point.

**Requirements**

- The pool master must have outbound internet access, and room in `/var/tmp`
  to stage the image (about 3.3 GB for the default one; see step 1 above).
- A free **static IP** — this is required, not optional. A stock Debian cloud
  image has no `xe-guest-utilities`, so the host cannot report a DHCP lease
  back and the script would have no address to install over.
- On your workstation: `ssh`, `scp`, `ssh-keygen`, and an ISO writer
  (`genisoimage` or `xorriso`). Only the ISO writer might need installing, and
  that is the sole reason `--deploy` would ask for sudo — nothing else about
  this operation touches your machine. `sshpass` is optional: with it you are
  asked for the pool master password once, without it `ssh` asks a second time.

**Afterwards** the VM contains an ordinary checkout of this repository, so
updates work there exactly as anywhere else. Log in with the SSH key you gave
the deploy (or with the password, if you allowed SSH password logins); the
summary at the end of the run prints the exact `ssh` line:

```bash
ssh <admin>@<ip>
cd <clone dir> && ./install-xen-orchestra.sh --update
```

The deploy's own temporary key is not kept — see **SSH access uses your own
key** below.

The VM clones this repository from whatever `origin` your checkout uses, so a
fork deploys itself. An SSH remote (`git@github.com:...`) is converted to the
equivalent HTTPS URL first, since the VM has none of your keys, and any
credentials embedded in an HTTPS remote are stripped rather than copied into
the guest's cloud-init data. The URL the VM will actually use is shown on the
review screen before anything is created.

**The admin account's password is required.** It is asked for during the
prompts and there is no way to skip it, because it is the credential the
finished VM is left with: the console login in XO Lite or XCP-ng Center where
no key can be offered, what `su` asks for, and what `sudo` asks for once the
deploy finishes. The minimum is 12 characters. A second prompt asks whether SSH
should accept the password too; the default is no. Hashing it needs `openssl`
(or `mkpasswd`) on your workstation — without either, the deploy stops rather
than quietly creating an account you cannot log in to.

For `--non-interactive`, supply it as `XO_DEPLOY_ADMIN_PASSWORD` (and
optionally `XO_DEPLOY_ADMIN_SSH_PWAUTH=true`). The deploy refuses to run
without it.

**SSH access uses your own key, not one this script leaves lying around.** The
deploy generates a temporary keypair because the unattended install has to
reach the guest somehow, but that key is a deployment credential, not a login:

- the private half is written only to a mode-700 temporary directory and is
  shredded and deleted when the run ends — it is never saved next to the
  script;
- its public half is removed from the VM's `authorized_keys` as the last step
  of the deploy, and the removal is *verified* by attempting a connection that
  must now fail.

So when the deploy is over, that key opens nothing. To keep SSH access, give
the deploy a public key of your own at the prompt — it offers
`~/.ssh/id_ed25519.pub` (or your ECDSA/RSA equivalent) if you have one, and
accepts any path. Press Enter to take the offered key, or type `-` for none.
Under `--non-interactive`, set `XO_DEPLOY_ADMIN_SSH_KEY` to a path or to the
key text itself.

Declining a key is supported and is the most locked-down outcome: the account
still has its password for the console, and for SSH too if you enabled password
logins. If you enabled neither, the console is the only way in — the summary
says so plainly, and tells you how to add a key afterwards.

> [!NOTE]
> Only public keys are accepted. Handing it a *private* key by mistake is
> rejected rather than embedded into the VM's cloud-init data, where it would
> be readable by anyone on the guest.

The VM is created with `SERVICE_USER=root` (the current default) and XO's
usual `admin@admin.net` / `admin` starting credentials — **changing that login
is highly recommended before putting the VM to use.** See
[Default Credentials](../README.md#default-credentials) for why this one matters more than
a typical default password.

**What the deploy hardens on its way out.** The unattended install needs
passwordless `sudo` in the guest — it runs over SSH with no terminal to answer
a password prompt — so cloud-init grants `ALL=(ALL) NOPASSWD:ALL` while it
runs. That grant is revoked when the install finishes: the rule is rewritten to
the ordinary `ALL=(ALL:ALL) ALL`, validated with `visudo` before and after, and
rolled back automatically if the resulting sudoers tree does not parse. The
summary tells you which mode the VM ended up in.

Because the admin password is now mandatory, there is always a password for
`sudo` to ask for and this step always runs. (The guard that skips it for a
passwordless account is still in the code — requiring a password from an
account that has none would lock you out of root rather than harden anything —
but a normal deploy no longer reaches it.)

The deploy also brings the guest up to its distribution's current security
patches on first boot (the stock cloud image is only patched to its build date)
and installs `unattended-upgrades` so it stays that way. Once the install is
done, the cloud-init config drive is detached and destroyed, and the copies of
the user-data that cloud-init cached inside the guest — which hold the admin
password hash — are redacted along with any occurrence in its logs.

> [!NOTE]
> Earlier versions saved the deployment key as `xo-deploy-<hostname>.key` next
> to the script. They no longer do, and any such file left over from a previous
> run is a passphraseless private key granting root-equivalent access to that
> VM. Remove its line from that VM's `~/.ssh/authorized_keys` and delete the
> file.

**Identifying a deployed appliance.** A VM created by `--deploy` is stamped
with where it came from, so you can tell later whether an appliance was built
by this script or by hand. The stamp lives in the VM's `other-config`:

| Key | Value |
| --- | --- |
| `xo_deployed_by` | `install-xen-orchestra.sh` |
| `xo_deploy_version` | the script revision that deployed it, or `unknown` outside a git checkout |
| `xo_deploy_date` | UTC ISO-8601 timestamp of the deploy |

The VM is also tagged **`xo-deployed`** and its description is set to match.
The tag is the part you can see without leaving Xen Orchestra: tags render as
chips on the VM and can be filtered on in the VM list, so searching `xo-deployed`
there lists every appliance this script deployed. `other-config` has no screen in
XO and is reachable only through the API or `xe`.

Read the keys back from the pool master:

```bash
xe vm-param-get uuid=<vm-uuid> param-name=other-config param-key=xo_deployed_by
```

Or list every appliance this script deployed:

```bash
xe vm-list params=uuid,name-label,other-config |
  grep -B2 'xo_deployed_by: install-xen-orchestra.sh'
```

Without the stamp there is nothing conclusive to go on: XAPI writes its own
generic `Installed via xe CLI` description for `xe vm-install`, and while the
deploy does correct three settings on the `Other install media` scaffolding it
builds from — `viridian=false`, `vga=std`, `videoram=8` — those are ordinary
parameters that anyone could set by hand, so they suggest provenance without
establishing it.

VMs deployed before this stamp existed do not have it, and nothing backfills
them. To mark one by hand, run the three `vm-param-set` commands against it:

```bash
xe vm-param-set uuid=<vm-uuid> other-config:xo_deployed_by='install-xen-orchestra.sh'
xe vm-param-set uuid=<vm-uuid> other-config:xo_deploy_version='unknown'
xe vm-param-set uuid=<vm-uuid> other-config:xo_deploy_date='<YYYY-MM-DDTHH:MM:SSZ>'
xe vm-param-add uuid=<vm-uuid> param-name=tags param-key='xo-deployed'
```

Note the last one is `vm-param-add`, not `vm-param-set`: tags are a set, and
`param-set` would discard any tags already on the VM.

**Verifying the pool master.** The host password you type is sent to the pool
master over SSH, so on the first connection to a host that is not yet in your
`known_hosts`, the script shows the host key fingerprint and asks you to
confirm it against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the
host's console. Once the key is known, `ssh` enforces it and no prompt appears.
For unattended runs, set `XO_DEPLOY_POOL_FINGERPRINT` to the expected SHA256
fingerprint and the deploy verifies it instead of prompting, aborting before
the password is sent if it does not match. Either way, only the key whose
fingerprint was checked is trusted for the rest of the run; a host offering any
other key is refused. `--proxy` does the same check before it sends the
password.

To deploy a different Debian release, set `XO_DEPLOY_IMAGE_VERSION` and
`XO_DEPLOY_IMAGE_RELEASE`, or point `XO_DEPLOY_IMAGE_URL` at any raw cloud
image with cloud-init installed.

The staged image is checked against the `SHA512SUMS` its origin publishes
alongside it, which is what Debian ships. A mismatch always aborts the deploy.
An origin that publishes no sums — a private mirror, say — warns and continues,
so pointing `XO_DEPLOY_IMAGE_URL` somewhere custom keeps working.

Set `XO_DEPLOY_IMAGE_SHA512` to require a specific digest instead. Like
`XO_DEPLOY_POOL_FINGERPRINT`, this makes the check mandatory: if it cannot be
performed the deploy stops rather than continuing unverified. That also rules
out the streaming import, which feeds the origin straight into the disk with no
file to hash — so a host too short on scratch space to stage the image will
refuse rather than import something it cannot check.

Note that fetching the sums over the same connection as the image is not a
detached signature. It defends against a bad mirror or a stale cache, not
against an attacker who holds the TLS session for both requests. Pin the digest
when that distinction matters to you.

## Checking a host before deploying

`--deploy` depends on XAPI behaviour that the test suite cannot exercise
without a hypervisor. If a deploy fails, or you want to check a host first,
run the probe:

```bash
./tests/probe-xapi-deploy.sh --host 192.168.1.10
```

It verifies each assumption in turn — SR and network enumeration, the pool
master's internet access, `vdi-import` from a pipe (round-tripped and
checksummed, not just exit-code checked), the `/import_raw_vdi` HTTP fallback,
and VM creation with the boot and memory parameters deploy sets. Everything it
creates is named `xo-probe-<run id>` and destroyed on exit, including on
failure; it never touches objects it did not create, and never starts a VM.

