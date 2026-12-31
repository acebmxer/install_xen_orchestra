#!/bin/bash
set -euo pipefail

# Enable debug mode if XO_DEBUG environment variable is set.
#
# xtrace prints every command with its values expanded, secrets included, so
# each function that reads or sends a password or token turns it off for its
# own duration (`local -; set +x`): load_config from the point it sources
# xo-config.cfg, the API calls, the --proxy and --deploy flows. Everything
# else is traced in full, which is why the warning below asks for a
# read-through.
if [[ "${XO_DEBUG:-0}" == "1" ]]; then
    echo "XO_DEBUG=1: tracing every command. Lines that handle passwords and tokens are left out, but read the output before posting it anywhere." >&2
    set -x
    export PS4='+ '
fi

trap 'on_script_error "$LINENO" "$BASH_COMMAND"' ERR
#
# Xen Orchestra Installation Script
# Based on: https://docs.xen-orchestra.com/install-from-sources
#
# This script installs Xen Orchestra from source with:
# - Node.js (24 by default; configurable via NODE_VERSION in xo-config.cfg)
# - Self-signed SSL certificate
# - Direct ports 80/443 (no proxy)
# - Systemd service management
# - Update functionality with backup management
# - Restore functionality from named backups
# - Rebuild functionality (fresh clone + build, preserves settings)
#

# Script directory and self-update support
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}")"
ORIGINAL_ARGS=("$@")
CONFIG_FILE="${SCRIPT_DIR}/xo-config.cfg"
SAMPLE_CONFIG="${SCRIPT_DIR}/sample-xo-config.cfg"
LATEST_CONFIG_VERSION=5

# Runtime mode flags (set via CLI flags in main())
NON_INTERACTIVE=false
RESTORE_BACKUP_FILE=""
LIST_BACKUPS_ONLY=false
DRY_RUN=false
ALLOW_EOL_DISTRO=false

# Set by begin_service_downtime while --update or --rebuild has xo-server
# stopped ("update" or "rebuild"), cleared again once the service is back up.
# LAST_BACKUP_PATH is the backup create_backup made in this run. The two commits
# are the XO commit before the run and the one it was moving to. All are read
# by report_failed_downtime at exit.
STOPPED_FOR=""
LAST_BACKUP_PATH=""
DOWNTIME_FROM_COMMIT=""
DOWNTIME_TO_COMMIT=""

# Logging flags (set via CLI flags in main())
LOG_FILE=""
JSON_LOGS=false

# Lockfile path — prevents two concurrent runs from corrupting the install
XO_LOCKFILE="/var/lock/xo-install.lock"
# File descriptor used by flock (assigned in acquire_lock)
XO_LOCK_FD=9

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Internal log dispatcher — all log_* functions funnel through here.
# Arguments: level  message
# Outputs:   ANSI human-readable line to stderr (always)
#            Plain-text line to LOG_FILE when set
#            JSON line to LOG_FILE when JSON_LOGS=true
_log() {
    local level="$1"
    local msg="$2"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Choose ANSI colour based on level
    local colour
    case "$level" in
        INFO) colour="$BLUE" ;;
        SUCCESS) colour="$GREEN" ;;
        WARNING) colour="$YELLOW" ;;
        ERROR) colour="$RED" ;;
        *) colour="$NC" ;;
    esac

    # Human-readable output to stdout
    echo -e "${colour}[${level}]${NC} ${msg}"

    # File output (plain-text or JSON)
    if [[ -n "$LOG_FILE" ]]; then
        if [[ "$JSON_LOGS" == "true" ]]; then
            # Escape backslashes and double-quotes in the message for JSON
            local json_msg="${msg//\\/\\\\}"
            json_msg="${json_msg//\"/\\\"}"
            printf '{"ts":"%s","level":"%s","msg":"%s"}\n' \
                "$ts" "$level" "$json_msg" >>"$LOG_FILE"
        else
            printf '[%s] [%s] %s\n' "$ts" "$level" "$msg" >>"$LOG_FILE"
        fi
    fi
}

log_info() {
    _log "INFO" "$1"
}

log_success() {
    _log "SUCCESS" "$1"
}

log_warning() {
    _log "WARNING" "$1"
}

log_error() {
    _log "ERROR" "$1"
}

# The script's ERR trap. Without `set -E` it fires only for a failure at the
# top level, not inside a function, so it rarely sees an update or rebuild
# fail; report_failed_downtime covers those at exit. While xo-server is
# stopped for one of them, "start the service" is the wrong advice (the
# install may be half updated), so it is left out.
on_script_error() {
    if [[ -n "$STOPPED_FOR" ]]; then
        log_error "Script failed at line $1: $2."
    else
        log_error "Script failed at line $1: $2. If the service was stopped, run: sudo systemctl start xo-server"
    fi
}

# Print the value of the variable named by $1, escaped for a double-quoted
# curl config value (curl -K). Inside double quotes curl's config parser treats
# backslash as an escape (\n, \t, \\, \"), so backslashes are doubled before
# quotes are escaped; escaping only the quotes turned "pa\ss\nword" into
# "pass", a newline and "word". Takes the variable's NAME so the secret is not
# an argument xtrace would print. Every curl config line built from a secret
# goes through this; do not add a second escaper.
curl_config_quote() {
    { set +x; } 2>/dev/null
    local value="${!1}"
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '%s' "$value"
}

# Print a curl config line carrying XO's authenticationToken cookie.
#
# Takes the NAME of the variable holding the token, never the token: a
# function's arguments are shown by xtrace. Used as `curl -K <(xo_cookie_config
# xo_token) ...` so the token reaches curl through a pipe instead of its
# command line, which any local user can read in ps or /proc/<pid>/cmdline
# while curl runs. A process substitution rather than `-K -` because some
# callers already feed the request body on stdin (--data-binary @-).
xo_cookie_config() {
    { set +x; } 2>/dev/null
    printf 'cookie = "authenticationToken=%s"\n' "$(curl_config_quote "$1")"
}

# Write xo-cli's settings file (<config home>/xo-cli/config.json) with the
# given XO URL and the token held in the variable named by $3.
#
# This is what `xo-cli register --token <token> <url>` writes -- server,
# token, allowUnauthorized, and a clientId if there is none -- but without the
# token on xo-cli's command line, which is the only place xo-cli takes it.
# xo-cli reads this file from $XDG_CONFIG_HOME (default ~/.config). Existing
# keys are kept. The file is written 0600: it holds an admin-level token.
# node is there whenever xo-cli is, which is a node program.
xo_cli_write_config() {
    local -
    set +x
    local config_home="$1" url="$2" token_var="$3" rc=0
    XO_CLI_CFG_HOME="$config_home" XO_CLI_CFG_URL="$url" XO_CLI_CFG_TOKEN="${!token_var}" \
        node -e '
const fs = require("fs"), path = require("path");
const dir = path.join(process.env.XO_CLI_CFG_HOME, "xo-cli");
const file = path.join(dir, "config.json");
let cfg = {};
try { cfg = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) {}
if (cfg.clientId === undefined) cfg.clientId = Math.random().toString(36).slice(2);
cfg.allowUnauthorized = true;
cfg.server = process.env.XO_CLI_CFG_URL;
cfg.token = process.env.XO_CLI_CFG_TOKEN;
fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
fs.writeFileSync(file, JSON.stringify(cfg), { mode: 0o600 });
fs.chmodSync(file, 0o600);
' || rc=$?
    return "$rc"
}

# Register an XO Proxy with Xen Orchestra: `xo-cli proxy.register`, but with
# the proxy's authentication token kept off the command line.
#
# xo-cli takes a method's parameters only as <name>=<value> arguments, which
# any local user can read in ps and /proc/<pid>/cmdline for as long as the
# command runs. So the same call is made with xo-lib, the library xo-cli
# itself uses, loaded from the xo-cli install and signed in with the token in
# xo-cli's settings file. The token, address and VM UUID go in through the
# environment, which other users cannot read. Arguments: the config home, the
# address ("ip:443"), the VM UUID, and the name of the variable holding the
# token. Exits non-zero, with XO's error on stderr, if the call fails.
# "Do not add a third" way of calling xo-cli with a secret: use this.
xo_cli_proxy_register() {
    local -
    set +x
    local config_home="$1" address="$2" vm_uuid="$3" token_var="$4" cli_entry rc=0
    cli_entry=$(readlink -f "$(command -v xo-cli)") || return 1
    XO_REG_ENTRY="$cli_entry" XO_REG_CFG_HOME="$config_home" XO_REG_ADDRESS="$address" \
        XO_REG_VM_UUID="$vm_uuid" XO_REG_TOKEN="${!token_var}" \
        node -e '
const fs = require("fs"), path = require("path");
const Xo = require(require("module").createRequire(process.env.XO_REG_ENTRY).resolve("xo-lib")).default;
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.XO_REG_CFG_HOME, "xo-cli", "config.json"), "utf8"));
(async () => {
  const xo = new Xo({ rejectUnauthorized: !cfg.allowUnauthorized, url: cfg.server });
  await xo.open();
  try {
    await xo.signIn({ token: cfg.token });
    await xo.call("proxy.register", {
      authenticationToken: process.env.XO_REG_TOKEN,
      address: process.env.XO_REG_ADDRESS,
      vmUuid: process.env.XO_REG_VM_UUID,
    });
  } finally {
    await xo.close();
  }
})().catch(e => { console.error(e && e.message ? e.message : String(e)); process.exit(1); });
' || rc=$?
    return "$rc"
}

# Cleanups to run when the script exits.
#
# bash keeps ONE EXIT trap: `trap a EXIT; trap b EXIT` runs only b, and
# `trap - EXIT` drops everything. The lock release, the --proxy, --deploy,
# TwinStor and template-build work directories each set their own, so when two
# ran in one pass (the menu allows it) the earlier one's cleanup never ran and
# its work directory, which holds the deploy key and pinned host key, stayed in
# /tmp. Every cleanup is registered here instead: one EXIT trap runs them all,
# last registered first. "Do not add a third" way of setting an EXIT trap: use
# these. (The one in the expect helper's heredoc is a separate process.)
EXIT_CLEANUPS=()
EXIT_STATUS=0

run_exit_cleanups() {
    # The script's exit status, kept before any cleanup runs: a cleanup that
    # needs to know whether the script failed (report_failed_downtime) reads it.
    EXIT_STATUS=$?
    local i
    for ((i = ${#EXIT_CLEANUPS[@]} - 1; i >= 0; i--)); do
        # One failing cleanup must not stop the ones before it.
        eval "${EXIT_CLEANUPS[i]}" || true
    done
}

# Run the command string $1 at exit. Registering the same string again moves
# it to the end rather than running it twice.
add_exit_cleanup() {
    remove_exit_cleanup "$1"
    EXIT_CLEANUPS+=("$1")
    trap run_exit_cleanups EXIT
}

# Forget the command string $1, for a cleanup already done by hand.
remove_exit_cleanup() {
    local c keep=()
    for c in ${EXIT_CLEANUPS[@]+"${EXIT_CLEANUPS[@]}"}; do
        [[ "$c" == "$1" ]] || keep+=("$c")
    done
    EXIT_CLEANUPS=(${keep[@]+"${keep[@]}"})
}

# --update and --rebuild stop xo-server, back the install up, then change it.
# A failure after the stop leaves XO down, and the functions they call run
# under `set -e` without an ERR trap, so nothing said so. Call
# begin_service_downtime (kind, XO commit before, XO commit it moves to) right
# after the stop and end_service_downtime once the service is running again;
# if the script exits non-zero in between, report_failed_downtime says that XO
# is stopped and how to get it back.
# (--restore stops the service too, but its own steps are the recovery.)
begin_service_downtime() {
    # A dry run stops nothing.
    [[ "$DRY_RUN" == "true" ]] && return 0
    STOPPED_FOR="$1"
    DOWNTIME_FROM_COMMIT="${2:-}"
    DOWNTIME_TO_COMMIT="${3:-}"
    # Only a backup made in this run counts.
    LAST_BACKUP_PATH=""
    add_exit_cleanup report_failed_downtime
}

end_service_downtime() {
    STOPPED_FOR=""
}

# The facts a bug report needs, printed under the failure report so the user
# can copy them with it. Every value falls back to "unknown": this runs while
# the script is already failing.
print_failure_details() {
    local installer node
    installer=$(show_version 2>/dev/null | sed -n 's/^  Version: //p') || installer=""
    node=$(node --version 2>/dev/null) || node=""
    # --update and --rebuild never read the distro themselves.
    detect_os >/dev/null 2>&1 || true
    log_info "Include this when you report the problem:"
    log_info "  Installer:         ${installer:-unknown}"
    log_info "  System:            ${OS_ID:-unknown}${OS_VERSION_ID:+ ${OS_VERSION_ID}}"
    log_info "  Node.js:           ${node:-unknown}"
    log_info "  Branch:            ${GIT_BRANCH:-unknown}"
    log_info "  XO commit before:  ${DOWNTIME_FROM_COMMIT:0:12}"
    if [[ -n "$DOWNTIME_TO_COMMIT" ]]; then
        log_info "  XO commit target:  ${DOWNTIME_TO_COMMIT:0:12}"
    fi
    log_info "  Also copy the error printed above this message."
}

report_failed_downtime() {
    [[ -n "$STOPPED_FOR" && "$EXIT_STATUS" -ne 0 ]] || return 0
    log_error "The ${STOPPED_FOR} failed, and Xen Orchestra is stopped."
    if [[ -n "$LAST_BACKUP_PATH" ]]; then
        log_error "A backup of the install as it was before this run is at: ${LAST_BACKUP_PATH}"
        # Full path: works from any directory and however the script was started.
        log_error "To go back to it, run: ${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}") --restore --backup-file $(basename "$LAST_BACKUP_PATH") --non-interactive"
        log_error "Do not just start the service: the install may be half updated."
    else
        log_error "It failed before the backup was made, so the installation has not been changed."
        log_error "Start it again with: sudo systemctl start xo-server"
    fi
    print_failure_details
}

# Acquire an exclusive lock on XO_LOCKFILE using flock.
# The lock is held on file descriptor XO_LOCK_FD for the lifetime of the
# process.  A trap ensures the lock is always released on exit/signal.
acquire_lock() {
    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would acquire lock: $XO_LOCKFILE"
        return 0
    fi

    # Create the lockfile if it doesn't exist (requires /var/lock to exist)
    if ! sudo touch "$XO_LOCKFILE" 2>/dev/null; then
        log_warning "Could not create $XO_LOCKFILE; proceeding without lock."
        return 0
    fi
    # Let only the invoking user (and root) open the lockfile for flock. It must
    # not be world-writable: any local user could otherwise hold the lock and
    # stop the installer, or overwrite the PID written into it.
    sudo chown "$(id -u):$(id -g)" "$XO_LOCKFILE" 2>/dev/null || true
    sudo chmod 600 "$XO_LOCKFILE" 2>/dev/null || true

    # Open the lockfile on fd XO_LOCK_FD
    eval "exec ${XO_LOCK_FD}>'${XO_LOCKFILE}'" 2>/dev/null || {
        log_warning "Could not open $XO_LOCKFILE for locking; proceeding without lock."
        return 0
    }

    if ! flock -n "$XO_LOCK_FD" 2>/dev/null; then
        log_error "Another instance of this script is already running."
        log_error "If you are sure no other instance is running, remove: $XO_LOCKFILE"
        exit 1
    fi

    # Write our PID into the lockfile so operators can identify the holder
    { echo "$$" >&"$XO_LOCK_FD"; } 2>/dev/null || true

    # Release the lock on any exit
    add_exit_cleanup "flock -u ${XO_LOCK_FD} 2>/dev/null || true"
}

# Explicitly release the lock (called just before exec-restart so the child
# can re-acquire it).
release_lock() {
    flock -u "$XO_LOCK_FD" 2>/dev/null || true
}

# The one yes/no prompt for the whole script: reads the terminal (/dev/tty),
# never stdin, so piped input cannot answer it. Re-asks until the user types
# y/yes or n/no; blank or garbage input is rejected, not treated as "no".
# Returns 0 for yes, 1 for no. In non-interactive mode auto-answers yes.
# Do not add a second yes/no helper or an inline `read` y/N test.
# Usage: if prompt_yes_no "Do the thing?"; then ...; fi
prompt_yes_no() {
    local message="$1"
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        log_info "Non-interactive: auto-answering yes: $message"
        return 0
    fi
    local reply
    while true; do
        echo -n "${message} [y/n]: "
        read -t 300 -r reply </dev/tty || {
            log_error "Input timeout"; exit 1
        }
        case "$reply" in
            [Yy] | [Yy][Ee][Ss]) return 0 ;;
            [Nn] | [Nn][Oo]) return 1 ;;
            *) log_warning "Please answer 'y' or 'n'." ;;
        esac
    done
}

# Execute a command, or in dry-run mode print what would be executed.
# Usage: run_cmd sudo systemctl start xo-server
run_cmd() {
    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would run: $*"
        return 0
    fi
    "$@"
}

# Check if running as root/sudo and refuse
check_not_root() {
    if [[ $EUID -eq 0 ]]; then
        log_error "=============================================="
        log_error "Do NOT run this script as root or with sudo!"
        log_error "Run as a normal user - the script will use sudo"
        log_error "internally for commands that require privileges."
        log_error "=============================================="
        exit 1
    fi
}

# Check for required commands at startup
check_required_commands() {
    local missing_commands=()

    for cmd in bash grep sed awk cut; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing_commands+=("$cmd")
        fi
    done

    if [[ ${#missing_commands[@]} -gt 0 ]]; then
        log_error "The following required commands are missing: ${missing_commands[*]}"
        exit 1
    fi
}

# Check if sudo is available and user has sudo privileges
check_sudo() {
    if ! command -v sudo >/dev/null 2>&1; then
        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            log_warning "[DRY-RUN] sudo is not installed; skipping sudo check."
            return 0
        fi
        log_error "sudo is not installed. Please install sudo first."
        exit 1
    fi

    # `sudo -n true` first: `sudo -v` alone asks for a password unless every
    # sudoers rule matching the user is NOPASSWD, so an account in the
    # sudo/wheel group with a NOPASSWD:ALL rule added (the unattended cron
    # setup) still failed here. `sudo -v` stays as the fallback so an
    # interactive run is prompted for its password as before.
    if ! sudo -n true >/dev/null 2>&1 && ! sudo -v >/dev/null 2>&1; then
        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            log_warning "[DRY-RUN] No sudo privileges; skipping sudo check."
            return 0
        fi
        log_error "You need sudo privileges to run this script."
        log_error "Please ensure your user is in the sudoers file."
        exit 1
    fi
}

# Check if git is available
check_git() {
    if ! command -v git >/dev/null 2>&1; then
        log_error "git is not installed. Please install git first."
        exit 1
    fi
}

# Self-update the installation script from git.
#
# Trust note: this fetches and fast-forwards from `origin` over HTTPS (TLS
# protects the transfer, git's object hashing protects against corruption)
# but does not verify a GPG signature on the commits/tags it pulls -- there
# is currently nothing to verify them against, since this repo doesn't sign
# its commits or tags. Anyone who can push to `origin`, or sit on the path
# between this machine and it with a way to bypass TLS, can change what this
# function pulls in and immediately re-execs. Treat `origin` the same as you
# would any other unattended `git pull` you run as part of provisioning.
self_update_script() {
    # Skip self-update if XO_NO_SELF_UPDATE is set
    if [[ "${XO_NO_SELF_UPDATE:-0}" == "1" ]]; then
        return 0
    fi

    # Require git
    if ! command -v git &>/dev/null; then
        log_warning "git is not installed; skipping self-update check."
        return 0
    fi

    # Require script directory to be a git repo
    if [[ ! -d "${SCRIPT_DIR}/.git" ]]; then
        log_warning "Script directory is not a git repository; skipping self-update check."
        return 0
    fi

    log_info "Checking for script updates..."

    # Fetch latest from the current branch
    local current_branch
    current_branch=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null) || true
    current_branch="${current_branch:-main}"

    if ! git -C "$SCRIPT_DIR" fetch origin "$current_branch" 2>/dev/null; then
        log_warning "Could not check for script updates (network unavailable?)."
        return 0
    fi

    # Record current HEAD
    local before after
    before=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null)

    # Stash any local changes (tracked + untracked) so they don't block the pull.
    # This protects user config files (e.g. xo-config.cfg) from being overwritten.
    local did_stash=false
    if ! git -C "$SCRIPT_DIR" diff --quiet 2>/dev/null \
        || [[ -n "$(git -C "$SCRIPT_DIR" ls-files --others --exclude-standard 2>/dev/null)" ]]; then
        if git -C "$SCRIPT_DIR" stash push --include-untracked -m "self-update auto-stash" 2>/dev/null; then
            did_stash=true
        fi
    fi

    # Attempt fast-forward pull
    local pull_err
    if ! pull_err=$(git -C "$SCRIPT_DIR" pull --ff-only origin "$current_branch" 2>&1); then
        # Restore stashed changes before prompting
        if [[ "$did_stash" == "true" ]]; then
            git -C "$SCRIPT_DIR" stash pop 2>/dev/null || true
            did_stash=false
        fi
        log_warning "Script auto-update failed: $pull_err"
        # Distinguish between file conflicts and diverged history
        if grep -qi "untracked working tree files\|would be overwritten" <<<"$pull_err"; then
            log_warning "Untracked local files conflict with incoming changes in ${SCRIPT_DIR}."
        elif grep -qi "not possible to fast-forward\|diverge" <<<"$pull_err"; then
            log_warning "Local branch has diverged from origin/${current_branch}."
        else
            log_warning "Local modifications detected in ${SCRIPT_DIR}."
        fi
        # prompt_yes_no auto-confirms under --non-interactive, which would run
        # reset --hard and clean -fd with nobody there to see the prompt. Never
        # discard local work unattended; leave the checkout alone instead.
        if [[ "$NON_INTERACTIVE" == "true" ]]; then
            log_warning "Non-interactive: not resetting ${SCRIPT_DIR}, as local changes would be lost."
            log_warning "Self-update skipped. Continuing with current version."
            return 0
        fi
        if ! prompt_yes_no "Reset to origin/${current_branch}? Local changes will be lost."; then
            log_warning "Self-update skipped. Continuing with current version."
            return 0
        fi
        git -C "$SCRIPT_DIR" checkout "$current_branch" 2>/dev/null
        git -C "$SCRIPT_DIR" reset --hard "origin/${current_branch}" 2>/dev/null
        git -C "$SCRIPT_DIR" clean -fd 2>/dev/null
        if [[ "$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null)" != "$(git -C "$SCRIPT_DIR" rev-parse "origin/${current_branch}" 2>/dev/null)" ]]; then
            log_warning "Unable to auto-resolve. Continuing with current version."
            return 0
        fi
        log_success "Reset to origin/${current_branch}."
    fi

    # Restore stashed local changes (e.g. xo-config.cfg) after a successful pull
    if [[ "$did_stash" == "true" ]]; then
        if ! git -C "$SCRIPT_DIR" stash pop 2>/dev/null; then
            log_warning "Could not restore local changes automatically."
            log_warning "Your changes are saved in 'git stash'. Run 'git -C ${SCRIPT_DIR} stash pop' to recover them."
        fi
    fi

    after=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null)

    if [[ "$before" != "$after" ]]; then
        log_success "Script updated to $(git -C "$SCRIPT_DIR" rev-parse --short HEAD). Restarting..."
        release_lock
        exec bash "$SCRIPT_PATH" "${ORIGINAL_ARGS[@]}"
    else
        log_info "Script is already up to date."
    fi
    return 0
}

# Check if systemctl is available
check_systemctl() {
    if ! command -v systemctl >/dev/null 2>&1; then
        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            log_warning "[DRY-RUN] systemctl is not available; skipping systemd check."
            return 0
        fi
        log_error "systemctl is not available. This script requires systemd."
        exit 1
    fi
}

# Load configuration
load_config() {
    # Check if config file exists, if not copy from sample
    if [[ ! -f "$CONFIG_FILE" ]]; then
        if [[ -f "$SAMPLE_CONFIG" ]]; then
            log_info "Configuration file not found. Creating from sample..."
            cp "$SAMPLE_CONFIG" "$CONFIG_FILE"
            log_success "Created $CONFIG_FILE from sample-xo-config.cfg"
            log_info "Please review the configuration before proceeding."
        else
            log_error "Neither xo-config.cfg nor sample-xo-config.cfg found!"
            exit 1
        fi
    fi

    # Validate config file ownership and permissions before sourcing
    # The config file is executed as shell code, so it must be owned by
    # the current user or root, and not writable by others.
    local CFG_OWNER CFG_PERMS
    CFG_OWNER=$(stat -c '%U' "$CONFIG_FILE" 2>/dev/null)
    CFG_PERMS=$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null)
    if [[ "$CFG_OWNER" != "$(whoami)" ]] && [[ "$CFG_OWNER" != "root" ]]; then
        log_error "Config file $CONFIG_FILE is owned by '$CFG_OWNER' — must be owned by $(whoami) or root"
        exit 1
    fi
    if [[ "${CFG_PERMS: -1}" =~ [2367] ]]; then
        log_error "Config file $CONFIG_FILE is world-writable (mode $CFG_PERMS) — refusing to source"
        exit 1
    fi

    # Source the configuration. It holds passwords and tokens, which XO_DEBUG's
    # xtrace would print line by line, so tracing stays off from here to the
    # end of this function (see the note at the top of this file).
    local -
    set +x
    source "$CONFIG_FILE"

    # Set defaults if not specified
    HTTP_PORT=${HTTP_PORT:-80}
    HTTPS_PORT=${HTTPS_PORT:-443}
    INSTALL_DIR=${INSTALL_DIR:-/opt/xen-orchestra}
    SSL_CERT_DIR=${SSL_CERT_DIR:-/etc/ssl/xo}
    SSL_CERT_FILE=${SSL_CERT_FILE:-xo-cert.pem}
    SSL_KEY_FILE=${SSL_KEY_FILE:-xo-key.pem}
    SSL_CERT_DAYS=${SSL_CERT_DAYS:-825}
    GIT_BRANCH=${GIT_BRANCH:-master}
    BACKUP_DIR=${BACKUP_DIR:-/opt/xo-backups}
    BACKUP_KEEP=${BACKUP_KEEP:-5}
    SNAPSHOT_KEEP=${SNAPSHOT_KEEP:-3}
    SNAPSHOT_RETENTION_DAYS=${SNAPSHOT_RETENTION_DAYS:-14}
    TURBO_CACHE_ENABLED=${TURBO_CACHE_ENABLED:-true}
    TWINSTOR_VERSION=${TWINSTOR_VERSION:-0.7.4}
    TWINSTOR_SHA256=${TWINSTOR_SHA256:-0122a43a1b07bb253a33e5ec1b947a0eb9490ecbc83347585eeed804c20679f4}
    NODE_VERSION=${NODE_VERSION:-24}
    SERVICE_USER=${SERVICE_USER:-root}
    DEBUG_MODE=${DEBUG_MODE:-false}
    BIND_ADDRESS=${BIND_ADDRESS:-0.0.0.0}
    REDIRECT_TO_HTTPS=${REDIRECT_TO_HTTPS:-false}
    REVERSE_PROXY_TRUST=${REVERSE_PROXY_TRUST:-false}
    PUBLIC_URL=${PUBLIC_URL:-}
    REDIS_URI=${REDIS_URI:-}
    REDIS_SOCKET=${REDIS_SOCKET:-}
    ENCRYPT_REDIS_CREDENTIALS=${ENCRYPT_REDIS_CREDENTIALS:-false}
    DISABLE_WARNINGS=${DISABLE_WARNINGS:-false}
    PREFERRED_EDITOR=${PREFERRED_EDITOR:-nano}

    # How --build-templates reaches the pool. See the comment block above
    # tpl_select_build_method for what each value does.
    TEMPLATE_BUILD_METHOD=${TEMPLATE_BUILD_METHOD:-auto}
    # Base URL of the XO instance the API path talks to. Empty is the common
    # case rather than an error: run from inside the VM this project deployed,
    # localhost is correct, and that is what tpl_api_base_url falls back to.
    XO_URL=${XO_URL:-}
    # The token for XO's API, used by both the running-task check and the
    # template builder. XO_TASK_CHECK_TOKEN is the name this had while the task
    # check was its only consumer; it is still honoured, so a config written
    # before the template builder existed keeps working untouched.
    XO_API_TOKEN=${XO_API_TOKEN:-${XO_TASK_CHECK_TOKEN:-}}
    # Update channel the --proxy instructions tell you to put the proxy on.
    # Optional and read only when --proxy prints those instructions, so it
    # needs no config migration: an existing file without it gets "latest".
    XO_PROXY_CHANNEL=${XO_PROXY_CHANNEL:-latest}

    # Migrate config schema if needed, then validate
    migrate_config "$CONFIG_FILE"
    validate_config
    check_cert_expiry
}

# Warn if the TLS certificate xo-server presents is close to expiring.
# Every operation that calls load_config() hits this, so it fires on
# --update, --restore, --rebuild, --reconfigure and --proxy without needing
# its own hook. Best-effort: a missing cert (not generated yet), a missing
# openssl, or an unparseable date all just skip the check rather than fail
# the run -- this is a nag, not a precondition.
check_cert_expiry() {
    local cert_file="${SSL_CERT_DIR}/${SSL_CERT_FILE}"
    [[ -f "$cert_file" ]] || return 0
    command -v openssl >/dev/null 2>&1 || return 0

    local end_date end_epoch now_epoch days_left
    end_date=$(openssl x509 -enddate -noout -in "$cert_file" 2>/dev/null | cut -d= -f2)
    [[ -n "$end_date" ]] || return 0
    end_epoch=$(date -d "$end_date" +%s 2>/dev/null) || return 0
    now_epoch=$(date +%s)
    days_left=$(((end_epoch - now_epoch) / 86400))

    if ((days_left < 0)); then
        log_warning "TLS certificate (${cert_file}) expired $((-days_left)) day(s) ago."
        log_warning "  Browsers and API clients will reject it outright. Regenerate: delete"
        log_warning "  the files in ${SSL_CERT_DIR} and run --reconfigure."
    elif ((days_left < 30)); then
        log_warning "TLS certificate (${cert_file}) expires in ${days_left} day(s)."
        log_warning "  Regenerate before then: delete the files in ${SSL_CERT_DIR} and run --reconfigure."
    fi
}

# Validate configuration values
validate_config() {
    local errors=()

    # Validate INSTALL_DIR
    if [[ -z "$INSTALL_DIR" ]]; then
        errors+=("INSTALL_DIR is not set")
    elif [[ "$INSTALL_DIR" != /* ]]; then
        errors+=("INSTALL_DIR must be an absolute path (starting with /)")
    fi

    # Validate ports are numeric
    if ! [[ "$HTTP_PORT" =~ ^[0-9]+$ ]]; then
        errors+=("HTTP_PORT must be a number, got: $HTTP_PORT")
    elif [[ $HTTP_PORT -lt 1 ]] || [[ $HTTP_PORT -gt 65535 ]]; then
        errors+=("HTTP_PORT must be between 1 and 65535, got: $HTTP_PORT")
    fi

    if ! [[ "$HTTPS_PORT" =~ ^[0-9]+$ ]]; then
        errors+=("HTTPS_PORT must be a number, got: $HTTPS_PORT")
    elif [[ $HTTPS_PORT -lt 1 ]] || [[ $HTTPS_PORT -gt 65535 ]]; then
        errors+=("HTTPS_PORT must be between 1 and 65535, got: $HTTPS_PORT")
    fi

    # Validate SERVICE_USER if set
    if [[ -n "$SERVICE_USER" ]]; then
        if ! [[ "$SERVICE_USER" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
            errors+=("SERVICE_USER must be a valid Linux username, got: $SERVICE_USER")
        fi
    fi

    # Validate BACKUP_KEEP is numeric
    if ! [[ "$BACKUP_KEEP" =~ ^[0-9]+$ ]]; then
        errors+=("BACKUP_KEEP must be a number, got: $BACKUP_KEEP")
    elif [[ $BACKUP_KEEP -lt 1 ]]; then
        errors+=("BACKUP_KEEP must be at least 1, got: $BACKUP_KEEP")
    fi

    # Validate SNAPSHOT_KEEP is numeric
    if ! [[ "${SNAPSHOT_KEEP:-3}" =~ ^[0-9]+$ ]]; then
        errors+=("SNAPSHOT_KEEP must be a number, got: ${SNAPSHOT_KEEP:-}")
    elif [[ ${SNAPSHOT_KEEP:-3} -lt 1 ]]; then
        errors+=("SNAPSHOT_KEEP must be at least 1, got: ${SNAPSHOT_KEEP:-}")
    fi

    # Validate SNAPSHOT_RETENTION_DAYS is numeric
    if ! [[ "${SNAPSHOT_RETENTION_DAYS:-14}" =~ ^[0-9]+$ ]]; then
        errors+=("SNAPSHOT_RETENTION_DAYS must be a number, got: ${SNAPSHOT_RETENTION_DAYS:-}")
    elif [[ ${SNAPSHOT_RETENTION_DAYS:-14} -lt 1 ]]; then
        errors+=("SNAPSHOT_RETENTION_DAYS must be at least 1, got: ${SNAPSHOT_RETENTION_DAYS:-}")
    fi

    # Validate XO_PROXY_CHANNEL is one of the proxy updater's two channels
    if [[ "${XO_PROXY_CHANNEL:-latest}" != "stable" && "${XO_PROXY_CHANNEL:-latest}" != "latest" ]]; then
        errors+=("XO_PROXY_CHANNEL must be 'stable' or 'latest', got: ${XO_PROXY_CHANNEL:-}")
    fi

    # Validate NODE_VERSION is a valid version (e.g. 22, 22.3, 22.3.1) or "lts"
    if ! [[ "$NODE_VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]] && [[ "${NODE_VERSION,,}" != "lts" ]]; then
        errors+=("NODE_VERSION must be a valid version number (e.g. 22, 22.3) or lts, got: $NODE_VERSION")
    fi

    # Validate SSL_CERT_DAYS is a sane certificate lifetime
    if ! [[ "${SSL_CERT_DAYS:-825}" =~ ^[0-9]+$ ]]; then
        errors+=("SSL_CERT_DAYS must be a number, got: ${SSL_CERT_DAYS:-}")
    elif [[ ${SSL_CERT_DAYS:-825} -lt 1 ]]; then
        errors+=("SSL_CERT_DAYS must be at least 1, got: ${SSL_CERT_DAYS:-}")
    fi

    # Validate ENCRYPT_REDIS_CREDENTIALS is a boolean
    if [[ "$ENCRYPT_REDIS_CREDENTIALS" != "true" ]] && [[ "$ENCRYPT_REDIS_CREDENTIALS" != "false" ]]; then
        errors+=("ENCRYPT_REDIS_CREDENTIALS must be true or false, got: $ENCRYPT_REDIS_CREDENTIALS")
    fi

    # Validate TURBO_CACHE_ENABLED is a boolean
    if [[ "$TURBO_CACHE_ENABLED" != "true" ]] && [[ "$TURBO_CACHE_ENABLED" != "false" ]]; then
        errors+=("TURBO_CACHE_ENABLED must be true or false, got: $TURBO_CACHE_ENABLED")
    fi

    # Validate TEMPLATE_BUILD_METHOD
    case "${TEMPLATE_BUILD_METHOD:-auto}" in
        auto | api | ssh) ;;
        *) errors+=("TEMPLATE_BUILD_METHOD must be auto, api or ssh, got: ${TEMPLATE_BUILD_METHOD:-}") ;;
    esac

    # Validate XO_URL is a URL rather than a bare host. curl is given this
    # verbatim, and a bare hostname makes it read the value as a path against
    # no host at all -- which fails as a malformed URL rather than as the
    # "you left off https://" that it actually is.
    if [[ -n "${XO_URL:-}" ]] && [[ ! "$XO_URL" =~ ^https?:// ]]; then
        errors+=("XO_URL must start with http:// or https://, got: $XO_URL")
    fi

    # Report errors if any
    if [[ ${#errors[@]} -gt 0 ]]; then
        log_error "Configuration validation failed:"
        for error in "${errors[@]}"; do
            log_error "  - $error"
        done
        exit 1
    fi
}

# Detect legacy system-level security issues from older script versions.
# Populates the global LEGACY_SYSTEM_CHANGES array.
detect_legacy_system_state() {
    LEGACY_SYSTEM_CHANGES=()
    if [[ -n "${SERVICE_USER:-}" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        local SUDOERS_FILE="/etc/sudoers.d/xo-server-${SERVICE_USER}"
        if [[ -f "$SUDOERS_FILE" ]] && grep -q "chmod\|chown\|mkdir\|SETENV" "$SUDOERS_FILE" 2>/dev/null; then
            LEGACY_SYSTEM_CHANGES+=("Sudoers: remove chmod/chown/mkdir/SETENV (keep mount/umount/findmnt per official docs)")
        fi
        if grep -qw root <<<"$(id -nG "$SERVICE_USER" 2>/dev/null)"; then
            LEGACY_SYSTEM_CHANGES+=("User: remove ${SERVICE_USER} from root group (no longer needed)")
        fi
    fi
    if [[ -f /etc/systemd/system/xo-server.service ]]; then
        if grep -q "^AmbientCapabilities=.*CAP_SYS_ADMIN" /etc/systemd/system/xo-server.service 2>/dev/null; then
            LEGACY_SYSTEM_CHANGES+=("Systemd: remove CAP_SYS_ADMIN from AmbientCapabilities (should only be in CapabilityBoundingSet)")
        fi
        if grep -q "^Group=root" /etc/systemd/system/xo-server.service 2>/dev/null; then
            LEGACY_SYSTEM_CHANGES+=("Systemd: remove Group=root and SupplementaryGroups=root")
        fi
    fi
}

# Migrate config file to the latest schema version.
# Appends CONFIG_VERSION if missing and surfaces any legacy system-level issues.
migrate_config() {
    local cfg_file="$1"
    local current_ver="${CONFIG_VERSION:-0}"

    if [[ "$current_ver" -ge "$LATEST_CONFIG_VERSION" ]]; then
        return 0
    fi

    log_info "Config schema version ${current_ver} detected; migrating to version ${LATEST_CONFIG_VERSION}..."

    # v0 → v1: no config key renames — just stamp the version and surface
    # any legacy system-level security state that reconfigure_xo() can fix.
    if [[ "$current_ver" -lt 1 ]]; then
        detect_legacy_system_state
        if [[ ${#LEGACY_SYSTEM_CHANGES[@]} -gt 0 ]]; then
            log_warning "Legacy system state detected. Run --reconfigure to apply security hardening:"
            for change in "${LEGACY_SYSTEM_CHANGES[@]}"; do
                log_warning "  - $change"
            done
        fi
        CONFIG_VERSION=1
    fi

    # v1 → v2: add PUBLIC_URL and ENCRYPT_REDIS_CREDENTIALS keys if absent.
    if [[ "$current_ver" -lt 2 ]]; then
        if ! grep -q '^[[:space:]]*PUBLIC_URL=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# Public URL advertised to external entities (e.g. XO Lite)"
                echo "# Set this when XO is behind a reverse proxy or reached via a domain name."
                echo "# Example: PUBLIC_URL=https://xo.example.com"
                echo "# PUBLIC_URL="
            } >>"$cfg_file"
        fi
        if ! grep -q '^[[:space:]]*ENCRYPT_REDIS_CREDENTIALS=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# Encrypt credentials stored in Redis at rest using AES-256-GCM (true/false)"
                echo "# Only works when XO runs as a VM on a XenServer/XCP-ng host with"
                echo "# xenstore-read/xenstore-write access — NOT on bare metal or other"
                echo "# hypervisors. Set back to false to decrypt and opt out. Default: false"
                echo "#"
                echo "# The default (false) stores XAPI credentials readably. That is expected:"
                echo "# xo-server replays them to XAPI on every reconnect, so they cannot be"
                echo "# hashed. The perimeter is localhost-bound Redis plus root on this VM."
                echo "#"
                echo "# BEFORE ENABLING: the key is split between XenStore and"
                echo "# /var/lib/xo-server/data. Losing either half while encryption is on"
                echo "# makes the records permanently undecryptable, and this script's"
                echo "# --backup does not include either half — use the passphrase-protected"
                echo "# XO config export as your recovery artifact. See the README and"
                echo "# https://docs.xen-orchestra.com/credential-encryption"
                echo "ENCRYPT_REDIS_CREDENTIALS=false"
            } >>"$cfg_file"
        fi
        CONFIG_VERSION=2
    fi

    # v2 → v3: add SSL_CERT_DAYS. Existing installs keep the certificate they
    # already have (generate_ssl_certificate never overwrites one), so this
    # only takes effect when a cert is reissued — but the key needs to be in
    # the file for anyone who goes looking for the knob.
    if [[ "$current_ver" -lt 3 ]]; then
        if ! grep -q '^[[:space:]]*SSL_CERT_DAYS=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# Validity of the generated self-signed certificate, in days."
                echo "# 825 is the ceiling most security policies inherited from the"
                echo "# CA/Browser Forum; a longer-lived certificate is a common audit"
                echo "# finding. Existing certificates are never regenerated — delete the"
                echo "# files in SSL_CERT_DIR and run --reconfigure to reissue."
                echo "SSL_CERT_DAYS=825"
            } >>"$cfg_file"
        fi
        CONFIG_VERSION=3
    fi

    # v3 -> v4: add the --build-templates keys.
    #
    # No rename happens here. XO_TASK_CHECK_TOKEN keeps working -- load_config
    # reads it when XO_API_TOKEN is unset -- so a config that already holds a
    # token for the pre-update task check needs no edit to use the API path.
    # The keys are appended commented-out so the file documents them without
    # changing any behaviour the operator did not ask for.
    if [[ "$current_ver" -lt 4 ]]; then
        if ! grep -q '^[[:space:]]*TEMPLATE_BUILD_METHOD=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# How --build-templates reaches the pool:"
                echo "#   auto  Use Xen Orchestra's API when it is reachable and"
                echo "#         authenticated; otherwise fall back to SSH on the pool"
                echo "#         master and say why. (default)"
                echo "#   api   Use the API only; fail if it is unavailable."
                echo "#   ssh   Use SSH only; never contact the API. This is how"
                echo "#         template building worked before this option existed."
                echo "#TEMPLATE_BUILD_METHOD=auto"
            } >>"$cfg_file"
        fi
        if ! grep -q '^[[:space:]]*XO_URL=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# Base URL of the Xen Orchestra instance the API path talks to."
                echo "# Leave unset when running on the XO VM itself -- localhost and"
                echo "# HTTPS_PORT are used, which is right for a --deploy install."
                echo "# Example: XO_URL=https://xo.example.com"
                echo "#XO_URL="
            } >>"$cfg_file"
        fi
        if ! grep -q '^[[:space:]]*XO_API_TOKEN=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# API token for Xen Orchestra, used by both the pre-update running-"
                echo "# task check and --build-templates. This is the current name for"
                echo "# XO_TASK_CHECK_TOKEN, which is still read when this is unset -- so"
                echo "# if you already have a token above, nothing here needs filling in."
                echo "#XO_API_TOKEN="
            } >>"$cfg_file"
        fi
        CONFIG_VERSION=4
    fi

    # v4 -> v5: add SNAPSHOT_KEEP and SNAPSHOT_RETENTION_DAYS for snapshot_xo_vm.
    #
    # Vates' own XOA updater documents a similar pre-update snapshot with a
    # "delete after 7 days on success" policy, but that isn't reliable in
    # practice -- confirmed on a real production XOA where snapshots from 11
    # and 13 days earlier were still present. So this project prunes with its
    # own deterministic pass at the end of every successful --update/--rebuild
    # instead of trusting a time-only rule to fire on its own: keep at most
    # SNAPSHOT_KEEP snapshots, and drop anything older than
    # SNAPSHOT_RETENTION_DAYS regardless of count. The defaults (3, 14 days)
    # are deliberately tighter than XO's own Health-view thresholds -- it
    # flags any VM with more than 5 snapshots, and separately flags any
    # snapshot older than 30 days -- so a default install never trips either
    # warning even if an update is skipped for a couple of weeks.
    if [[ "$current_ver" -lt 5 ]]; then
        if ! grep -q '^[[:space:]]*SNAPSHOT_KEEP=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# How many pre-update/pre-rebuild VM snapshots (see --update, --rebuild)"
                echo "# to keep. Older ones beyond this count are deleted after each"
                echo "# successful run. Kept below XO's own Health-view \"too many"
                echo "# snapshots\" threshold (>5) by default."
                echo "SNAPSHOT_KEEP=3"
            } >>"$cfg_file"
        fi
        if ! grep -q '^[[:space:]]*SNAPSHOT_RETENTION_DAYS=' "$cfg_file" 2>/dev/null; then
            {
                echo ""
                echo "# Delete a pre-update/pre-rebuild VM snapshot once it's older than"
                echo "# this many days, regardless of SNAPSHOT_KEEP. Kept below XO's own"
                echo "# Health-view \"old snapshot\" threshold (30 days) by default."
                echo "SNAPSHOT_RETENTION_DAYS=14"
            } >>"$cfg_file"
        fi
        CONFIG_VERSION=5
    fi

    # Stamp the new schema version.
    if grep -q '^[[:space:]]*CONFIG_VERSION=' "$cfg_file" 2>/dev/null; then
        sed -i "s/^[[:space:]]*CONFIG_VERSION=.*/CONFIG_VERSION=${LATEST_CONFIG_VERSION}/" "$cfg_file"
    else
        {
            echo ""
            echo "# Config schema version — do not modify manually"
            echo "CONFIG_VERSION=${LATEST_CONFIG_VERSION}"
        } >>"$cfg_file"
    fi
    CONFIG_VERSION=$LATEST_CONFIG_VERSION

    log_success "Config migrated from version ${current_ver} to ${LATEST_CONFIG_VERSION}."
}

# Detect package manager, setting PKG_MANAGER / PKG_INSTALL / PKG_UPDATE.
#
# Returns non-zero instead of exiting when nothing is recognised, so a caller
# that can carry on without installing anything -- the template build's API
# path falls back to SSH -- is not killed. detect_package_manager wraps this
# and keeps the old exit-on-failure contract for the install flows that cannot.
#
# The RPM and dpkg families were here from the start because that is what a Xen
# Orchestra *host* runs. pacman, zypper and apk were added for the workstation
# side: --build-templates and --deploy run from wherever the operator sits,
# which is as likely to be Arch, CachyOS or openSUSE as Debian.
detect_package_manager_soft() {
    if command -v apt-get &>/dev/null; then
        PKG_MANAGER="apt"
        PKG_INSTALL="sudo apt-get install -y"
        PKG_UPDATE="sudo apt-get update"
    elif command -v dnf &>/dev/null; then
        PKG_MANAGER="dnf"
        PKG_INSTALL="sudo dnf install -y"
        PKG_UPDATE="sudo dnf makecache"
    elif command -v yum &>/dev/null; then
        PKG_MANAGER="yum"
        PKG_INSTALL="sudo yum install -y"
        PKG_UPDATE="sudo yum makecache"
    elif command -v pacman &>/dev/null; then
        PKG_MANAGER="pacman"
        PKG_INSTALL="sudo pacman -S --needed --noconfirm"
        PKG_UPDATE="sudo pacman -Sy"
    elif command -v zypper &>/dev/null; then
        PKG_MANAGER="zypper"
        PKG_INSTALL="sudo zypper --non-interactive install"
        PKG_UPDATE="sudo zypper --non-interactive refresh"
    elif command -v apk &>/dev/null; then
        PKG_MANAGER="apk"
        PKG_INSTALL="sudo apk add"
        PKG_UPDATE="sudo apk update"
    else
        return 1
    fi
    return 0
}

# Detect package manager
detect_package_manager() {
    if ! detect_package_manager_soft; then
        log_error "No supported package manager found (apt, dnf, yum, pacman, zypper, apk)"
        exit 1
    fi
    log_info "Detected package manager: $PKG_MANAGER"
}

# Refresh the package lists, tolerating failure.
#
# A single broken third-party repo (a PPA with no Release file for the running
# release, say) makes apt-get update exit non-zero even though every other
# source refreshed fine. Under `set -e` that aborted the script before it could
# try the install that actually matters -- and the install usually works, since
# the package is in the lists we did manage to fetch, or already cached. So warn
# and carry on; the install is the step allowed to be fatal.
pkg_update_soft() {
    # shellcheck disable=SC2086
    if ! run_cmd $PKG_UPDATE; then
        log_warning "Refreshing the package lists failed (a broken repository, most likely)."
        log_warning "Continuing anyway -- the install below will fail if the package is unreachable."
    fi
}

# Detect OS distribution
detect_os() {
    # OS_VERSION_ID is read by check_eol_distro() below; keep it populated on
    # every path, including the failure paths, so the check never sees a stale
    # value left over from a previous call.
    if [[ -f /etc/os-release ]]; then
        if . /etc/os-release 2>/dev/null; then
            OS_ID="${ID:-unknown}"
            OS_VERSION_ID="${VERSION_ID:-unknown}"
            if [[ "$OS_ID" == "unknown" ]]; then
                log_warning "Could not determine OS ID from /etc/os-release"
            fi
        else
            log_warning "Failed to parse /etc/os-release"
            OS_ID="unknown"
            OS_VERSION_ID="unknown"
        fi
    else
        log_warning "/etc/os-release not found. OS detection may be inaccurate."
        OS_ID="unknown"
        OS_VERSION_ID="unknown"
    fi
}

# End-of-life distribution policy.
#
# Distributions whose support is ending, and when this installer stops
# accepting them. Each row is:
#
#   ID|major version|display name|upstream EOL date|removal date|upgrade advice
#
# Before the removal date a run warns and continues; from that date it refuses
# unless the operator passes --allow-eol-distro. Staging it this way means
# nobody running the release today finds their install broken without notice.
#
# The cutoff is compared as a plain YYYYMMDD integer against the local clock,
# so a machine with a badly wrong date degrades to the warning rather than to a
# hard stop.
#
# Ubuntu is dated from the end of its *free* five-year maintenance, not from
# ESM. Canonical's meta-release marks a release supported for as long as
# extended maintenance runs, which for 22.04 is 2032 -- but ESM is a paid
# Ubuntu Pro subscription, so treating it as supported would have this
# installer promise a security posture most operators do not actually have.
# The removal date is a month past the free-support end, matching the grace
# Debian 11 was given between its own EOL and removal.
#
# A row is deleted once its removal has landed and the release is genuinely
# gone; the dates live here so that is one edit rather than several.
XO_EOL_DISTROS=(
    "debian|11|Debian 11 (Bullseye)|2026-08-31|2026-10-01|Upgrade to Debian 12 or Debian 13."
    "ubuntu|22|Ubuntu 22.04 LTS (Jammy)|2027-04-30|2027-06-01|Upgrade to Ubuntu 24.04 LTS or Ubuntu 26.04 LTS."
)

# Warn on, or refuse to run on, a distribution whose support has been dropped.
# Called from install_dependencies() after detect_os() has populated OS_ID and
# OS_VERSION_ID. Returns 0 when the run may continue; exits 1 when it may not.
check_eol_distro() {
    local row id major display eol removal advice stamp today
    today="$(date +%Y%m%d 2>/dev/null || echo 00000000)"

    for row in "${XO_EOL_DISTROS[@]}"; do
        IFS='|' read -r id major display eol removal advice <<<"$row"
        [[ "$OS_ID" == "$id" && "${OS_VERSION_ID%%.*}" == "$major" ]] || continue

        stamp="${removal//-/}"

        if ((10#$today < 10#$stamp)); then
            log_warning "=============================================="
            log_warning "${display} reaches end-of-life on ${eol}"
            log_warning "and will no longer receive security updates."
            log_warning ""
            log_warning "Support for it is being removed from this"
            log_warning "installer on ${removal}. After that date this"
            log_warning "script will refuse to run on it."
            log_warning ""
            log_warning "${advice}"
            log_warning "=============================================="
            return 0
        fi

        # Past the cutoff. With the override the run continues, so say so
        # without printing the full refusal and telling the operator to pass a
        # flag they have already passed.
        if [[ "$ALLOW_EOL_DISTRO" == true ]]; then
            log_warning "=============================================="
            log_warning "${display} is no longer supported."
            log_warning "It reached end-of-life on ${eol} and support was"
            log_warning "removed from this installer on ${removal}."
            log_warning ""
            log_warning "--allow-eol-distro given; continuing anyway. This"
            log_warning "configuration is untested and unsupported."
            log_warning "=============================================="
            return 0
        fi

        log_error "=============================================="
        log_error "${display} is no longer supported."
        log_error ""
        log_error "It reached end-of-life on ${eol} and support"
        log_error "was removed from this installer on ${removal}."
        log_error "It is no longer tested, and Xen Orchestra's own"
        log_error "dependencies are unlikely to install on it."
        log_error ""
        log_error "${advice}"
        log_error ""
        log_error "To proceed anyway, at your own risk, re-run with:"
        log_error "  --allow-eol-distro"
        log_error "=============================================="

        exit 1
    done

    return 0
}

# Install system dependencies
install_dependencies() {
    log_info "Installing system dependencies..."

    detect_os
    check_eol_distro
    pkg_update_soft

    if [[ "$PKG_MANAGER" == "apt" ]]; then
        # Common packages for all Debian/Ubuntu
        local BASE_PACKAGES="apt-transport-https ca-certificates libcap2-bin curl gnupg \
            build-essential redis-server libpng-dev git python3-minimal \
            libvhdi-utils lvm2 cifs-utils nfs-common ntfs-3g openssl \
            dmidecode patch sudo"

        # Add software-properties-common for Ubuntu
        if [[ "$OS_ID" == "ubuntu" ]]; then
            BASE_PACKAGES="$BASE_PACKAGES software-properties-common"
        fi

        # Try to install libfuse2t64 (newer systems) or fall back to libfuse2
        if grep -q libfuse2t64 <<<"$(apt-cache search "^libfuse2t64" 2>/dev/null)"; then
            # shellcheck disable=SC2086
            run_cmd $PKG_INSTALL $BASE_PACKAGES libfuse2t64
        else
            log_info "libfuse2t64 not available, installing libfuse2 instead..."
            # shellcheck disable=SC2086
            run_cmd $PKG_INSTALL $BASE_PACKAGES libfuse2
        fi

    elif [[ "$PKG_MANAGER" == "dnf" ]] || [[ "$PKG_MANAGER" == "yum" ]]; then
        # Check if it's RHEL 10+ or similar where Redis is replaced by Valkey
        if [[ "$PKG_MANAGER" == "dnf" ]]; then
            # Check if Redis package exists, fall back to Valkey if not
            if grep -q "^redis" <<<"$(dnf list available 2>/dev/null)"; then
                # shellcheck disable=SC2086
                run_cmd $PKG_INSTALL redis
            else
                log_info "Redis not available, installing Valkey as replacement..."
                # EPEL and the CRB/devel repo are RHEL-family only — that is where
                # Valkey lives on RHEL/CentOS/Rocky/Alma. Fedora ships Valkey in its
                # base repositories and has neither repo, so skip them there:
                # `epel-release` errors ("No match for argument") and dnf5's
                # config-manager does not accept `--enable`.
                if [[ "$OS_ID" != "fedora" ]]; then
                    run_cmd sudo dnf install -y epel-release || true
                    run_cmd sudo dnf config-manager --enable devel || true
                fi
                # shellcheck disable=SC2086
                run_cmd $PKG_INSTALL valkey valkey-compat-redis
            fi
        else
            # shellcheck disable=SC2086
            run_cmd $PKG_INSTALL redis
        fi
        # shellcheck disable=SC2086
        run_cmd $PKG_INSTALL libpng-devel git lvm2 cifs-utils make automake gcc gcc-c++ \
            nfs-utils ntfs-3g openssl curl ca-certificates gnupg2 patch sudo dmidecode libcap fuse-libs
    fi

    log_success "System dependencies installed"
}

# Check if installed Node.js version satisfies the requirement.
# Returns 0 if installed >= required within the same major version.
# Examples:
#   version_satisfies "22.15.1" "22"     -> true  (major matches)
#   version_satisfies "22.15.1" "22.3"   -> true  (22.15 >= 22.3)
#   version_satisfies "22.1.0"  "22.3"   -> false (22.1 < 22.3)
#   version_satisfies "20.20.1" "22"     -> false (major mismatch)
version_satisfies() {
    local INSTALLED=$1
    local REQUIRED=$2

    local INST_MAJOR INST_MINOR INST_PATCH
    IFS='.' read -r INST_MAJOR INST_MINOR INST_PATCH <<<"$INSTALLED"

    local REQ_MAJOR REQ_MINOR REQ_PATCH
    IFS='.' read -r REQ_MAJOR REQ_MINOR REQ_PATCH <<<"$REQUIRED"

    # Major must match
    [[ "$INST_MAJOR" -ne "$REQ_MAJOR" ]] && return 1

    # If only major specified, major match is enough
    [[ -z "$REQ_MINOR" ]] && return 0

    # Compare minor
    [[ "${INST_MINOR:-0}" -lt "${REQ_MINOR:-0}" ]] && return 1
    [[ "${INST_MINOR:-0}" -gt "${REQ_MINOR:-0}" ]] && return 0

    # Minor matches; if no patch specified, satisfied
    [[ -z "$REQ_PATCH" ]] && return 0

    # Compare patch
    [[ "${INST_PATCH:-0}" -ge "${REQ_PATCH:-0}" ]] && return 0
    return 1
}

# Verify a downloaded Node.js tarball against the SHA-256 digest nodejs.org
# publishes for that release, the same way deploy_verify_image_checksum
# verifies template images against their origin's published checksums.
# Usage: verify_nodejs_checksum "22.3.0" "node-v22.3.0-linux-x64.tar.xz" "/path/to/file"
verify_nodejs_checksum() {
    local full_version="$1" filename="$2" file_path="$3"

    local sums_url="https://nodejs.org/dist/v${full_version}/SHASUMS256.txt"
    local sums
    sums=$(curl -fsSL --max-time 60 "$sums_url" 2>/dev/null | tr -d '\r') || true
    if [[ -z "$sums" ]]; then
        log_warning "  could not fetch ${sums_url}; skipping checksum verification."
        return 0
    fi

    # Lines are "<digest>  <name>", coreutils sha256sum format.
    local want
    want=$(awk -v f="$filename" '$2 == f { print $1; exit }' <<<"$sums")
    if [[ ! "$want" =~ ^[a-fA-F0-9]{64}$ ]]; then
        log_warning "  no published SHASUMS256.txt entry for ${filename}; skipping checksum verification."
        return 0
    fi

    local got
    got=$(sha256sum "$file_path" | awk '{print $1}')
    if [[ "${got,,}" != "${want,,}" ]]; then
        log_error "The downloaded Node.js tarball does not match its published checksum."
        log_error "  expected: ${want,,}"
        log_error "  actual:   ${got,,}"
        log_error "Refusing to install it. This is a corrupted download or the wrong"
        log_error "file; if it repeats, treat the mirror as suspect."
        return 1
    fi

    log_success "  Node.js tarball checksum verified"
    return 0
}

# Download and install a specific Node.js version from nodejs.org.
# Usage: install_nodejs_binary "22.3"
# Normalises 22.3 → v22.3.0 and downloads the linux binary tarball.
# Returns 1 if the requested version does not exist upstream.
install_nodejs_binary() {
    local VERSION=$1

    # Detect architecture
    local ARCH
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64) ARCH="x64" ;;
        aarch64 | arm64) ARCH="arm64" ;;
        armv7l) ARCH="armv7l" ;;
        *)
            log_warning "Unsupported architecture for direct download: $ARCH"
            return 1
            ;;
    esac

    # Normalise version: 22.3 -> 22.3.0
    local VER_PARTS
    IFS='.' read -ra VER_PARTS <<<"$VERSION"
    local FULL_VERSION="${VER_PARTS[0]}.${VER_PARTS[1]:-0}.${VER_PARTS[2]:-0}"

    local FILENAME="node-v${FULL_VERSION}-linux-${ARCH}.tar.xz"
    local URL="https://nodejs.org/dist/v${FULL_VERSION}/${FILENAME}"

    # Check if the exact version exists
    log_info "Checking for Node.js v${FULL_VERSION} at nodejs.org..."
    if ! curl -fsSL --head "$URL" >/dev/null 2>&1; then
        log_warning "Node.js v${FULL_VERSION} not found at nodejs.org"
        return 1
    fi

    log_info "Downloading Node.js v${FULL_VERSION}..."
    local TMP_DIR
    TMP_DIR=$(mktemp -d --tmpdir nodejs-XXXXXX)
    chmod 700 "$TMP_DIR"

    if ! curl -fsSL "$URL" -o "${TMP_DIR}/${FILENAME}"; then
        rm -rf "$TMP_DIR"
        return 1
    fi

    if ! verify_nodejs_checksum "$FULL_VERSION" "$FILENAME" "${TMP_DIR}/${FILENAME}"; then
        rm -rf "$TMP_DIR"
        return 1
    fi

    log_info "Installing Node.js v${FULL_VERSION}..."
    run_cmd sudo tar -xJf "${TMP_DIR}/${FILENAME}" --strip-components=1 -C /usr/local/
    rm -rf "$TMP_DIR"

    # Ensure /usr/local/bin is usable (create symlinks into /usr/bin so
    # scripts that reference /usr/bin/node keep working)
    if [[ ! -e /usr/bin/node ]] || [[ "$(readlink -f /usr/bin/node 2>/dev/null)" != "/usr/local/bin/node" ]]; then
        run_cmd sudo ln -sf /usr/local/bin/node /usr/bin/node
    fi
    if [[ ! -e /usr/bin/npm ]] || [[ "$(readlink -f /usr/bin/npm 2>/dev/null)" != "/usr/local/bin/npm" ]]; then
        run_cmd sudo ln -sf /usr/local/bin/npm /usr/bin/npm
    fi
    if [[ ! -e /usr/bin/npx ]] || [[ "$(readlink -f /usr/bin/npx 2>/dev/null)" != "/usr/local/bin/npx" ]]; then
        run_cmd sudo ln -sf /usr/local/bin/npx /usr/bin/npx
    fi
    if [[ -f /usr/local/bin/corepack ]] && { [[ ! -e /usr/bin/corepack ]] || [[ "$(readlink -f /usr/bin/corepack 2>/dev/null)" != "/usr/local/bin/corepack" ]]; }; then
        run_cmd sudo ln -sf /usr/local/bin/corepack /usr/bin/corepack
    fi

    # Clear npm cache — stale cache from the previously package-managed npm
    # causes "Class extends value undefined" errors when installing global packages.
    run_cmd sudo npm cache clean --force 2>/dev/null || true

    return 0
}

# Remove any existing Node.js installation (binary or package) to allow
# clean upgrades, downgrades, and switches between install methods.
remove_existing_nodejs() {
    # Remove binary-installed Node.js from /usr/local
    if [[ -x /usr/local/bin/node ]]; then
        log_info "Removing binary-installed Node.js from /usr/local..."
        run_cmd sudo rm -f /usr/local/bin/node /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
        for bin in node npm npx corepack; do
            if [[ -L /usr/bin/$bin ]] && [[ "$(readlink -f /usr/bin/$bin 2>/dev/null)" == "/usr/local/bin/$bin" ]]; then
                run_cmd sudo rm -f /usr/bin/$bin
            fi
        done
    fi

    # Remove package-managed Node.js
    if [[ "$PKG_MANAGER" == "apt" ]]; then
        if grep -q '^ii' <<<"$(dpkg -l nodejs 2>/dev/null)"; then
            log_info "Removing package-managed Node.js..."
            run_cmd sudo apt-get remove -y nodejs 2>/dev/null || true
        fi
    elif [[ "$PKG_MANAGER" == "dnf" ]] || [[ "$PKG_MANAGER" == "yum" ]]; then
        if rpm -q nodejs &>/dev/null; then
            log_info "Removing package-managed Node.js..."
            run_cmd sudo "$PKG_MANAGER" remove -y nodejs 2>/dev/null || true
        fi
    fi

    # Clean up leftover global node_modules (e.g. yarn) that prevent
    # dpkg from removing the directory cleanly. These will be
    # reinstalled after the new Node.js is in place.
    if [[ -d /usr/lib/node_modules ]]; then
        run_cmd sudo rm -rf /usr/lib/node_modules
    fi
    remove_dangling_yarn_links

    # Remove NodeSource repository entries so the new version's repo is the only one
    if [[ "$PKG_MANAGER" == "apt" ]]; then
        run_cmd sudo rm -f /etc/apt/sources.list.d/nodesource*.list 2>/dev/null || true
        run_cmd sudo rm -f /etc/apt/keyrings/nodesource.gpg 2>/dev/null || true
    elif [[ "$PKG_MANAGER" == "dnf" ]] || [[ "$PKG_MANAGER" == "yum" ]]; then
        run_cmd sudo rm -f /etc/yum.repos.d/nodesource*.repo 2>/dev/null || true
    fi
}

# Print the major version of the newest Node.js LTS line, read from the release
# index nodejs.org publishes (https://nodejs.org/dist/index.json). The index is
# newest first, one release per line, and "lts" is false for a non-LTS release
# and the codename (e.g. "Lithium") for an LTS one, so the first line with a
# codename is the newest LTS release. Returns 1 if the index cannot be read.
resolve_node_lts_major() {
    local index major
    index=$(curl -fsSL --max-time 30 https://nodejs.org/dist/index.json 2>/dev/null) || return 1
    major=$(grep -m1 '"lts":"' <<<"$index" | sed -E 's/.*"version":"v([0-9]+)\..*/\1/')
    [[ "$major" =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "$major"
}

# Turn NODE_VERSION=lts into the major version of the newest Node.js LTS line,
# so install_nodejs and detect_nodejs_drift work with a plain number. A numeric
# NODE_VERSION is left untouched. Returns 1 if the LTS line cannot be looked up.
resolve_node_version() {
    [[ "${NODE_VERSION,,}" == "lts" ]] || return 0
    local lts_major
    if ! lts_major=$(resolve_node_lts_major); then
        log_error "NODE_VERSION=lts needs the Node.js release list from nodejs.org, which could not be read."
        log_error "  Check the network, or set NODE_VERSION to a number (e.g. 24) in xo-config.cfg."
        return 1
    fi
    log_info "NODE_VERSION=lts resolved to Node.js ${lts_major} (newest LTS line on nodejs.org)"
    NODE_VERSION="$lts_major"
}

# Install Node.js to satisfy NODE_VERSION from xo-config.cfg.
#  - lts:                    resolves to the newest LTS major, then as below
#  - Major-only (e.g. 22):   installs latest 22.x via NodeSource
#  - Specific  (e.g. 22.3):  downloads exact v22.3.0 from nodejs.org;
#                             falls back to latest 22.x via NodeSource
#                             if that version doesn't exist
install_nodejs() {
    resolve_node_version || return 1

    log_info "Installing Node.js ${NODE_VERSION}..."

    NODE_MAJOR=${NODE_VERSION%%.*}

    # Check if the currently installed version already satisfies the requirement
    if command -v node >/dev/null 2>&1; then
        local CURRENT_FULL
        CURRENT_FULL=$(node -v | sed 's/^v//')
        if version_satisfies "$CURRENT_FULL" "$NODE_VERSION"; then
            log_info "Node.js ${NODE_VERSION} requirement satisfied (installed: v${CURRENT_FULL})"
            command -v npm >/dev/null 2>&1 && log_info "npm is available: $(npm -v)"
            return 0
        fi
        log_warning "Node.js v${CURRENT_FULL} is installed but does not satisfy version ${NODE_VERSION}"
    fi

    # Remove existing Node.js (binary and/or package) to ensure clean install
    remove_existing_nodejs

    # If a specific minor/patch version was requested, try a direct download first
    if [[ "$NODE_VERSION" == *.* ]]; then
        if install_nodejs_binary "$NODE_VERSION"; then
            log_success "Node.js installed: $(node -v)"
            log_success "npm installed: $(npm -v)"
            return 0
        fi
        log_warning "Falling back to latest ${NODE_MAJOR}.x via NodeSource..."
    fi

    # Install latest in the major series via NodeSource
    # Download setup script to a file first for auditability instead of piping to shell
    local NODESOURCE_SCRIPT
    NODESOURCE_SCRIPT=$(mktemp --tmpdir nodesource-setup-XXXXXX.sh)
    chmod 600 "$NODESOURCE_SCRIPT"

    if [[ "$PKG_MANAGER" == "apt" ]]; then
        local NODESOURCE_URL="https://deb.nodesource.com/setup_${NODE_MAJOR}.x"
    elif [[ "$PKG_MANAGER" == "dnf" ]] || [[ "$PKG_MANAGER" == "yum" ]]; then
        local NODESOURCE_URL="https://rpm.nodesource.com/setup_${NODE_MAJOR}.x"
    fi

    log_info "Downloading NodeSource setup script..."
    if ! curl -fsSL "$NODESOURCE_URL" -o "$NODESOURCE_SCRIPT"; then
        rm -f "$NODESOURCE_SCRIPT"
        log_error "Failed to download NodeSource setup script"
        return 1
    fi

    log_info "NodeSource setup script saved to $NODESOURCE_SCRIPT for review"
    run_cmd sudo bash "$NODESOURCE_SCRIPT"
    rm -f "$NODESOURCE_SCRIPT"

    if [[ "$PKG_MANAGER" == "apt" ]]; then
        run_cmd sudo apt-get install -y nodejs
    elif [[ "$PKG_MANAGER" == "dnf" ]] || [[ "$PKG_MANAGER" == "yum" ]]; then
        # shellcheck disable=SC2086
        run_cmd $PKG_INSTALL nodejs
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        echo "[DRY-RUN] Would verify Node.js ${NODE_VERSION} installation"
        return 0
    fi

    # Verify the installed version actually matches what we requested
    local INSTALLED_FULL
    INSTALLED_FULL=$(node -v 2>/dev/null | sed 's/^v//')
    if ! version_satisfies "$INSTALLED_FULL" "$NODE_VERSION"; then
        log_error "Node.js installation failed: expected ${NODE_VERSION}.x but got v${INSTALLED_FULL}"
        log_error "Check for conflicting Node.js installations: 'which -a node'"
        return 1
    fi

    log_success "Node.js installed: $(node -v)"
    log_success "npm installed: $(npm -v)"
}

# Remove yarn/yarnpkg symlinks whose target no longer exists. Deleting the old
# global node_modules leaves them behind, and `npm install -g yarn` then fails
# with EEXIST. Working links are left alone.
remove_dangling_yarn_links() {
    local link dir
    for dir in /usr/bin /usr/local/bin; do
        for link in "$dir/yarn" "$dir/yarnpkg"; do
            if [[ -L "$link" && ! -e "$link" ]]; then
                log_info "Removing dangling link: $link"
                run_cmd sudo rm -f "$link"
            fi
        done
    done
}

# Install Yarn
install_yarn() {
    log_info "Installing Yarn..."

    # A dangling link makes `command -v yarn` fail and then blocks npm (EEXIST).
    remove_dangling_yarn_links

    if command -v yarn >/dev/null 2>&1; then
        log_info "Yarn is already installed: $(yarn -v)"
        return 0
    fi

    # npm 11+ (shipped with Node 22+) broke `npm install -g yarn` for yarn v1.
    # Use corepack when present (Node 16-24); Node 25+ no longer ships it, so
    # those versions take the npm branch below.
    if command -v corepack >/dev/null 2>&1; then
        run_cmd sudo corepack enable
        run_cmd sudo corepack prepare yarn@stable --activate
    else
        run_cmd sudo npm install -g yarn
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        echo "[DRY-RUN] Would verify yarn installation"
        return 0
    fi

    log_success "Yarn installed: $(yarn -v)"
}

# Create service user if needed
create_service_user() {
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        if ! id "$SERVICE_USER" &>/dev/null; then
            log_info "Creating service user: $SERVICE_USER"
            run_cmd sudo useradd -r -m -s /bin/bash "$SERVICE_USER" || true
            log_success "Service user created: $SERVICE_USER"
        else
            log_info "Service user $SERVICE_USER already exists"
        fi

        # Display UID/GID for reference
        local XO_UID XO_GID
        XO_UID=$(id -u "$SERVICE_USER" 2>/dev/null || echo "unknown")
        XO_GID=$(id -g "$SERVICE_USER" 2>/dev/null || echo "unknown")
        log_info "Service user UID:GID is ${XO_UID}:${XO_GID}"
    fi
}

# Flush session tokens from Redis, preserving API tokens used by third-party integrations.
#
# XO stores two categories of tokens under xo:token:*, distinguished by the
# presence of a 'client_id' field in the token JSON:
#   - Session tokens (created at browser login) — HAVE 'client_id' (and a
#     'client' object); their 'description' holds the browser User-Agent.
#   - API tokens (created via Settings > Tokens) — have NO 'client_id'; their
#     'description' is the human-entered label (or empty).
#
# NOTE: classification is by 'client_id', NOT by 'description'. XO stores the
# User-Agent string in 'description' for session tokens, so a non-empty
# description does not mean a token is an API token — earlier versions of this
# function mis-classified every session token as an API token and never flushed
# them, leaving stale tokens that cause "had no attached entries" 401 noise.
#
# Only session tokens become invalid after an XO schema change; API tokens are
# long-lived and must survive an update so that third-party integrations,
# scripts, and the XO_TASK_CHECK_TOKEN used by this installer are not broken.
#
# Called before any xo-server restart that may involve a code change (update,
# rebuild, reconfigure) to eliminate schema-mismatched session tokens that
# would otherwise cause "Cannot destructure property 'client' of 'token'" 401s.
flush_redis_tokens() {
    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        log_info "[DRY-RUN] Would flush browser session tokens from Redis (API tokens are preserved)"
        return 0
    fi

    if ! command -v redis-cli >/dev/null 2>&1; then
        log_warning "redis-cli not found — skipping token flush"
        return 0
    fi

    if ! grep -q PONG <<<"$(timeout 5 redis-cli ping 2>/dev/null)"; then
        log_warning "Redis not responding — skipping token flush"
        return 0
    fi

    local -a token_keys
    mapfile -t token_keys < <(redis-cli KEYS "xo:token:*" 2>/dev/null)
    local total=${#token_keys[@]}

    if [[ $total -eq 0 ]]; then
        log_info "No Redis auth tokens found"
        return 0
    fi

    local deleted=0 kept=0
    for key in "${token_keys[@]}"; do
        local raw client_id description

        # Index/metadata keys (double colon in name, e.g. xo:token::indexes) are
        # Redis collection internals that map user IDs to token IDs. Delete them
        # so XO rebuilds clean indexes from the surviving tokens on restart.
        # Stale index entries pointing to deleted tokens cause:
        #   "Cannot destructure property 'client' of 'token' as it is undefined"
        if [[ "$key" == *"::"* ]]; then
            redis-cli DEL "$key" >/dev/null 2>&1
            log_info "  Deleted stale collection index: ${key}"
            continue
        fi

        raw=$(redis-cli GET "$key" 2>/dev/null)

        # Safety: if the value is empty or not valid JSON the token data may be
        # encrypted (XO upstream adds opt-in AES-256-GCM Redis encryption).
        # Preserve the token rather than misidentifying it as a session token.
        if [[ -z "$raw" ]]; then
            log_warning "  Token key ${key} has no data — skipping"
            continue
        fi
        if command -v jq >/dev/null 2>&1; then
            if ! printf '%s' "$raw" | jq empty 2>/dev/null; then
                log_warning "  Token key ${key} is not valid JSON (may be encrypted) — preserving"
                ((kept++)) || true
                continue
            fi
        fi

        # Classify by the presence of a 'client_id' field:
        #   - has client_id  -> browser session token -> flush
        #   - no  client_id  -> API token             -> preserve
        # 'description' is NOT used to classify — XO puts the User-Agent there
        # for session tokens, so it is non-empty on both kinds.
        if command -v jq >/dev/null 2>&1; then
            client_id=$(printf '%s' "$raw" | jq -r '.client_id // empty' 2>/dev/null || true)
            description=$(printf '%s' "$raw" | jq -r '.description // empty' 2>/dev/null || true)
        else
            # Fallback: detect the "client_id" key; extract description for logging.
            client_id=$(printf '%s' "$raw" | grep -o '"client_id":"[^"]*"' | sed 's/"client_id":"//;s/"//' 2>/dev/null || true)
            description=$(printf '%s' "$raw" | grep -o '"description":"[^"]*"' | sed 's/"description":"//;s/"//' 2>/dev/null || true)
        fi

        if [[ -n "$client_id" ]]; then
            redis-cli DEL "$key" >/dev/null 2>&1
            log_info "  Flushed browser session token (client_id ${client_id})"
            ((deleted++)) || true
        else
            log_info "  Preserving API token (\"${description:-no description}\")"
            ((kept++)) || true
        fi
    done

    [[ $deleted -gt 0 ]] && log_info "Flushed ${deleted} session token(s) — users will need to log in again" || true
    [[ $kept -gt 0 ]] && log_info "Preserved ${kept} API token(s) — third-party integrations unaffected" || true
    [[ $deleted -eq 0 && $kept -eq 0 ]] && log_info "No session tokens to flush" || true
}

# Scan Redis auth tokens for records that reference a user that no longer exists.
#
# Restoring an exported XO config onto a fresh instance is the common cause:
# the export is a point-in-time snapshot, so a token body can land in the new
# Redis with a user_id whose xo:user:<id> record was not restored. Calls using
# such a token fail with "[GET] ... (401)" and XO logs index inconsistencies.
#
# Note: XO's xo:token::indexes SET lists indexed *field names* (client_id,
# user_id), not token IDs — it is collection metadata and is intentionally not
# inspected here. Stale index state is cleared wholesale by flush_redis_tokens(),
# which deletes the ::indexes key so XO rebuilds it on restart.
#
# This is a non-destructive diagnostic — it only reports. Use --flush-tokens
# (or let the next update's flush_redis_tokens() run) to clear orphaned tokens.
check_orphaned_tokens() {
    if ! command -v redis-cli >/dev/null 2>&1; then
        return 0
    fi
    if ! grep -q PONG <<<"$(timeout 5 redis-cli ping 2>/dev/null)"; then
        return 0
    fi

    local orphans=0

    # Token bodies referencing a missing user.
    local -A valid_users=()
    local user_key uid
    while IFS= read -r user_key; do
        [[ "$user_key" == *"::"* ]] && continue
        uid="${user_key#xo:user:}"
        [[ "$uid" == "version" ]] && continue
        valid_users["$uid"]=1
    done < <(redis-cli KEYS "xo:user:*" 2>/dev/null)

    # Only run the user check if we actually read some users — an empty result
    # likely means a failed read, and would flag every token as a false positive.
    if [[ ${#valid_users[@]} -gt 0 ]]; then
        local -a token_keys
        mapfile -t token_keys < <(redis-cli KEYS "xo:token:*" 2>/dev/null)

        local key raw token_uid
        for key in "${token_keys[@]}"; do
            [[ "$key" == *"::"* ]] && continue
            [[ "$key" == "xo:token:version" ]] && continue

            raw=$(redis-cli GET "$key" 2>/dev/null)
            [[ -z "$raw" ]] && continue

            if command -v jq >/dev/null 2>&1; then
                printf '%s' "$raw" | jq empty 2>/dev/null || continue
                token_uid=$(printf '%s' "$raw" | jq -r '.user_id // empty' 2>/dev/null || true)
            else
                token_uid=$(printf '%s' "$raw" | grep -o '"user_id":"[^"]*"' | sed 's/"user_id":"//;s/"//' 2>/dev/null || true)
            fi

            [[ -z "$token_uid" ]] && continue
            if [[ -z "${valid_users[$token_uid]:-}" ]]; then
                log_warning "  Orphaned token ${key} references missing user ${token_uid}"
                ((orphans++)) || true
            fi
        done
    fi

    if [[ $orphans -gt 0 ]]; then
        log_warning "Found ${orphans} auth token(s) referencing users that no longer exist."
        log_warning "This is common after restoring an exported XO config onto a new instance."
        log_warning "Run '${0} --flush-tokens' to clear them and stop the log noise."
    fi
    return 0
}

# Standalone entry point for flushing stale Redis auth tokens without an update.
# flush_redis_tokens() otherwise only runs as a side effect of update/rebuild/
# reconfigure (which require a pending code change). A config restore can leave
# stale token/index records behind with no such change pending — this gives the
# user a direct way to clean them up.
flush_tokens_standalone() {
    log_info "Flushing stale Redis auth tokens..."
    printf '\n'
    check_orphaned_tokens
    flush_redis_tokens
    printf '\n'
    log_info "Restart xo-server for XO to rebuild clean token indexes:"
    log_info "  sudo systemctl restart xo-server"
    log_success "Token flush complete."
}

# Print the name of whichever redis-compatible service this distro installed,
# or nothing if there is none:
#   Debian/Ubuntu -> redis-server    RHEL/CentOS -> redis
#   Fedora / newer RHEL -> valkey (drop-in replacement for redis)
# `systemctl cat` succeeds only when the unit file actually exists, which is a
# more reliable test than grepping `list-unit-files` output.
detect_redis_service() {
    local candidate
    for candidate in redis-server redis valkey valkey-server; do
        if systemctl cat "${candidate}.service" >/dev/null 2>&1; then
            echo "$candidate"
            return 0
        fi
    done
    return 0
}

# Delete everything Redis/Valkey has stored, for --uninstall's "purge Redis
# data". The server is stopped first (it would write its data back on its next
# save) and started again afterwards. Only the contents of each data directory
# go: the directories themselves stay, because Debian's redis unit doesn't
# recreate /var/lib/redis and the server can't start without it.
#   $@  data directories (missing ones are skipped)
purge_redis_data() {
    local redis_svc
    redis_svc=$(detect_redis_service)

    if [[ -n "$redis_svc" ]]; then
        if ! run_cmd sudo systemctl stop "$redis_svc" 2>/dev/null; then
            log_warning "Could not stop ${redis_svc}; Redis data was NOT purged."
            return 0
        fi
    else
        log_warning "No redis/valkey systemd unit found; purging data files only."
    fi

    local dir
    for dir in "$@"; do
        if sudo test -d "$dir"; then
            run_cmd sudo find "$dir" -mindepth 1 -delete \
                || log_warning "Could not remove everything in ${dir}"
        fi
    done

    if [[ -n "$redis_svc" ]]; then
        run_cmd sudo systemctl start "$redis_svc" 2>/dev/null \
            || log_warning "${redis_svc} did not start again; check: sudo systemctl status ${redis_svc}"
    fi
}

# Start and enable Redis
setup_redis() {
    log_info "Setting up Redis..."

    check_systemctl

    # A redis/valkey unit may have just been installed; make sure systemd sees it
    # before we probe for it.
    run_cmd sudo systemctl daemon-reload 2>/dev/null || true

    local redis_svc
    redis_svc=$(detect_redis_service)

    if [[ -n "$redis_svc" ]]; then
        log_info "Enabling and starting ${redis_svc}.service"
        run_cmd sudo systemctl enable "$redis_svc" 2>/dev/null || true
        run_cmd sudo systemctl start "$redis_svc" 2>/dev/null || true
    else
        log_warning "No redis/valkey systemd unit found; probing for a running server anyway"
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        echo "[DRY-RUN] Would verify Redis is running"
        return 0
    fi

    # Verify the server responds. valkey-compat-redis provides a redis-cli symlink;
    # fall back to valkey-cli if only that is present.
    local redis_cli=""
    if command -v redis-cli >/dev/null 2>&1; then
        redis_cli="redis-cli"
    elif command -v valkey-cli >/dev/null 2>&1; then
        redis_cli="valkey-cli"
    fi

    if [[ -n "$redis_cli" ]] && grep -q PONG <<<"$("$redis_cli" ping 2>/dev/null)"; then
        log_success "Redis is running (${redis_svc:-server}, via ${redis_cli})"
    else
        log_error "Redis/Valkey is not running or not responding"
        log_error "  Detected service: ${redis_svc:-none found}"
        log_error "  Inspect with: sudo systemctl status ${redis_svc:-valkey} --no-pager"
        log_error "                sudo journalctl -u ${redis_svc:-valkey} -n 30 --no-pager"
        exit 1
    fi
}

# Clone or update Xen Orchestra repository
clone_repository() {
    log_info "Setting up Xen Orchestra repository..."

    if [[ -d "$INSTALL_DIR" ]]; then
        log_info "Installation directory exists. Use --update to update."
        return 0
    fi

    run_cmd sudo mkdir -p "$(dirname "$INSTALL_DIR")"

    log_info "Cloning Xen Orchestra (branch: $GIT_BRANCH)..."
    run_cmd sudo git clone -b "$GIT_BRANCH" https://github.com/vatesfr/xen-orchestra "$INSTALL_DIR"

    # Set ownership if service user is defined
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
        run_cmd sudo chmod -R o-rwx "$INSTALL_DIR"
    fi

    log_success "Repository cloned to $INSTALL_DIR"
}

# Build Xen Orchestra
# Ensure swap space exists to prevent OOM during builds
ensure_swap_space() {
    local MIN_SWAP_MB=2048
    local SWAP_FILE="/swapfile"

    # Check current swap
    local CURRENT_SWAP
    # Fall back to 0 if free/awk is unavailable (e.g. minimal images without
    # procps-ng) so a missing command can't abort the script under `set -e`.
    CURRENT_SWAP=$(free -m | awk '/^Swap:/ {print $2}') || CURRENT_SWAP=0

    # free -m reports slightly less than the file size (mkswap header + MB
    # rounding): a 2048MB swap file shows as 2047MB. Tolerate a small shortfall
    # so the swap file isn't deleted and recreated on every run.
    if [[ $CURRENT_SWAP -ge $((MIN_SWAP_MB - 16)) ]]; then
        log_info "Sufficient swap space available: ${CURRENT_SWAP}MB"
        return 0
    fi

    log_warning "Insufficient swap space (${CURRENT_SWAP}MB). Creating ${MIN_SWAP_MB}MB swap file..."

    # Check if swap file already exists
    if [[ -f "$SWAP_FILE" ]]; then
        log_info "Removing existing swap file..."
        run_cmd sudo swapoff "$SWAP_FILE" 2>/dev/null || true
        run_cmd sudo rm -f "$SWAP_FILE"
    fi

    # Create swap file. Touch it with mode 600 *before* allocating into it --
    # fallocate/dd create the file at the process umask (typically 644,
    # world-readable) and swap contents can include sensitive process memory,
    # so a chmod after allocation leaves a window where the file is readable
    # by any local user while it's being filled.
    run_cmd sudo install -m 600 /dev/null "$SWAP_FILE"
    run_cmd sudo fallocate -l "${MIN_SWAP_MB}M" "$SWAP_FILE" 2>/dev/null || run_cmd sudo dd if=/dev/zero of="$SWAP_FILE" bs=1M count="$MIN_SWAP_MB" status=progress
    run_cmd sudo chmod 600 "$SWAP_FILE"
    run_cmd sudo mkswap "$SWAP_FILE"
    run_cmd sudo swapon "$SWAP_FILE"

    # Make it persistent across reboots
    if ! grep -q "$SWAP_FILE" /etc/fstab 2>/dev/null; then
        if [[ "$DRY_RUN" == "true" ]]; then
            echo "[DRY-RUN] Would append '$SWAP_FILE none swap sw 0 0' to /etc/fstab"
        else
            echo "$SWAP_FILE none swap sw 0 0" | sudo tee -a /etc/fstab >/dev/null
        fi
    fi

    log_success "Swap space created: ${MIN_SWAP_MB}MB"
}

# Vates' minimum RAM for building Xen Orchestra from source, quoted word for
# word in the refusal below so the user sees the requirement is theirs
# (https://docs.xen-orchestra.com/getting-started/install-from-sources).
# --deploy uses the same figure as the floor for the VM it creates.
XO_BUILD_MIN_RAM_GB=4
XO_BUILD_RAM_REQUIREMENT_TEXT="In order to build xen-orchestra from sources, you will need at least 4GB of RAM."
# The kernel's MemTotal is the installed RAM minus what firmware and the kernel
# itself keep back, so a 4 GB machine reports a little under 4 GB. Accept up
# to this much below the requirement, or every 4 GB VM would be refused.
XO_BUILD_RAM_SLACK_MB=512

# Stop before anything is changed when this machine has less RAM than Vates
# requires for a build. Called at the start of every action that builds XO
# (install, update, rebuild, restore). Swap is not counted: the requirement
# is for RAM, and ensure_swap_space only keeps a 4 GB build from running out.
require_build_memory() {
    local meminfo="${XO_MEMINFO_FILE:-/proc/meminfo}"
    local total_kb=""
    total_kb=$(awk '/^MemTotal:/ {print $2}' "$meminfo" 2>/dev/null) || total_kb=""

    if [[ ! "$total_kb" =~ ^[0-9]+$ ]] || ((total_kb == 0)); then
        log_warning "Could not read this machine's RAM from ${meminfo}; skipping the ${XO_BUILD_MIN_RAM_GB} GB check."
        return 0
    fi

    local total_mb=$((total_kb / 1024))
    local floor_mb=$((XO_BUILD_MIN_RAM_GB * 1024 - XO_BUILD_RAM_SLACK_MB))
    if ((total_mb >= floor_mb)); then
        return 0
    fi

    local installed_gb
    installed_gb=$(awk -v kb="$total_kb" 'BEGIN { printf "%.1f", kb / 1048576 }')

    echo ""
    log_error "This machine does not have enough RAM to build Xen Orchestra."
    log_error "Vates: \"${XO_BUILD_RAM_REQUIREMENT_TEXT}\""
    log_error "  Required:  ${XO_BUILD_MIN_RAM_GB} GB RAM"
    log_error "  Installed: ${installed_gb} GB RAM"
    log_error "Nothing was changed. Give this machine at least ${XO_BUILD_MIN_RAM_GB} GB of RAM"
    log_error "(for a VM: shut it down, raise its memory, start it) and run this again."
    exit 1
}

# Check that every JS chunk referenced in xo-web's index.html exists on disk.
# After a Vite or build-tool version bump the chunk hashes change; if the
# Vite cache served a stale index.html the browser requests files that were
# never written, getting HTML (the SPA catch-all) instead of JS.
# Called at the end of build_xo — warns and suggests --rebuild if mismatches found.
verify_xo_web_build() {
    # XO now serves two web UIs:
    #   /    → @xen-orchestra/web/dist  (XO 6, default)
    #   /v5  → packages/xo-web/dist    (XO 5, legacy)
    # Check both; warn if either has index.html but missing JS chunks.
    # NOTE: $INSTALL_DIR is typically owned by SERVICE_USER with restrictive
    # permissions, so we use `sudo test`/`sudo grep` for filesystem checks —
    # plain bash `[[ -f ]]` would return false for an existing-but-unreadable
    # path and produce a false-positive warning.
    local -a web_dists=(
        "$INSTALL_DIR/@xen-orchestra/web/dist"
        "$INSTALL_DIR/packages/xo-web/dist"
    )

    local overall_ok=true
    for web_dist in "${web_dists[@]}"; do
        sudo test -f "${web_dist}/index.html" || continue

        local missing=0
        while IFS= read -r chunk; do
            [[ -z "$chunk" ]] && continue
            if ! sudo test -f "${web_dist}/${chunk}"; then
                log_warning "  Missing build artifact in ${web_dist}: ${chunk}"
                ((missing++)) || true
            fi
        done < <(sudo grep -o 'assets/[a-zA-Z0-9._-]*\.js' "${web_dist}/index.html" 2>/dev/null | sort -u)

        if [[ $missing -gt 0 ]]; then
            log_warning "Build verification: ${missing} JS chunk(s) missing in $(basename "$web_dist")."
            overall_ok=false
        else
            log_info "Build verification passed: $(basename "$web_dist") — all JS chunks present."
        fi
    done

    if [[ "$overall_ok" == "false" ]]; then
        log_warning "Run '--rebuild' to force a clean rebuild."
    fi

    local xo6_dist="$INSTALL_DIR/@xen-orchestra/web/dist"
    if ! sudo test -f "$xo6_dist/index.html"; then
        log_warning "XO 6 web UI artifact missing: $xo6_dist/index.html"
        log_warning "Browser will fall back to XO 5 UI at /v5 if served."
        log_info "Diagnostic — state of $xo6_dist:"
        if sudo test -d "$xo6_dist"; then
            sudo ls -la "$xo6_dist" 2>&1 | sed 's/^/    /' | while IFS= read -r line; do log_info "$line"; done
        else
            log_info "    (directory does not exist)"
        fi
        log_info "Diagnostic — state of $INSTALL_DIR/@xen-orchestra/web:"
        if sudo test -d "$INSTALL_DIR/@xen-orchestra/web"; then
            sudo ls -la "$INSTALL_DIR/@xen-orchestra/web" 2>&1 | sed 's/^/    /' | while IFS= read -r line; do log_info "$line"; done
        else
            log_info "    (directory does not exist)"
        fi
        log_warning "Run '--rebuild' to force a clean rebuild if this persists."
    fi
}

# Write an untracked packages/xo-web/turbo.json adding GIT_HEAD to the cache
# key of xo-web's build task (see the rationale in build_xo).  Untracked files
# survive the `git checkout .` and `git checkout -B` in update_xo, and the
# script never runs `git clean`, so this persists across updates.  Written
# idempotently so it doesn't churn xo-web's package hash on every build.
pin_xo_web_cache_key() {
    local xo_web_dir="$INSTALL_DIR/packages/xo-web"
    sudo test -d "$xo_web_dir" || return 0

    local cfg="$xo_web_dir/turbo.json"
    # "extends": ["//"] is required of every package-level turbo.json; "tasks"
    # is the turbo 2 spelling of what turbo 1 called "pipeline".
    local desired='{"extends":["//"],"tasks":{"build":{"env":["GIT_HEAD"]}}}'

    if [[ "$(sudo cat "$cfg" 2>/dev/null)" == "$desired" ]]; then
        return 0
    fi

    if printf '%s\n' "$desired" | sudo -u "${SERVICE_USER:-root}" tee "$cfg" >/dev/null 2>&1; then
        log_info "Pinned xo-web's build cache key to the checked-out commit"
    else
        log_warning "Could not write $cfg — the XO 5 About page may report a stale commit"
    fi
}

# Usage: build_xo [clean]
# If "clean" is passed, turbo cache will be cleared first
build_xo() {
    local CLEAN_BUILD="${1:-}"

    log_info "Building Xen Orchestra (this may take a while)..."

    # Ensure swap space exists to prevent OOM
    ensure_swap_space

    # Clear turbo cache if clean build requested.  Turbo 2 keeps the filesystem
    # cache in .turbo/cache; node_modules/.cache/turbo is the turbo 1 location,
    # removed only so a downgrade can't resurrect a stale cache.
    if [[ "$CLEAN_BUILD" == "clean" ]]; then
        log_info "Clearing build cache for clean rebuild..."
        if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
            run_cmd sudo -u "$SERVICE_USER" rm -rf "$INSTALL_DIR/node_modules/.cache/turbo" 2>/dev/null || true
            run_cmd sudo -u "$SERVICE_USER" rm -rf "$INSTALL_DIR/.turbo" 2>/dev/null || true
            run_cmd sudo -u "$SERVICE_USER" rm -rf "$INSTALL_DIR/node_modules/.vite" 2>/dev/null || true
            run_cmd sudo -u "$SERVICE_USER" rm -rf "$INSTALL_DIR/packages/xo-web/node_modules/.vite" 2>/dev/null || true
            run_cmd sudo -u "$SERVICE_USER" rm -rf "$INSTALL_DIR/@xen-orchestra/web/node_modules/.vite" 2>/dev/null || true
        else
            run_cmd sudo rm -rf "$INSTALL_DIR/node_modules/.cache/turbo" 2>/dev/null || true
            run_cmd sudo rm -rf "$INSTALL_DIR/.turbo" 2>/dev/null || true
            run_cmd sudo rm -rf "$INSTALL_DIR/node_modules/.vite" 2>/dev/null || true
            run_cmd sudo rm -rf "$INSTALL_DIR/packages/xo-web/node_modules/.vite" 2>/dev/null || true
            run_cmd sudo rm -rf "$INSTALL_DIR/@xen-orchestra/web/node_modules/.vite" 2>/dev/null || true
        fi
    fi

    # Calculate available memory (RAM + swap) and set build limits to prevent OOM
    local TOTAL_RAM_MB TOTAL_SWAP_MB
    # Fall back to 0 if free/awk is unavailable so a missing command can't abort
    # the build under `set -e`; 0 simply selects the conservative low-memory path.
    TOTAL_RAM_MB=$(free -m | awk '/^Mem:/ {print $2}') || TOTAL_RAM_MB=0
    TOTAL_SWAP_MB=$(free -m | awk '/^Swap:/ {print $2}') || TOTAL_SWAP_MB=0
    local TOTAL_MEM_MB=$((TOTAL_RAM_MB + TOTAL_SWAP_MB))

    local NODE_HEAP_SIZE
    local TURBO_CONCURRENCY
    if [[ $TOTAL_MEM_MB -lt 6144 ]]; then
        # Low memory: conservative settings
        NODE_HEAP_SIZE=1536
        TURBO_CONCURRENCY=1
        log_warning "Low memory detected (${TOTAL_RAM_MB}MB RAM + ${TOTAL_SWAP_MB}MB swap). Limiting build concurrency to 1."
    elif [[ $TOTAL_MEM_MB -lt 10240 ]]; then
        # Moderate memory: limit concurrency
        NODE_HEAP_SIZE=3072
        TURBO_CONCURRENCY=2
        log_info "Moderate memory detected (${TOTAL_RAM_MB}MB RAM + ${TOTAL_SWAP_MB}MB swap). Limiting build concurrency to 2."
    else
        # Plenty of memory
        NODE_HEAP_SIZE=4096
        TURBO_CONCURRENCY=""
    fi

    local NODE_OPTIONS="--max-old-space-size=$NODE_HEAP_SIZE"
    # Local cache lets `--update` reuse unchanged packages' build output
    # instead of rebuilding all 25 every time. `clean` builds (--rebuild)
    # wipe the cache directory before this runs, so they still get a fully
    # fresh build regardless of this setting. Remote is left off since no
    # TURBO_TOKEN/TURBO_TEAM is configured. Controlled by
    # TURBO_CACHE_ENABLED in xo-config.cfg (default: true).
    local TURBO_CACHE="remote:r"
    if [[ "${TURBO_CACHE_ENABLED:-true}" == "true" ]]; then
        TURBO_CACHE="local:rw"
    fi
    # Concurrency must go through the TURBO_CONCURRENCY env var, not
    # `yarn build --concurrency=N`: yarn 1 appends extra args to the END of the
    # script string, and upstream's build script now ends with
    # `&& yarn build:doc`, so a flag would cascade into `docusaurus build`
    # (which rejects it) while turbo itself would never see the limit.
    local BUILD_ENV="NODE_OPTIONS='$NODE_OPTIONS' TURBO_CACHE='$TURBO_CACHE'"
    if [[ -n "$TURBO_CONCURRENCY" ]]; then
        BUILD_ENV="$BUILD_ENV TURBO_CONCURRENCY='$TURBO_CONCURRENCY'"
    fi

    # xo-web bakes the checked-out commit into its bundle at build time:
    #   "build": "GIT_HEAD=$(git rev-parse HEAD) NODE_ENV=production gulp build"
    # and src/xo-app/about/index.js does `const COMMIT_ID = process.env.GIT_HEAD`,
    # which loose-envify inlines as a string literal into dist/index.js.
    #
    # Turbo hashes a package's *files*, not the checked-out commit, and GIT_HEAD
    # is computed by the shell inside that script — after turbo has already
    # decided hit vs. miss.  So an update whose diff doesn't touch
    # packages/xo-web/ gets a cache hit and restores a dist carrying the
    # PREVIOUS commit.  The XO 5 About page then reports the old commit and
    # keeps claiming you're behind master after a successful update.
    #
    # Fix: hand turbo GIT_HEAD explicitly and, via an untracked package-level
    # turbo.json, tell it to fold that value into the cache key for xo-web's
    # build task only.  The commit changes on every update, so xo-web rebuilds
    # every time while the other ~34 tasks stay cached.  Scoping it to xo-web
    # matters: `turbo run build --filter xo-web --force` would also force
    # xo-web's dependencies (--force applies to the whole run), and a
    # root-level globalEnv would bust every package.
    local XO_WEB_HEAD
    XO_WEB_HEAD=$(install_dir_git rev-parse HEAD 2>/dev/null) || XO_WEB_HEAD=""
    if [[ -n "$XO_WEB_HEAD" ]]; then
        BUILD_ENV="$BUILD_ENV GIT_HEAD='$XO_WEB_HEAD'"
        pin_xo_web_cache_key
    fi

    # Patch @xen-orchestra/rest-api's prebuild hook to call rimraf directly instead
    # of `npm run clean`.  When yarn runs the prebuild lifecycle it sets
    # npm_lifecycle_event=prebuild; npm 11 silently exits-1 when asked to run
    # another npm script while that variable is present.  Calling rimraf directly
    # avoids the npm re-entrancy check entirely.  git checkout . before each
    # update reverts this patch automatically.
    local REST_API_DIR="$INSTALL_DIR/@xen-orchestra/rest-api"
    local REST_API_PKG="$REST_API_DIR/package.json"
    if [[ -f "$REST_API_PKG" ]]; then
        local _build_user="${SERVICE_USER:-root}"
        sudo -u "$_build_user" node -e "
            const fs = require('fs');
            const p = JSON.parse(fs.readFileSync('$REST_API_PKG', 'utf8'));
            if (p.scripts && p.scripts.prebuild === 'npm run clean' && p.scripts.clean) {
                p.scripts.prebuild = p.scripts.clean;
                fs.writeFileSync('$REST_API_PKG', JSON.stringify(p, null, 2) + '\n');
            }
        " 2>/dev/null && log_info "Patched @xen-orchestra/rest-api prebuild hook for npm 11 compatibility" || true
    fi

    # Run as service user if defined
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo -u "$SERVICE_USER" bash -c "cd '$INSTALL_DIR' && $BUILD_ENV yarn && $BUILD_ENV yarn build"
    else
        run_cmd sudo bash -c "cd '$INSTALL_DIR' && $BUILD_ENV yarn && $BUILD_ENV yarn build"
    fi

    log_success "Xen Orchestra built successfully"
    verify_xo_web_build
}

# Generate self-signed SSL certificate
generate_ssl_certificate() {
    log_info "Generating self-signed SSL certificate..."

    run_cmd sudo mkdir -p "$SSL_CERT_DIR"

    if [[ -f "${SSL_CERT_DIR}/${SSL_CERT_FILE}" ]] && [[ -f "${SSL_CERT_DIR}/${SSL_KEY_FILE}" ]]; then
        log_info "SSL certificates already exist. Skipping generation."
        return 0
    fi

    local CERT_FQDN CERT_CN CERT_SAN
    CERT_FQDN=$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)
    CERT_FQDN="${CERT_FQDN:-xen-orchestra}"
    # A certificate's CN holds at most 64 characters, and openssl refuses a
    # longer one outright, so no certificate gets made. A longer name (cloud
    # VMs often have one) goes in the subjectAltName only -- which is what
    # browsers check -- and the CN takes the short host name.
    CERT_CN="$CERT_FQDN"
    CERT_SAN="DNS:${CERT_FQDN}"
    if ((${#CERT_FQDN} > 64)); then
        CERT_CN="${CERT_FQDN%%.*}"
        CERT_SAN="DNS:${CERT_FQDN},DNS:${CERT_CN}"
    fi

    # 825 days is the longest lifetime the CA/Browser Forum ever allowed for a
    # public certificate, and the ceiling most internal policies inherited. The
    # old 3650-day default outlived any reasonable key-rotation window and is
    # a standing audit finding; regenerate with --reconfigure after deleting
    # the files in SSL_CERT_DIR, or raise SSL_CERT_DAYS if you accept the risk.
    # validate_config rejects a non-numeric or zero value before this runs; the
    # fallback here only covers a caller that never loaded a config.
    local cert_days="${SSL_CERT_DAYS:-825}"
    if [[ ! "$cert_days" =~ ^[0-9]+$ ]] || ((cert_days < 1)); then
        log_warning "SSL_CERT_DAYS='${cert_days}' is not a positive number; using 825."
        cert_days=825
    fi
    if ((cert_days > 825)); then
        log_warning "SSL_CERT_DAYS=${cert_days} exceeds the 825-day maximum most policies"
        log_warning "allow for a TLS certificate. Continuing because you asked for it."
    fi

    run_cmd sudo openssl req -x509 -nodes -days "$cert_days" -newkey rsa:2048 \
        -keyout "${SSL_CERT_DIR}/${SSL_KEY_FILE}" \
        -out "${SSL_CERT_DIR}/${SSL_CERT_FILE}" \
        -subj "/CN=${CERT_CN}" \
        -addext "subjectAltName=${CERT_SAN}"

    # Set permissions
    run_cmd sudo chmod 600 "${SSL_CERT_DIR}/${SSL_KEY_FILE}"
    run_cmd sudo chmod 644 "${SSL_CERT_DIR}/${SSL_CERT_FILE}"

    # Set ownership if service user is defined
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$SSL_CERT_DIR"
    fi

    log_success "SSL certificates generated in $SSL_CERT_DIR (valid ${cert_days} days)"
}

# Configure Xen Orchestra
configure_xo() {
    log_info "Configuring Xen Orchestra..."

    local XO_CONFIG_FILE="/etc/xo-server/config.toml"

    # Redis credential encryption stores half its key in XenStore, so it only
    # works when XO runs as a guest on a XenServer/XCP-ng host.
    if [[ "$ENCRYPT_REDIS_CREDENTIALS" == "true" ]]; then
        local VIRT_TYPE
        VIRT_TYPE=$(systemd-detect-virt 2>/dev/null || echo "unknown")
        if [[ "$VIRT_TYPE" != "xen" ]]; then
            log_warning "ENCRYPT_REDIS_CREDENTIALS=true but this host does not appear to be"
            log_warning "  a XenServer/XCP-ng guest (detected virtualization: ${VIRT_TYPE})."
            log_warning "  xo-server will fail to start credential encryption without XenStore."
            log_warning "  Set ENCRYPT_REDIS_CREDENTIALS=false unless XO is an XCP-ng VM."
        else
            # Being a Xen guest is necessary but not sufficient: the guest
            # utilities that expose XenStore to userspace must also be present,
            # or xo-server cannot read/write its key half. A Xen guest without
            # them passes the virt check above and then fails at startup, so
            # check for the tools rather than just the hypervisor.
            local missing_xenstore_tools=()
            local tool
            for tool in xenstore-read xenstore-write; do
                command -v "$tool" >/dev/null 2>&1 || missing_xenstore_tools+=("$tool")
            done
            if [[ ${#missing_xenstore_tools[@]} -gt 0 ]]; then
                log_warning "ENCRYPT_REDIS_CREDENTIALS=true but the XenStore guest tools are"
                log_warning "  missing: ${missing_xenstore_tools[*]}"
                log_warning "  Install the Xen guest utilities (xe-guest-utilities on XCP-ng,"
                log_warning "  or the distro's xen-guest-utilities / xen-utils package) before"
                log_warning "  enabling encryption — without them xo-server cannot store its"
                log_warning "  half of the encryption key and credential encryption will fail."
            fi

            if [[ -n "$SERVICE_USER" && "$SERVICE_USER" != "root" ]]; then
                # On a Xen guest the xenbus device is root-only by default, so a
                # non-root xo-server cannot reach XenStore. configure_xenstore_access()
                # grants the service user access (group + udev rule) so encryption works
                # without running the whole service as root. Just note it here.
                log_info "Non-root SERVICE_USER with encryption enabled — will grant"
                log_info "  ${SERVICE_USER} XenStore access (group 'xenstore' + udev rule)."
            fi
        fi
    fi

    # Create config directory
    run_cmd sudo mkdir -p /etc/xo-server

    # Create mounts directory with proper permissions
    # Note: /run/xo-server is tmpfs and will be recreated by systemd on boot
    run_cmd sudo mkdir -p /run/xo-server/mounts
    run_cmd sudo chmod 755 /run/xo-server/mounts
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        # Only chown the directories themselves — do NOT recurse into /run/xo-server/mounts
        # since active NFS/CIFS mount points live there and chown -R would fail on them
        run_cmd sudo chown "$SERVICE_USER:$SERVICE_USER" /run/xo-server
        run_cmd sudo chown "$SERVICE_USER:$SERVICE_USER" /run/xo-server/mounts
        run_cmd sudo chmod 755 /run/xo-server/mounts
    fi

    # Create configuration file
    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would write $XO_CONFIG_FILE"
    else
        sudo tee "$XO_CONFIG_FILE" >/dev/null <<EOF
# Xen Orchestra Server Configuration
# Generated by install script

# Embedded HTTP server settings
[http]
$(if [[ -n "$PUBLIC_URL" ]]; then
            echo "# Public URL advertised to external entities (e.g. XO Lite)"
            echo "publicUrl = '$PUBLIC_URL'"
        else
            echo "# Public URL advertised to external entities (e.g. XO Lite). Set this if"
            echo "# the host IP is not reachable as-is (reverse proxy, domain name, etc.)."
            echo "#publicUrl = 'https://xo.example.com'"
        fi)
$(if [[ "$REDIRECT_TO_HTTPS" == "true" ]]; then
            echo "# Redirect all HTTP traffic to HTTPS"
            echo "redirectToHttps = true"
        fi)
$(if [[ "$REVERSE_PROXY_TRUST" != "false" ]]; then
            if [[ "$REVERSE_PROXY_TRUST" == "true" ]]; then
                echo "# Trust X-Forwarded-* headers from any reverse proxy"
                echo "useForwardedHeaders = true"
            else
                echo "# Trust X-Forwarded-* headers only from these proxy IP addresses."
                echo "# 'loopback' must stay: XO's internal proxies (e.g. /v5/api) forward to"
                echo "# xo-server through localhost and rely on it to pass the client IP on."
                echo "useForwardedHeaders = ["
                echo "  'loopback',"
                for ip in $REVERSE_PROXY_TRUST; do
                    [[ "$ip" == "loopback" ]] && continue
                    echo "  '$ip',"
                done
                echo "]"
            fi
        fi)
# HTTP listener
[[http.listen]]
hostname = '${BIND_ADDRESS}'
port = ${HTTP_PORT}

# HTTPS listener
[[http.listen]]
hostname = '${BIND_ADDRESS}'
port = ${HTTPS_PORT}
cert = "${SSL_CERT_DIR}/${SSL_CERT_FILE}"
key = "${SSL_CERT_DIR}/${SSL_KEY_FILE}"

[redis]
$(if [[ -n "$REDIS_URI" ]]; then
            echo "# Redis connection"
            echo "uri = '$REDIS_URI'"
        elif [[ -n "$REDIS_SOCKET" ]]; then
            echo "# Redis connection via Unix socket"
            echo "socket = '$REDIS_SOCKET'"
        fi)
$(if [[ "$ENCRYPT_REDIS_CREDENTIALS" == "true" ]]; then
            echo "# Encrypt credentials stored in Redis at rest (AES-256-GCM)."
            echo "# NOTE: requires XO to run as a VM on a XenServer/XCP-ng host with"
            echo "# xenstore-read/xenstore-write access — it does NOT work on bare metal"
            echo "# or non-XCP-ng hypervisors. Set ENCRYPT_REDIS_CREDENTIALS=false to disable."
            echo "#"
            echo "# WARNING: the encryption key is split between XenStore"
            echo "# (vm-data/xo-encryption-key) and /var/lib/xo-server/data/xo-encryption-key."
            echo "# If either half is lost while this is enabled, DO NOT restart xo-server:"
            echo "# it will regenerate both halves and the existing records become"
            echo "# permanently undecryptable. Keep a passphrase-protected XO config export"
            echo "# off this VM. Ref: https://docs.xen-orchestra.com/credential-encryption"
            echo "encryptCredentialDatabase = true"
        fi)

[remoteOptions]
mountsDir = '/run/xo-server/mounts'
useSudo = true
EOF
        # config.toml can hold Redis credentials (REDIS_URI) in plaintext, so it
        # must not be left at tee's default world-readable mode.
        run_cmd sudo chmod 600 "$XO_CONFIG_FILE"
    fi # end DRY_RUN check

    # Set ownership if service user is defined
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /etc/xo-server
    fi

    log_success "Configuration written to $XO_CONFIG_FILE"
}

# Create systemd service
# Print the --max-old-space-size value (MB) on the ExecStart line of the
# given xo-server unit file, or nothing if it has none or doesn't exist.
# Shared by adjust_xo_memory (shows and edits it) and create_systemd_service
# (keeps it when the unit is rewritten).
xo_service_heap_limit() {
    local service_file="$1" exec_line
    exec_line=$(grep -E '^ExecStart=' "$service_file" 2>/dev/null | head -n1) || exec_line=""
    if [[ "$exec_line" =~ --max-old-space-size=([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    fi
}

create_systemd_service() {
    log_info "Creating systemd service..."

    local NODE_PATH
    NODE_PATH=$(command -v node) || NODE_PATH=""
    local EXEC_USER="${SERVICE_USER:-root}"
    local XO_SERVER_PATH="${INSTALL_DIR}/packages/xo-server/dist/cli.mjs"
    local DEBUG_ENV=""

    # Keep a heap size set with --adjust-memory: it lives on the ExecStart
    # line this function rewrites, and losing it silently brings back the
    # out-of-memory crash it was set to fix.
    local HEAP_FLAG="" heap_mb
    heap_mb=$(xo_service_heap_limit /etc/systemd/system/xo-server.service)
    if [[ -n "$heap_mb" ]]; then
        HEAP_FLAG=" --max-old-space-size=${heap_mb}"
        log_info "Keeping the ${heap_mb} MB heap size set with --adjust-memory"
    fi

    if [[ "$DEBUG_MODE" == "true" ]]; then
        DEBUG_ENV="DEBUG=xo:main"
    fi

    # Capability hardening is only emitted for a non-root SERVICE_USER. As root,
    # CapabilityBoundingSet acts as a *ceiling* and would strip caps that root
    # normally holds (CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, ...).
    local CAP_BLOCK=""
    if [[ "$EXEC_USER" != "root" ]]; then
        CAP_BLOCK=$(cat <<'CAPEOF'

# Allow binding to privileged ports (80/443)
AmbientCapabilities=CAP_NET_BIND_SERVICE
# Bounding set: ceiling for all processes in this service tree.
# CAP_NET_BIND_SERVICE: bind to ports 80/443
# CAP_SETUID/CAP_SETGID/CAP_AUDIT_WRITE: required for sudo to function
# CAP_SYS_ADMIN: required for mount syscall (NFS/CIFS remotes)
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_AUDIT_WRITE
CAPEOF
        )
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would write /etc/systemd/system/xo-server.service"
    else
        sudo tee /etc/systemd/system/xo-server.service >/dev/null <<EOF
[Unit]
Description=Xen Orchestra Server
After=network-online.target redis.service valkey.service
Wants=network-online.target

[Service]
Type=simple
User=${EXEC_USER}
$(if [[ -n "$DEBUG_ENV" ]]; then echo "Environment=\"${DEBUG_ENV}\""; fi)
Environment="NODE_ENV=production"
WorkingDirectory=${INSTALL_DIR}/packages/xo-server
ExecStartPre=/bin/mkdir -p /run/xo-server/mounts
ExecStartPre=/bin/chmod 755 /run/xo-server/mounts
ExecStart=${NODE_PATH}${HEAP_FLAG} ${XO_SERVER_PATH}
Restart=always
RestartSec=10
SyslogIdentifier=xo-server

# Runtime directory
RuntimeDirectory=xo-server
RuntimeDirectoryMode=0755

# Resource limits: set high enough that pam_limits won't need CAP_SYS_RESOURCE
# to raise them when sudo is invoked for NFS/CIFS mount operations
LimitNOFILE=1048576
LimitMEMLOCK=infinity
${CAP_BLOCK}

[Install]
WantedBy=multi-user.target
EOF
    fi # end DRY_RUN check

    # Create data directory
    run_cmd sudo mkdir -p /var/lib/xo-server
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/xo-server
        run_cmd sudo chmod 750 /var/lib/xo-server
    fi

    # Reload systemd and enable service
    run_cmd sudo systemctl daemon-reload
    run_cmd sudo systemctl enable xo-server

    log_success "Systemd service created and enabled"
}

# Configure sudo for non-root user
# Per official docs: https://docs.xen-orchestra.com/install-from-sources
# Only mount, umount, and findmnt are required for NFS/CIFS remote operations
configure_sudo() {
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        log_info "Configuring sudo for ${SERVICE_USER} (mount/umount/findmnt)..."

        local SUDOERS_FILE="/etc/sudoers.d/xo-server-${SERVICE_USER}"

        if [[ "$DRY_RUN" == "true" ]]; then
            echo "[DRY-RUN] Would write $SUDOERS_FILE"
        else
            sudo tee "$SUDOERS_FILE" >/dev/null <<EOF
# Allow ${SERVICE_USER} to mount/unmount for XO remote storage operations
# Ref: https://docs.xen-orchestra.com/install-from-sources
${SERVICE_USER} ALL=(root) NOPASSWD: /bin/mount, /usr/bin/mount, /bin/umount, /usr/bin/umount, /bin/findmnt, /usr/bin/findmnt
EOF
        fi # end DRY_RUN check

        run_cmd sudo chmod 440 "$SUDOERS_FILE"

        log_success "Sudo configured for ${SERVICE_USER} (mount, umount, findmnt)"
    fi
}

# Grant a non-root service user access to XenStore for credential encryption.
#
# ENCRYPT_REDIS_CREDENTIALS=true makes xo-server keep half of its encryption key
# in XenStore. The guest reaches XenStore through the xenbus device, which is
# owned by root and mode 0600 by default, so a non-root xo-server cannot read or
# write it — credential encryption then fails (xo-server enters degraded mode and
# logins are rejected). XO's docs expect the xo-server process to reach XenStore
# but do not cover this OS-level permission, so we bridge that gap with least
# privilege — a dedicated 'xenstore' group plus a udev rule — rather than running
# the whole service as root. (Set SERVICE_USER=root instead if you prefer that.)
#
# Only relevant on a Xen guest with a non-root user and encryption enabled.
configure_xenstore_access() {
    [[ -n "$SERVICE_USER" && "$SERVICE_USER" != "root" ]] || return 0
    [[ "$ENCRYPT_REDIS_CREDENTIALS" == "true" ]] || return 0

    local VIRT_TYPE
    VIRT_TYPE=$(systemd-detect-virt 2>/dev/null || echo "unknown")
    if [[ "$VIRT_TYPE" != "xen" ]]; then
        # Not a Xen guest: encryption cannot work here regardless of user.
        # configure_xo() already warns about this, so there is nothing to grant.
        return 0
    fi

    log_info "Granting ${SERVICE_USER} XenStore access for credential encryption..."

    local UDEV_RULE="/etc/udev/rules.d/40-xen-xenbus-xo.rules"

    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would create group 'xenstore', add ${SERVICE_USER}, write $UDEV_RULE, and chown /var/lib/xo-server"
    else
        # Dedicated group so the service user gets xenbus access without root.
        run_cmd sudo groupadd -f xenstore
        run_cmd sudo usermod -aG xenstore "$SERVICE_USER"

        # udev rule: hand the xenbus device node to the 'xenstore' group (rw).
        # This persists the permission across reboots / device re-creation.
        sudo tee "$UDEV_RULE" >/dev/null <<'EOF'
# Allow members of the 'xenstore' group to access the Xen xenbus device so a
# non-root xo-server can read/write XenStore for credential encryption.
# Installed by install-xen-orchestra.sh when SERVICE_USER is non-root and
# ENCRYPT_REDIS_CREDENTIALS=true.
# Ref: https://docs.xen-orchestra.com/credential-encryption
#
# The xenbus device (/dev/xen/xenbus) is a 'misc' char device whose kernel
# sysname is 'xen!xenbus' (udev encodes the '/' in xen/xenbus as '!'), verified
# via: udevadm info --name=/dev/xen/xenbus -q all
SUBSYSTEM=="misc", KERNEL=="xen!xenbus", GROUP="xenstore", MODE="0660"
EOF
        run_cmd sudo chmod 644 "$UDEV_RULE"
        # Reload/trigger are best-effort: they re-apply the rule to the live
        # device, but the explicit chgrp/chmod below is what guarantees access
        # this session. Don't let a udev quirk abort the install (set -e).
        run_cmd sudo udevadm control --reload || true
        run_cmd sudo udevadm trigger --subsystem-match=misc || true

        # Apply to the currently-present device immediately so encryption works
        # this session without a reboot (the udev rule above covers reboots, and
        # this does not depend on the udev match being exact for the live node).
        if [[ -e /dev/xen/xenbus ]]; then
            run_cmd sudo chgrp xenstore /dev/xen/xenbus
            run_cmd sudo chmod 0660 /dev/xen/xenbus
        fi

        # The other half of the key lives on disk; per official docs this path
        # must be writable by the xo-server process.
        run_cmd sudo mkdir -p /var/lib/xo-server/data
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/xo-server
    fi

    log_success "XenStore access granted to ${SERVICE_USER} (group 'xenstore' + udev rule)"
    log_warning "Group membership applies on the next xo-server restart. Verify with:"
    log_warning "  sudo -u ${SERVICE_USER} xenstore-ls vm-data"
}

# Report the user the currently-installed service runs as, by reading the
# systemd unit written by the previous run. Falls back to the install
# directory's owner when the unit is absent (e.g. a partial install).
# Echoes the username, or nothing when neither source is available.
#
# Must be called before create_systemd_service rewrites the unit.
get_previous_service_user() {
    local unit="/etc/systemd/system/xo-server.service"
    local prev=""

    if [[ -f "$unit" ]]; then
        # A unit without a User= line is normal (that is what a root install
        # looks like), so grep's exit 1 must not take the script down with it:
        # under `set -e -o pipefail` the failed pipeline would abort the caller
        # before the install-directory fallback below ever runs.
        prev=$(grep -m1 '^User=' "$unit" 2>/dev/null | cut -d'=' -f2 | tr -d '[:space:]' || true)
    fi

    if [[ -z "$prev" && -d "$INSTALL_DIR" ]]; then
        prev=$(stat -c '%U' "$INSTALL_DIR" 2>/dev/null || echo "")
    fi

    echo "$prev"
}

# Remove artifacts belonging to a previous non-root SERVICE_USER after the
# config has been switched to root.
#
# Every non-root cleanup branch in update_xo/reconfigure_xo/rebuild_xo is
# guarded by [[ "$SERVICE_USER" != "root" ]], so switching to root skips them
# all and leaves the old grants in place: a sudoers file still granting
# NOPASSWD mount/umount/findmnt to an account xo-server no longer runs as, and
# a udev rule widening access to the xenbus device. Both are written by this
# script and neither means anything for root, so drop them.
#
# The account itself is reported rather than deleted — it may own unrelated
# files or be shared with something else on the host.
#
# Arguments: previous service user (may be empty; no-op if so)
cleanup_stale_service_user() {
    local prev="$1"

    # Only relevant when we are now running as root...
    [[ "${SERVICE_USER:-root}" == "root" ]] || return 0
    # ...and were previously running as somebody else.
    [[ -n "$prev" && "$prev" != "root" ]] || return 0

    local sudoers_file="/etc/sudoers.d/xo-server-${prev}"
    local udev_rule="/etc/udev/rules.d/40-xen-xenbus-xo.rules"
    local cleaned=false

    if [[ -f "$sudoers_file" ]]; then
        log_info "SERVICE_USER is now root — removing stale sudoers grant for '${prev}'..."
        run_cmd sudo rm -f "$sudoers_file"
        cleaned=true
    fi

    if [[ -f "$udev_rule" ]]; then
        log_info "Removing XenStore udev rule (root reaches XenStore directly)..."
        run_cmd sudo rm -f "$udev_rule"
        run_cmd sudo udevadm control --reload || true
        cleaned=true
    fi

    # The udev rule is only one third of what configure_xenstore_access granted.
    # The account is also in the 'xenstore' group, and the live device node was
    # chgrp'd to that group — dropping the rule alone leaves the old account
    # with XenStore access on this boot and on every boot until the node is
    # recreated. Revoke both.
    if grep -qx 'xenstore' <<<"$(id -nG "$prev" 2>/dev/null | tr ' ' '\n')"; then
        log_info "Removing '${prev}' from the 'xenstore' group..."
        run_cmd sudo gpasswd -d "$prev" xenstore >/dev/null 2>&1 || true
        cleaned=true
    fi

    if [[ -e /dev/xen/xenbus ]]; then
        local dev_group=""
        dev_group=$(stat -c '%G' /dev/xen/xenbus 2>/dev/null || echo "")
        if [[ "$dev_group" == "xenstore" ]]; then
            log_info "Restoring root-only permissions on /dev/xen/xenbus..."
            run_cmd sudo chgrp root /dev/xen/xenbus || true
            run_cmd sudo chmod 0600 /dev/xen/xenbus || true
            cleaned=true
        fi
    fi

    if [[ "$cleaned" == "true" ]]; then
        log_success "Removed leftover service-user grants for '${prev}'"
    fi

    if id "$prev" &>/dev/null; then
        log_warning "The '${prev}' account is no longer used by xo-server. It was left"
        log_warning "in place in case other files or services depend on it. Remove it"
        log_warning "manually once you are sure: sudo userdel -r ${prev}"
    fi

    return 0
}

# Open the Xen Orchestra web ports in the host firewall.
# Fedora and RHEL-family distros (RHEL/CentOS/Rocky/Alma) enable firewalld by
# default and block inbound HTTP/HTTPS; Debian/Ubuntu ship no active firewall.
# This is a no-op unless firewalld is installed AND running, so it is safe to
# call on every distro. Uses the standard firewalld workflow (a permanent rule
# for each configured port, then a reload). Re-adding an existing port is
# idempotent, so this is also safe on --reconfigure/--rebuild.
configure_firewall() {
    if ! command -v firewall-cmd >/dev/null 2>&1 || ! firewall-cmd --state >/dev/null 2>&1; then
        # No firewalld (Debian/Ubuntu) or it is not running — nothing to open.
        return 0
    fi

    log_info "Opening firewall ports ${HTTP_PORT}/tcp and ${HTTPS_PORT}/tcp (firewalld)..."
    run_cmd sudo firewall-cmd --permanent --add-port="${HTTP_PORT}/tcp"
    run_cmd sudo firewall-cmd --permanent --add-port="${HTTPS_PORT}/tcp"
    run_cmd sudo firewall-cmd --reload

    log_success "Firewall configured (firewalld): ${HTTP_PORT}/tcp and ${HTTPS_PORT}/tcp open"
}

# Run git in the install directory as the directory owner
# This avoids git's dubious ownership check regardless of SERVICE_USER
install_dir_git() {
    local DIR_OWNER
    DIR_OWNER=$(stat -c '%U' "$INSTALL_DIR" 2>/dev/null)
    sudo -u "$DIR_OWNER" git -C "$INSTALL_DIR" "$@"
}

# Get current installed commit
get_installed_commit() {
    if sudo test -d "$INSTALL_DIR/.git" 2>/dev/null; then
        install_dir_git rev-parse HEAD 2>/dev/null
    else
        echo ""
    fi
}

# Get remote commit
get_remote_commit() {
    git ls-remote https://github.com/vatesfr/xen-orchestra refs/heads/"$GIT_BRANCH" 2>/dev/null | cut -f1
}

# Refuse a GIT_BRANCH that is not a branch on the Xen Orchestra repo, before
# anything is installed, stopped or deleted. Only branches are supported: a
# tag clones as a detached HEAD, which --update cannot follow and --rebuild
# cannot re-clone. Exits on a tag, a missing branch, or no answer from GitHub.
#   $1  branch name (defaults to $GIT_BRANCH)
require_remote_branch() {
    local branch="${1:-$GIT_BRANCH}"
    local repo="https://github.com/vatesfr/xen-orchestra"
    local rc=0

    git ls-remote --exit-code --heads "$repo" "refs/heads/${branch}" >/dev/null 2>&1 || rc=$?
    ((rc == 0)) && return 0

    # --exit-code returns 2 when the remote answered but nothing matched;
    # anything else means GitHub could not be asked at all.
    if ((rc != 2)); then
        log_error "Could not reach ${repo} to check GIT_BRANCH=${branch} (network unavailable?)"
        exit 1
    fi

    rc=0
    git ls-remote --exit-code --tags "$repo" "refs/tags/${branch}" >/dev/null 2>&1 || rc=$?
    if ((rc == 0)); then
        log_error "GIT_BRANCH=${branch} is a tag. Only branches are supported."
        log_error "Set GIT_BRANCH to a branch (for example master) in xo-config.cfg."
    else
        log_error "GIT_BRANCH=${branch}: no such branch on ${repo}."
        log_error "Set GIT_BRANCH to a branch (for example master) in xo-config.cfg."
    fi
    exit 1
}

# Snapshot the XO VM itself via XO's REST API, so a bad update/rebuild can be
# rolled back from a normal VM snapshot in the UI -- the same recovery path
# as any other VM, and unlike create_backup() below, one that also covers
# the VM's disk as a whole (Redis included: pool connections, users, jobs,
# settings), not just $INSTALL_DIR.
#
# This does NOT necessarily cover ENCRYPT_REDIS_CREDENTIALS's XenStore key
# half (vm-data/xo-encryption-key): whether a XAPI VM snapshot preserves
# xenstore-data is not something either XO's or XCP-ng's docs state one way
# or the other, so it is not claimed here. Treat this the same as
# create_backup() for that purpose -- the config export documented under
# ENCRYPT_REDIS_CREDENTIALS is still the only confirmed recovery artifact
# for the key.
#
# This is this project's own safety net, not something XO's own docs ask
# for: upstream's documented update-from-sources procedure is `git pull`,
# `yarn`, `yarn build` -- no pre-update snapshot or backup step. The request
# shape here (cookie authenticationToken, POST .../actions/snapshot?sync=true,
# {"name_label": ...} body) matches docs.xen-orchestra.com/automation/restapi
# and was checked against a live instance's own swagger.json.
#
# Best-effort and silent-safe by design, same posture as check_active_xo_tasks:
# this only works when XO is itself a Xen guest (bare metal and other
# hypervisors have nothing to snapshot), needs the guest's own UUID to be
# readable, and needs the same admin-level API access the task check already
# requires. Any of those being unavailable is not an error -- it just means
# this run proceeds with the file backup only, which is what every version
# of this script has done until now.
#
# The VM's own UUID is read from /sys/hypervisor/uuid rather than via
# xenstore-read: it's a stable Linux kernel sysfs ABI (documented at
# kernel.org/doc/Documentation/ABI/stable/sysfs-hypervisor-xen, present
# since 2.6.30), needs no guest-tools package, needs no elevated
# permissions, and XCP-ng/XO forum guidance points at this exact file as
# the one that reliably matches the UUID XO's own API uses -- unlike
# dmidecode's product UUID, which the same guidance warns can disagree with
# it over byte-order.
snapshot_xo_vm() {
    # Handles the XO API token or password: no XO_DEBUG trace inside, see the
    # note at the top of this file.
    local -
    set +x
    local label="$1" # e.g. "pre-update" or "pre-rebuild"

    local virt_type
    virt_type=$(systemd-detect-virt 2>/dev/null || echo "unknown")
    if [[ "$virt_type" != "xen" ]]; then
        log_info "Not running as a Xen guest -- skipping VM snapshot (file backup still runs)."
        return 0
    fi

    local vm_uuid
    vm_uuid=$(cat /sys/hypervisor/uuid 2>/dev/null) || vm_uuid=""
    if [[ -z "$vm_uuid" ]]; then
        log_warning "Could not read this VM's UUID from /sys/hypervisor/uuid -- skipping VM snapshot."
        return 0
    fi

    # Reuse whichever XO credentials are already configured for the task
    # check -- same auth priority, no separate prompt. If none are
    # configured, skip rather than interrupt an otherwise-automatable
    # update/rebuild with a new credential prompt.
    #
    # XO_API_TOKEN, not XO_TASK_CHECK_TOKEN directly: load_config() already
    # resolves XO_API_TOKEN=${XO_API_TOKEN:-${XO_TASK_CHECK_TOKEN:-}}, and
    # every other API call in this script (check_active_xo_tasks, the
    # template builder) reads that resolved variable. Reading
    # XO_TASK_CHECK_TOKEN here directly skipped the snapshot silently for
    # anyone who set only XO_API_TOKEN, the name the config migration itself
    # documents as current.
    local xo_token=""
    if [[ -n "${XO_API_TOKEN:-}" ]]; then
        xo_token="$XO_API_TOKEN"
    elif [[ -n "${XO_TASK_CHECK_TOKEN:-}" ]]; then
        xo_token="$XO_TASK_CHECK_TOKEN"
    else
        log_info "No XO_API_TOKEN (or XO_TASK_CHECK_TOKEN) configured -- skipping VM snapshot (file backup still runs)."
        return 0
    fi

    local snap_name
    snap_name="xo-install-${label}-$(date -u +%Y%m%d_%H%M%S)"
    local resp_file http_code base_url proto port connected=false
    resp_file=$(mktemp /tmp/xo-snap-resp-XXXXXX)

    for proto in https http; do
        if [[ "$proto" == "https" ]]; then port="$HTTPS_PORT"; else port="$HTTP_PORT"; fi
        base_url="${proto}://localhost:${port}"
        local curl_opts=(-s --max-time 30 --output "$resp_file" --write-out "%{http_code}")
        [[ "$proto" == "https" ]] && curl_opts+=(-k)

        http_code=$(curl "${curl_opts[@]}" -X POST \
            -K <(xo_cookie_config xo_token) \
            -H "Content-Type: application/json" \
            -d "{\"name_label\": \"${snap_name}\"}" \
            "${base_url}/rest/v0/vms/${vm_uuid}/actions/snapshot?sync=true" \
            2>/dev/null) || true

        if [[ "$http_code" == "200" || "$http_code" == "201" || "$http_code" == "202" ]]; then
            connected=true
            break
        fi
    done

    rm -f "$resp_file"

    if [[ "$connected" != "true" ]]; then
        log_warning "Could not snapshot the XO VM (HTTP ${http_code:-unreachable}) -- continuing with file backup only."
        return 0
    fi

    log_success "VM snapshot created: ${snap_name} (visible in XO under this VM's Snapshots tab)"

    prune_xo_vm_snapshots "$vm_uuid" "$xo_token" "$base_url" || true
}

# Delete this VM's own pre-update/pre-rebuild snapshots (the "xo-install-"
# prefix snapshot_xo_vm names them with) once there are more than
# SNAPSHOT_KEEP or any are older than SNAPSHOT_RETENTION_DAYS.
#
# Vates' own XOA updater documents a similar policy for its safety
# snapshots -- delete after a 7-day retention period on a successful update
# -- but that isn't reliable in practice: confirmed against a real
# production XOA where "delete after successful upgrade" snapshots from 11
# and 13 days earlier were still present, and Vates' docs don't say what
# mechanism is actually supposed to perform that deletion. So this prunes
# with its own deterministic pass, synchronously, right after every
# successful snapshot -- not a background timer that can silently not fire.
#
# Only ever touches snapshots this function's own naming scheme created, on
# this VM. It never deletes a snapshot a user made by hand, or one made by a
# backup job, however old.
#
# Called only from snapshot_xo_vm after a confirmed-successful snapshot, so
# it inherits the same best-effort, silent-safe posture: any failure here
# logs a warning and returns 0 rather than failing the update/rebuild that
# is otherwise already complete.
prune_xo_vm_snapshots() {
    local vm_uuid="$1" xo_token="$2" base_url="$3"

    local list_resp
    list_resp=$(curl -sk --max-time 30 \
        -K <(xo_cookie_config xo_token) \
        -G --data-urlencode "filter=\$snapshot_of:${vm_uuid}" \
        --data-urlencode "fields=id,name_label,snapshot_time" \
        "${base_url}/rest/v0/vm-snapshots" \
        2>/dev/null) || true

    if [[ -z "$list_resp" ]]; then
        log_warning "Could not list VM snapshots for pruning; leaving them as-is."
        return 0
    fi

    # "id snapshot_time" lines, our own snapshots only, newest first.
    # jq preferred, Node.js fallback (guaranteed present on any XO install) --
    # same pattern check_active_xo_tasks already uses for the same reason.
    local candidates
    if command -v jq &>/dev/null; then
        candidates=$(printf '%s' "$list_resp" | jq -r '
            [.[] | select(.name_label // "" | startswith("xo-install-"))]
            | sort_by(-.snapshot_time)
            | .[] | "\(.id) \(.snapshot_time)"' 2>/dev/null) || candidates=""
    else
        # shellcheck disable=SC2016
        candidates=$(printf '%s' "$list_resp" | node -e '
            let d = "";
            process.stdin.on("data", c => d += c);
            process.stdin.on("end", () => {
                try {
                    const a = JSON.parse(d);
                    const ours = a.filter(s => (s.name_label || "").startsWith("xo-install-"));
                    ours.sort((x, y) => (y.snapshot_time || 0) - (x.snapshot_time || 0));
                    process.stdout.write(ours.map(s => `${s.id} ${s.snapshot_time}`).join("\n"));
                } catch (e) { /* leave candidates empty on any parse error */ }
            });
        ' 2>/dev/null) || candidates=""
    fi

    [[ -z "$candidates" ]] && return 0

    local now_epoch
    now_epoch=$(date +%s)
    local max_age=$((SNAPSHOT_RETENTION_DAYS * 86400))
    local idx=0 deleted=0
    while IFS=' ' read -r snap_id snap_time; do
        [[ -z "$snap_id" ]] && continue
        idx=$((idx + 1))

        local reason=""
        if ((idx > SNAPSHOT_KEEP)); then
            reason="beyond SNAPSHOT_KEEP=${SNAPSHOT_KEEP}"
        elif [[ "$snap_time" =~ ^[0-9]+$ ]] && ((now_epoch - snap_time > max_age)); then
            reason="older than SNAPSHOT_RETENTION_DAYS=${SNAPSHOT_RETENTION_DAYS}"
        fi
        [[ -z "$reason" ]] && continue

        local del_code
        del_code=$(curl -sk --max-time 30 --output /dev/null --write-out "%{http_code}" \
            -X DELETE \
            -K <(xo_cookie_config xo_token) \
            "${base_url}/rest/v0/vm-snapshots/${snap_id}" \
            2>/dev/null) || del_code=""

        if [[ "$del_code" == "200" || "$del_code" == "202" || "$del_code" == "204" ]]; then
            deleted=$((deleted + 1))
            log_info "Pruned old VM snapshot ${snap_id} (${reason})."
        else
            log_warning "Could not delete VM snapshot ${snap_id} (HTTP ${del_code:-unreachable}); leaving it."
        fi
    done <<<"$candidates"

    if [[ $deleted -gt 0 ]]; then
        log_success "Pruned ${deleted} old VM snapshot(s)."
    fi
    return 0
}

# Create backup
create_backup() {
    log_info "Creating backup of current installation..."

    run_cmd sudo mkdir -p "$BACKUP_DIR"

    local TIMESTAMP
    TIMESTAMP=$(date -u +%Y%m%d_%H%M%S)
    local BACKUP_NAME="xo-backup-${TIMESTAMP}"
    local BACKUP_PATH="${BACKUP_DIR}/${BACKUP_NAME}"

    # Create backup.  node_modules is dropped to save space; yarn reinstalls it
    # on the next build.  Turbo's cache (.turbo/cache, ~15MB) is deliberately
    # kept: without it the first update after a restore would be a cold full
    # rebuild of all ~25 packages, which costs far more than the space saved.
    run_cmd sudo cp -r "$INSTALL_DIR" "$BACKUP_PATH"
    run_cmd sudo rm -rf "${BACKUP_PATH}/node_modules"

    log_success "Backup created: $BACKUP_PATH"
    # Remembered so a later failure can name it (report_failed_downtime).
    LAST_BACKUP_PATH="$BACKUP_PATH"

    # This backup copies $INSTALL_DIR only. Neither half of the credential
    # encryption key lives there (one half is in XenStore, the other in
    # /var/lib/xo-server/data), so it is not a recovery artifact for an
    # encrypted Redis database. An in-place restore is unaffected — restore_xo()
    # never touches /var/lib/xo-server — but rebuilding the VM from this backup
    # alone would leave the records permanently undecryptable. Upstream's
    # recovery path for an encrypted install is the passphrase-protected
    # config export, so point at it rather than implying coverage we lack.
    if [[ "${ENCRYPT_REDIS_CREDENTIALS:-false}" == "true" ]]; then
        log_warning "Credential encryption is enabled. This backup does NOT contain"
        log_warning "  either half of the encryption key, so it cannot by itself restore"
        log_warning "  an encrypted Redis database onto a rebuilt VM."
        log_warning "  Also export the XO config from the web UI (Settings -> Config) —"
        log_warning "  it prompts for a passphrase and is the portable copy of the data."
        log_warning "  Ref: https://docs.xen-orchestra.com/credential-encryption"
    fi

    # Purge old backups, keep only the latest BACKUP_KEEP
    log_info "Cleaning old backups (keeping ${BACKUP_KEEP})..."
    local ALL_BACKUPS=()
    while IFS= read -r -d '' dir; do
        ALL_BACKUPS+=("$dir")
    done < <(find "$BACKUP_DIR" -maxdepth 1 -name "xo-backup-*" -type d -print0 2>/dev/null | sort -zr)

    local TOTAL_BACKUPS=${#ALL_BACKUPS[@]}
    if [[ $TOTAL_BACKUPS -gt $BACKUP_KEEP ]]; then
        local TO_DELETE=$((TOTAL_BACKUPS - BACKUP_KEEP))
        log_info "Removing ${TO_DELETE} old backup(s)..."
        for ((idx = BACKUP_KEEP; idx < TOTAL_BACKUPS; idx++)); do
            log_info "Removing old backup: $(basename "${ALL_BACKUPS[$idx]}")"
            run_cmd sudo rm -rf "${ALL_BACKUPS[$idx]}"
        done
    fi

    log_success "Old backups cleaned"
}

# Sanity-check a backup directory before restore_xo() destroys the current
# installation to make room for it. create_backup() copies $INSTALL_DIR as a
# plain directory tree (not an archive), so "corrupted" here means: an
# interrupted copy that never finished, a directory that isn't actually an XO
# checkout, or a git object store too damaged to read HEAD from -- not a
# checksum mismatch, since there is no single-file checksum to check against.
#
# Deliberately conservative: this only refuses backups that are clearly
# incomplete or broken. A backup that's merely old, or from a different
# branch/commit than what's about to be reconfigured, is not this function's
# business -- that's what the backup listing's date/commit columns are for.
verify_backup_integrity() {
    local backup_path="$1"

    # Every test below goes through sudo. create_backup() copies with
    # `sudo cp -r`, so a backup of a non-root SERVICE_USER's install is
    # root-owned with that install's 750 mode, and this script refuses to run
    # as root (check_not_root): a plain test, run as the invoking user, can't
    # look inside it and would call every such backup incomplete.
    if ! sudo test -d "$backup_path"; then
        log_error "  ${backup_path} is not a directory."
        return 1
    fi

    # package.json at the root is the one file every XO checkout has,
    # regardless of branch, commit, or how deep the monorepo's packages
    # directory tree goes -- so its absence means the copy never completed,
    # or this directory never held an XO checkout at all.
    if ! sudo test -f "${backup_path}/package.json"; then
        log_error "  ${backup_path}/package.json is missing."
        return 1
    fi

    # If it has a .git directory, HEAD must actually resolve. A backup taken
    # mid-write (disk full, process killed) can leave a .git directory with a
    # truncated object store, which every other file in the tree can look
    # perfectly fine next to.
    #
    # git itself cares about ownership here (its "dubious ownership" safety
    # check), so this read runs as the backup's own owner, matching how the
    # backup listing in restore_xo reads a backup's commit.
    if sudo test -d "${backup_path}/.git"; then
        local owner
        owner=$(stat -c '%U' "$backup_path" 2>/dev/null) || owner="root"
        if ! sudo -u "$owner" git -C "$backup_path" rev-parse HEAD &>/dev/null; then
            log_error "  ${backup_path}/.git exists but HEAD could not be read."
            return 1
        fi
    fi

    return 0
}

# Restore Xen Orchestra from a backup
restore_xo() {
    if [[ ! -d "$BACKUP_DIR" ]]; then
        log_error "Backup directory not found: $BACKUP_DIR"
        exit 1
    fi

    # A restore rebuilds XO after removing the current install: refuse first.
    require_build_memory

    # Build sorted (newest first) list of backups
    local BACKUPS=()
    while IFS= read -r -d '' dir; do
        BACKUPS+=("$dir")
    done < <(find "$BACKUP_DIR" -maxdepth 1 -name "xo-backup-*" -type d -print0 2>/dev/null | sort -zr)

    if [[ ${#BACKUPS[@]} -eq 0 ]]; then
        log_error "No backups found in $BACKUP_DIR"
        exit 1
    fi

    echo ""
    echo "=============================================="
    echo "  Available Backups"
    echo "=============================================="
    echo ""

    local TOTAL_TO_LIST=${#BACKUPS[@]}
    local i=1
    for BACKUP in "${BACKUPS[@]}"; do
        local BACKUP_NAME
        BACKUP_NAME=$(basename "$BACKUP")
        # Read commit hash from backup's git repo, running as the directory owner
        local BACKUP_COMMIT=""
        if sudo test -d "$BACKUP/.git"; then
            local BACKUP_OWNER
            BACKUP_OWNER=$(stat -c '%U' "$BACKUP" 2>/dev/null)
            BACKUP_COMMIT=$(sudo -u "$BACKUP_OWNER" git -C "$BACKUP" rev-parse HEAD 2>/dev/null | cut -c1-12 || true)
        fi
        # Parse timestamp from name: xo-backup-YYYYMMDD_HHMMSS
        # Format using local system timezone in 12-hour time
        local TS="${BACKUP_NAME#xo-backup-}"
        local RAW_DT="${TS:0:4}-${TS:4:2}-${TS:6:2} ${TS:9:2}:${TS:11:2}:${TS:13:2} UTC"
        local DATETIME
        DATETIME=$(date -d "$RAW_DT" +"%I:%M:%S %p %Z" 2>/dev/null || echo "${RAW_DT% UTC}")
        # Label newest and oldest
        local LABEL=""
        if [[ $i -eq 1 ]]; then
            LABEL=" (newest)"
        elif [[ $i -eq $TOTAL_TO_LIST ]]; then
            LABEL=" (oldest)"
        fi
        local INTEGRITY_TAG=""
        verify_backup_integrity "$BACKUP" &>/dev/null || INTEGRITY_TAG="  [INCOMPLETE/CORRUPT]"
        if [[ -n "$BACKUP_COMMIT" ]]; then
            printf "  [%d] %s  (%s)  commit: %s%s%s\n" "$i" "$BACKUP_NAME" "$DATETIME" "$BACKUP_COMMIT" "$LABEL" "$INTEGRITY_TAG"
        else
            printf "  [%d] %s  (%s)%s%s\n" "$i" "$BACKUP_NAME" "$DATETIME" "$LABEL" "$INTEGRITY_TAG"
        fi
        ((i++))
    done

    local TOTAL=$((i - 1))
    echo ""

    if [[ "$LIST_BACKUPS_ONLY" == "true" ]]; then
        return 0
    fi

    local CHOICE
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        if [[ -n "$RESTORE_BACKUP_FILE" ]]; then
            CHOICE=""
            for idx in "${!BACKUPS[@]}"; do
                if [[ "$(basename "${BACKUPS[$idx]}")" == "$RESTORE_BACKUP_FILE" ]]; then
                    CHOICE=$((idx + 1))
                    break
                fi
            done
            if [[ -z "$CHOICE" ]]; then
                log_error "Backup not found: $RESTORE_BACKUP_FILE"
                exit 1
            fi
        else
            log_info "Non-interactive: auto-selecting newest backup: $(basename "${BACKUPS[0]}")"
            CHOICE=1
        fi
    else
        echo -n "Enter the number of the backup to restore [1-${TOTAL}], or 'q' to quit: "
        read -t 300 -r CHOICE || {
            log_error "Input timeout"; exit 1
        }
        if [[ "$CHOICE" == "q" ]] || [[ "$CHOICE" == "Q" ]]; then
            log_info "Restore cancelled."
            return 0
        fi
    fi

    if ! [[ "$CHOICE" =~ ^[0-9]+$ ]] || [[ "$CHOICE" -lt 1 ]] || [[ "$CHOICE" -gt "$TOTAL" ]]; then
        log_error "Invalid selection: $CHOICE"
        exit 1
    fi

    local SELECTED_BACKUP="${BACKUPS[$((CHOICE - 1))]}"
    local SELECTED_NAME
    SELECTED_NAME=$(basename "$SELECTED_BACKUP")

    if ! verify_backup_integrity "$SELECTED_BACKUP"; then
        log_error "Refusing to restore ${SELECTED_NAME}: it does not look like a complete backup."
        log_error "Pick a different one, or pass --backup-file to select one directly."
        exit 1
    fi

    echo ""
    log_warning "You are about to restore: $SELECTED_NAME"
    log_warning "This will replace the current installation at $INSTALL_DIR"
    prompt_yes_no "Restore $SELECTED_NAME? This will replace $INSTALL_DIR" || {
        log_info "Restore cancelled."; return 0
    }

    # Stop the service
    log_info "Stopping xo-server service..."
    run_cmd sudo systemctl stop xo-server || true

    # Remove current installation
    log_info "Removing current installation..."
    run_cmd sudo rm -rf "$INSTALL_DIR"

    # Copy backup into place
    log_info "Restoring from backup: $SELECTED_NAME"
    run_cmd sudo cp -r "$SELECTED_BACKUP" "$INSTALL_DIR"

    # Fix ownership to match current SERVICE_USER
    local DIR_OWNER
    DIR_OWNER=$(stat -c '%U' "$INSTALL_DIR" 2>/dev/null)
    if [[ "$SERVICE_USER" != "$DIR_OWNER" ]]; then
        log_info "Updating directory ownership from ${DIR_OWNER} to ${SERVICE_USER}..."
        if [[ "$SERVICE_USER" == "root" ]]; then
            run_cmd sudo chown -R root:root "$INSTALL_DIR"
        else
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
            run_cmd sudo chmod -R o-rwx "$INSTALL_DIR"
        fi
    fi

    # Rebuild — node_modules are excluded from backups
    log_info "Rebuilding Xen Orchestra (node_modules were excluded from backup)..."
    build_xo

    # Regenerate the systemd service file to pick up any script changes
    create_systemd_service

    # Start the service
    log_info "Starting xo-server service..."
    run_cmd sudo systemctl start xo-server
    wait_for_xo_ready

    local RESTORED_COMMIT
    RESTORED_COMMIT=$(get_installed_commit)

    echo ""
    echo "=============================================="
    log_success "Restore completed successfully!"
    echo "=============================================="
    log_info "Restored commit: ${RESTORED_COMMIT:0:12}"

    if systemctl is-active --quiet xo-server; then
        log_success "xo-server is running"
    else
        log_warning "xo-server may have failed to start. Check: sudo systemctl status xo-server"
    fi
    echo ""
}

# Check for active Xen Orchestra tasks before updating.
# Authenticates via token, config credentials, or interactive prompt, then
# queries the XO REST API for pending tasks and aborts if any are found.
# Auth priority: 1) XO_API_TOKEN (or XO_TASK_CHECK_TOKEN)  2) XO_TASK_CHECK_USER/PASS  3) interactive prompt
# Passwords are never logged, cached, or written to disk.
#
# NOTE: the token must be a persistent API token created in XO's web
# UI (open your user menu → Tokens; the exact menu location varies by XO
# version) or via the REST API.
# The token is sent to the REST API via the authenticationToken cookie.
# During updates flush_redis_tokens() deletes only tokens that carry a
# client_id (browser sessions), so an API token survives with or without a
# description.
#
# Orphan filter: tasks whose start time predates xo-server's process start
# are treated as stale DB records (e.g. left over after restoring an XO
# config backup onto a new VM) and excluded from the active-task count.
# A genuine running task cannot have started before the process running it.
# If xo-server's start time can't be determined, the filter is a no-op
# and all pending tasks are counted (fail-safe to original behavior).
check_active_xo_tasks() {
    # Handles the XO API token or password: no XO_DEBUG trace inside, see the
    # note at the top of this file.
    local -
    set +x
    log_info "Checking for active Xen Orchestra tasks before updating..."
    printf '\n'

    local xo_user="" xo_pass="" xo_token="" auth_method="" auth_label=""
    local base_url proto port
    local http_code="" task_response="" task_count=0
    local connected=false

    # Determine authentication method
    #
    # XO_API_TOKEN, not XO_TASK_CHECK_TOKEN directly -- same as snapshot_xo_vm.
    # Reading only the old name skipped the check for anyone who set only
    # XO_API_TOKEN, which the sample config documents as covering this check.
    if [[ -n "${XO_API_TOKEN:-${XO_TASK_CHECK_TOKEN:-}}" ]]; then
        # Priority 1: Auth token from config
        auth_method="token"
        xo_token="${XO_API_TOKEN:-${XO_TASK_CHECK_TOKEN:-}}"
        auth_label="authentication token"
        log_info "Using authentication token from xo-config.cfg..."
    elif [[ -n "${XO_TASK_CHECK_USER:-}" && -n "${XO_TASK_CHECK_PASS:-}" ]]; then
        # Priority 2: Credentials from config
        auth_method="credentials"
        xo_user="$XO_TASK_CHECK_USER"
        xo_pass="$XO_TASK_CHECK_PASS"
        auth_label="'${xo_user}' (from xo-config.cfg)"
        log_info "Using credentials from xo-config.cfg..."
    else
        # Priority 3: Interactive prompt
        if [[ "$NON_INTERACTIVE" == "true" ]]; then
            log_warning "Non-interactive mode: no XO credentials configured. Skipping task check."
            return 0
        fi
        auth_method="interactive"
        log_info "Enter your Xen Orchestra web UI credentials to check for running tasks."
        log_info "(Press Enter on username to skip and proceed with the update.)"
        printf '\n'

        read -rp "XO Username: " xo_user </dev/tty
        if [[ -z "$xo_user" ]]; then
            log_warning "Task check skipped. Ensure no tasks are running before proceeding."
            return 0
        fi

        # Read password silently — never logged, cached, or written to disk
        read -rsp "XO Password: " xo_pass </dev/tty
        printf '\n'
        if [[ -z "$xo_pass" ]]; then
            log_warning "No password provided. Task check skipped."
            return 0
        fi
        auth_label="'${xo_user}'"
    fi

    # Temp file for API response body (task data only — not sensitive)
    local resp_file
    resp_file=$(mktemp /tmp/xo-resp-XXXXXX)

    # Retry loop: on 401 from a token/config source, offer to re-enter credentials
    local auth_attempts=0
    local max_auth_attempts=3
    while [[ $auth_attempts -lt $max_auth_attempts ]]; do
        ((auth_attempts++)) || true

        log_info "Querying active tasks as ${auth_label}..."

        # Try HTTPS first (XO default), fall back to HTTP
        http_code=""
        connected=false
        for proto in https http; do
            if [[ "$proto" == "https" ]]; then
                port="$HTTPS_PORT"
            else
                port="$HTTP_PORT"
            fi
            base_url="${proto}://localhost:${port}"

            # Build curl options
            # Note: -k (skip TLS verify) is acceptable — loopback only, self-signed cert
            local curl_opts=(-s --max-time 15
                --output "$resp_file"
                --write-out "%{http_code}")
            if [[ "$proto" == "https" ]]; then
                curl_opts+=(-k)
            fi

            if [[ "$auth_method" == "token" ]]; then
                # Token auth — passed via cookie header
                http_code=$(curl "${curl_opts[@]}" \
                    -K <(xo_cookie_config xo_token) \
                    "${base_url}/rest/v0/tasks?filter=status%3Apending&fields=*" \
                    2>/dev/null) || true
            else
                # Basic auth — pipe credentials via curl's -K stdin to keep password out of argv.
                # Escaped by curl_config_quote: backslashes too, not just quotes.
                local esc_user esc_pass
                esc_user=$(curl_config_quote xo_user)
                esc_pass=$(curl_config_quote xo_pass)

                http_code=$(printf 'user = "%s:%s"\n' "$esc_user" "$esc_pass" \
                    | curl "${curl_opts[@]}" -K - \
                        "${base_url}/rest/v0/tasks?filter=status%3Apending&fields=*" \
                        2>/dev/null) || true

                # Wipe escaped credentials immediately
                esc_pass=""
                unset esc_pass
            fi

            if [[ "$http_code" == "200" ]]; then
                task_response=$(<"$resp_file")
                connected=true
                break
            fi
        done

        # Success — exit the retry loop
        if [[ "$connected" == "true" ]]; then
            break
        fi

        # On 401: token may be expired or credentials wrong — offer a retry
        if [[ "${http_code}" == "401" ]]; then
            # Clear expired/invalid credentials from memory
            xo_pass=""
            unset xo_pass
            xo_token=""
            unset xo_token

            if [[ "$NON_INTERACTIVE" == "true" ]]; then
                log_warning "Authentication failed for ${auth_label} (token may be expired). Task check skipped."
                rm -f "$resp_file"
                return 0
            fi

            log_warning "Authentication failed for ${auth_label} — the token or credentials may be expired or invalid."
            printf '\n'

            if [[ $auth_attempts -ge $max_auth_attempts ]]; then
                log_warning "Too many failed authentication attempts. Task check skipped."
                rm -f "$resp_file"
                return 0
            fi

            # Offer re-entry: new token or username/password
            printf "  [1] Enter a new authentication token\n"
            printf "  [2] Enter username and password\n"
            printf "  [s] Skip the task check and proceed with the update\n"
            printf '\n'
            local retry_choice
            read -rp "Choice [1/2/s]: " retry_choice </dev/tty

            case "$retry_choice" in
                1)
                    read -rsp "New authentication token: " xo_token </dev/tty
                    printf '\n'
                    if [[ -z "$xo_token" ]]; then
                        log_warning "No token entered. Task check skipped."
                        rm -f "$resp_file"
                        return 0
                    fi
                    auth_method="token"
                    auth_label="new authentication token"
                    ;;
                2)
                    read -rp "XO Username: " xo_user </dev/tty
                    if [[ -z "$xo_user" ]]; then
                        log_warning "No username entered. Task check skipped."
                        rm -f "$resp_file"
                        return 0
                    fi
                    read -rsp "XO Password: " xo_pass </dev/tty
                    printf '\n'
                    if [[ -z "$xo_pass" ]]; then
                        log_warning "No password provided. Task check skipped."
                        rm -f "$resp_file"
                        return 0
                    fi
                    auth_method="credentials"
                    auth_label="'${xo_user}'"
                    ;;
                *)
                    log_warning "Task check skipped. Ensure no tasks are running before proceeding."
                    rm -f "$resp_file"
                    return 0
                    ;;
            esac
        else
            # Non-auth failure (network, etc.) — no point retrying
            break
        fi
    done

    # Clear sensitive values from memory — no longer needed
    xo_pass=""
    unset xo_pass
    xo_token=""
    unset xo_token
    rm -f "$resp_file"

    if [[ "$connected" != "true" ]]; then
        if [[ "${http_code}" == "401" ]]; then
            log_warning "Authentication failed for ${auth_label}. Task check skipped."
        else
            log_warning "Could not reach XO API (HTTP ${http_code:-unreachable}). Task check skipped."
        fi
        return 0
    fi

    # Determine xo-server's process start time (epoch ms) for orphan filtering.
    # Tasks predating xo-server can't be live runs — they're stale DB records,
    # commonly left over after restoring an XO config backup to a new VM.
    # Best-effort: if any step fails, xo_start_ms stays empty and the filter
    # below becomes a no-op (fail-safe to original count-everything behavior).
    local xo_pid="" xo_lstart="" xo_start_s="" xo_start_ms="" total_pending=0
    xo_pid=$(systemctl show -p MainPID --value xo-server 2>/dev/null) || xo_pid=""
    if [[ -n "$xo_pid" && "$xo_pid" != "0" ]]; then
        xo_lstart=$(ps -o lstart= -p "$xo_pid" 2>/dev/null) || xo_lstart=""
        if [[ -n "$xo_lstart" ]]; then
            # GNU date -d parses the lstart string; non-GNU date will fail and we fall back
            xo_start_s=$(date -d "$xo_lstart" +%s 2>/dev/null) || xo_start_s=""
            if [[ "$xo_start_s" =~ ^[0-9]+$ ]]; then
                xo_start_ms=$((xo_start_s * 1000))
            fi
        fi
    fi

    # Parse task count — jq preferred, node.js fallback (guaranteed on any XO install)
    # Filter: exclude "XO user authentication" tasks, and orphans (start < xo_start_ms).
    # cutoff=0 disables the orphan filter (fail-safe when xo_start_ms unknown).
    if command -v jq &>/dev/null; then
        total_pending=$(printf '%s' "$task_response" \
            | jq '[.[] | select((.properties.name // "") != "XO user authentication")] | length' \
                2>/dev/null) || total_pending=0
        task_count=$(printf '%s' "$task_response" \
            | jq --argjson cutoff "${xo_start_ms:-0}" '
                [.[]
                 | select((.properties.name // "") != "XO user authentication")
                 | select($cutoff == 0 or (.start // 0) >= $cutoff)
                ] | length' \
                2>/dev/null) || task_count=0
    else
        # shellcheck disable=SC2016
        local node_counts
        node_counts=$(printf '%s' "$task_response" | XO_CUTOFF="${xo_start_ms:-0}" node -e '
            let d = "";
            process.stdin.on("data", c => d += c);
            process.stdin.on("end", () => {
                try {
                    const cutoff = parseInt(process.env.XO_CUTOFF || "0", 10) || 0;
                    const a = JSON.parse(d);
                    const named = Array.isArray(a)
                        ? a.filter(t => (t.properties && t.properties.name) !== "XO user authentication")
                        : [];
                    const live = named.filter(t => cutoff === 0 || (t.start || 0) >= cutoff);
                    process.stdout.write(named.length + " " + live.length);
                } catch (e) { process.stdout.write("0 0"); }
            });
        ' 2>/dev/null) || node_counts="0 0"
        total_pending=${node_counts% *}
        task_count=${node_counts#* }
    fi

    # Ensure counts are valid integers before numeric comparison
    if ! [[ "$task_count" =~ ^[0-9]+$ ]]; then
        task_count=0
    fi
    if ! [[ "$total_pending" =~ ^[0-9]+$ ]]; then
        total_pending=0
    fi

    # Inform the user when orphans were filtered out (post-restore scenario)
    if [[ -n "$xo_start_ms" && "$total_pending" -gt "$task_count" ]]; then
        local filtered=$((total_pending - task_count))
        log_info "Filtered ${filtered} stale task(s) predating xo-server start (likely orphans from a config restore)."
    fi

    if [[ "$task_count" -gt 0 ]]; then
        log_error "Update aborted: ${task_count} active task(s) found in Xen Orchestra."
        log_error "Task check performed by: ${auth_label}"
        log_error "Active tasks:"

        # List task names — node fallback if jq not available.
        # Same cutoff filter as the count above, so orphans aren't named.
        if command -v jq &>/dev/null; then
            while IFS= read -r task_line; do
                printf '%b\n' "${RED}[ERROR]${NC}   - ${task_line}"
            done < <(printf '%s' "$task_response" \
                | jq -r --argjson cutoff "${xo_start_ms:-0}" '
                    [.[]
                     | select((.properties.name // "") != "XO user authentication")
                     | select($cutoff == 0 or (.start // 0) >= $cutoff)
                    ] | .[] | (.properties.name // .id // "unknown task")' \
                    2>/dev/null || true)
        else
            # shellcheck disable=SC2016
            printf '%s' "$task_response" | XO_CUTOFF="${xo_start_ms:-0}" node -e '
                let d = "";
                process.stdin.on("data", c => d += c);
                process.stdin.on("end", () => {
                    try {
                        const cutoff = parseInt(process.env.XO_CUTOFF || "0", 10) || 0;
                        const tasks = JSON.parse(d);
                        if (Array.isArray(tasks)) {
                            tasks
                                .filter(t => (t.properties && t.properties.name) !== "XO user authentication")
                                .filter(t => cutoff === 0 || (t.start || 0) >= cutoff)
                                .forEach(t => {
                                    const name = (t.properties && t.properties.name)
                                        || t.id || "unknown task";
                                    process.stdout.write("         - " + name + "\n");
                                });
                        }
                    } catch (e) {}
                });
            ' 2>/dev/null || true
        fi

        printf '\n'
        log_info "Wait for all tasks to complete, then re-run the update."
        exit 1
    fi

    log_success "No active tasks found. Proceeding with update..."
    log_info "Task check performed by: ${auth_label}"
}

# Update Xen Orchestra
# Warn when the running Node.js version diverges from NODE_VERSION in config.
# Called inside update_xo before install_nodejs so the operator gets a clear
# heads-up that a runtime change is coming (install_nodejs handles the actual
# upgrade/downgrade).
detect_nodejs_drift() {
    # An unreachable nodejs.org must not stop the update here; install_nodejs
    # resolves again and fails with the real error if it still cannot.
    if ! resolve_node_version 2>/dev/null; then
        log_warning "Could not look up the newest Node.js LTS — skipping drift check"
        return 0
    fi

    local RUNNING_FULL
    RUNNING_FULL=$(node -v 2>/dev/null | sed 's/^v//')
    if [[ -z "$RUNNING_FULL" ]]; then
        log_warning "Could not determine running Node.js version — skipping drift check"
        return 0
    fi

    local RUNNING_MAJOR="${RUNNING_FULL%%.*}"
    local CONFIG_MAJOR="${NODE_VERSION%%.*}"

    if ! version_satisfies "$RUNNING_FULL" "$NODE_VERSION"; then
        log_warning "Node.js version drift detected:"
        log_warning "  Running : v${RUNNING_FULL}  (major: ${RUNNING_MAJOR})"
        log_warning "  Config  : ${NODE_VERSION}  (major: ${CONFIG_MAJOR})"
        log_warning "  Node.js will be updated to match NODE_VERSION=${NODE_VERSION} from xo-config.cfg"
    else
        log_info "Node.js v${RUNNING_FULL} satisfies configured version ${NODE_VERSION} — no runtime change needed"
    fi
}

update_xo() {
    log_info "Checking for updates..."

    if [[ ! -d "$INSTALL_DIR" ]]; then
        log_error "Xen Orchestra is not installed. Run without --update first."
        exit 1
    fi

    # A tag or misspelt branch otherwise surfaces only as "Could not fetch
    # remote commit" below.
    require_remote_branch

    local INSTALLED_COMMIT REMOTE_COMMIT
    # Keep failures non-fatal here so the explicit empty-value checks below emit a
    # clean message instead of letting a transient git/network error trip `set -e`.
    INSTALLED_COMMIT=$(get_installed_commit) || INSTALLED_COMMIT=""
    REMOTE_COMMIT=$(get_remote_commit) || REMOTE_COMMIT=""

    if [[ -z "$INSTALLED_COMMIT" ]]; then
        log_error "Could not determine installed commit"
        exit 1
    fi

    if [[ -z "$REMOTE_COMMIT" ]]; then
        log_error "Could not fetch remote commit"
        exit 1
    fi

    log_info "Installed commit: ${INSTALLED_COMMIT:0:12}"
    log_info "Remote commit:    ${REMOTE_COMMIT:0:12}"

    if [[ "$INSTALLED_COMMIT" == "$REMOTE_COMMIT" ]]; then
        log_success "Already up to date. No update needed."
        # No code change means no token-schema flush is warranted, but a
        # config restore can still leave orphaned tokens behind — surface
        # them so the user knows to run --flush-tokens.
        check_orphaned_tokens
        # return, not exit: from the menu, other ticked items and the
        # reload question still have to run after an update with nothing
        # to do. Every caller ends right after this function.
        return 0
    fi

    log_info "New version available. Proceeding with update..."

    require_build_memory

    if [[ "$DRY_RUN" == "true" ]]; then
        log_info "[DRY-RUN] Would update from commit ${INSTALLED_COMMIT:0:12} to ${REMOTE_COMMIT:0:12}"
        log_info "[DRY-RUN] Would stop service, create backup, pull latest, rebuild, restart"
        return 0
    fi

    # Check for active tasks before stopping the service
    check_active_xo_tasks

    # Snapshot while xo-server is still up -- it talks to the REST API on
    # localhost, so it must run before the service stops below or every
    # attempt fails to connect (HTTP 000) and silently falls back to file
    # backup only.
    snapshot_xo_vm "pre-update"

    # Stop service
    log_info "Stopping xo-server service..."
    run_cmd sudo systemctl stop xo-server || true
    begin_service_downtime "update" "$INSTALLED_COMMIT" "$REMOTE_COMMIT"

    # Flush stale auth tokens — the new version may have a different token
    # schema and cannot deserialize tokens written by the old version
    flush_redis_tokens

    # Create backup
    create_backup

    # Update repository
    log_info "Pulling latest changes..."

    install_dir_git checkout .
    install_dir_git fetch origin
    install_dir_git checkout -B "$GIT_BRANCH" "origin/$GIT_BRANCH"

    # Ensure service user exists before any chown operations
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        if ! id "$SERVICE_USER" &>/dev/null; then
            log_info "Creating service user: $SERVICE_USER"
            run_cmd sudo useradd -r -m -s /bin/bash "$SERVICE_USER" || true
        fi
    fi

    # Record what the service ran as before, so a switch to root can clean up
    # the previous user's grants further down (create_systemd_service below
    # overwrites the unit this is read from).
    local PREV_SERVICE_USER
    PREV_SERVICE_USER=$(get_previous_service_user)

    # Fix ownership if SERVICE_USER changed since initial install
    local DIR_OWNER
    DIR_OWNER=$(stat -c '%U' "$INSTALL_DIR" 2>/dev/null)
    if [[ "$SERVICE_USER" != "$DIR_OWNER" ]]; then
        log_info "Updating directory ownership from ${DIR_OWNER} to ${SERVICE_USER}..."
        if [[ "$SERVICE_USER" == "root" ]]; then
            run_cmd sudo chown -R root:root "$INSTALL_DIR"
        else
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
        fi
    fi

    # Detect Node.js version drift before upgrading/downgrading
    detect_nodejs_drift

    # Ensure Node.js version matches config (upgrade/downgrade if needed)
    install_nodejs
    install_yarn

    # Rebuild, reusing the local turbo cache for any package that didn't
    # change since the last build (see build_xo's TURBO_CACHE comment).
    build_xo

    # Regenerate the systemd service file to pick up any script changes
    create_systemd_service

    # Regenerate sudoers for non-root service user (tightens legacy rules)
    configure_sudo

    # Grant XenStore access if a non-root user has credential encryption enabled
    configure_xenstore_access

    # Drop the previous user's sudoers/udev grants if SERVICE_USER became root
    cleanup_stale_service_user "$PREV_SERVICE_USER"

    # Ensure the web ports are open in firewalld (Fedora/RHEL)
    configure_firewall

    # Apply security hardening (permissions, ownership, group cleanup)
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        # Remove legacy root group membership from previous script versions
        if grep -qw root <<<"$(id -nG "$SERVICE_USER" 2>/dev/null)"; then
            log_info "Removing ${SERVICE_USER} from root group (no longer needed)..."
            run_cmd sudo gpasswd -d "$SERVICE_USER" root 2>/dev/null || true
        fi

        # Ensure proper file permissions
        log_info "Applying security hardening..."
        run_cmd sudo chmod -R o-rwx "$INSTALL_DIR"
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /etc/xo-server
        if [[ -d "$SSL_CERT_DIR" ]]; then
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$SSL_CERT_DIR"
        fi
        if [[ -d /var/lib/xo-server ]]; then
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/xo-server
            run_cmd sudo chmod 750 /var/lib/xo-server
        fi
    fi

    # Reload systemd daemon to pick up service changes
    run_cmd sudo systemctl daemon-reload

    # Start service
    log_info "Starting xo-server service..."
    run_cmd sudo systemctl start xo-server
    end_service_downtime
    wait_for_xo_ready

    log_success "Update completed successfully!"
    log_info "New commit: $(get_installed_commit | cut -c1-12)"
}

# Rebuild Xen Orchestra from scratch on the current branch.
# Takes a backup first, then does a fresh clone + clean build while
# leaving user settings (/etc/xo-server, /var/lib/xo-server) untouched.
rebuild_xo() {
    if [[ ! -d "$INSTALL_DIR" ]]; then
        log_error "Xen Orchestra is not installed at $INSTALL_DIR."
        log_error "Run the script without options to perform a fresh install."
        exit 1
    fi

    # Detect the currently checked-out branch. A detached HEAD (an install
    # cloned from a tag by an older version of this script) has no branch
    # to re-clone, so fall back to GIT_BRANCH.
    local CURRENT_BRANCH
    CURRENT_BRANCH=$(install_dir_git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "$GIT_BRANCH")
    if [[ -z "$CURRENT_BRANCH" || "$CURRENT_BRANCH" == "HEAD" ]]; then
        CURRENT_BRANCH="$GIT_BRANCH"
    fi

    # Refuse before anything is stopped or removed.
    require_remote_branch "$CURRENT_BRANCH"
    require_build_memory

    local CURRENT_COMMIT
    CURRENT_COMMIT=$(get_installed_commit)

    echo ""
    echo "=============================================="
    echo "  Xen Orchestra Rebuild"
    echo "=============================================="
    echo ""
    log_info "Current branch:  ${CURRENT_BRANCH}"
    log_info "Current commit:  ${CURRENT_COMMIT:0:12}"
    log_info "Install dir:     ${INSTALL_DIR}"
    echo ""
    log_warning "This will:"
    log_warning "  1. Back up the current installation to ${BACKUP_DIR}"
    log_warning "  2. Do a fresh clone from branch '${CURRENT_BRANCH}' and replace ${INSTALL_DIR} with it"
    log_warning "  3. Perform a clean rebuild"
    log_info "Settings in /etc/xo-server and /var/lib/xo-server will NOT be changed."
    echo ""
    prompt_yes_no "Continue with rebuild?" || {
        log_info "Rebuild cancelled."; return 0
    }

    # Snapshot while xo-server is still up -- it talks to the REST API on
    # localhost, so it must run before the service stops below or every
    # attempt fails to connect (HTTP 000) and silently falls back to file
    # backup only.
    snapshot_xo_vm "pre-rebuild"

    # Stop the service before touching anything
    log_info "Stopping xo-server service..."
    run_cmd sudo systemctl stop xo-server || true
    begin_service_downtime "rebuild" "$CURRENT_COMMIT"

    # Flush stale auth tokens before the fresh build takes over
    flush_redis_tokens

    # Backup current installation (node_modules excluded, same as update)
    create_backup

    # Fresh clone of the same branch, next to the current install so the
    # final swap is a rename on the same filesystem. The current install is
    # removed only once the clone has succeeded, so a failed clone (network,
    # GitHub) leaves XO in place and starts it again.
    local NEW_DIR="${INSTALL_DIR%/}.rebuild-new"
    run_cmd sudo rm -rf "$NEW_DIR"
    log_info "Cloning Xen Orchestra (branch: ${CURRENT_BRANCH})..."
    run_cmd sudo mkdir -p "$(dirname "$INSTALL_DIR")"
    if ! run_cmd sudo git clone -b "$CURRENT_BRANCH" https://github.com/vatesfr/xen-orchestra "$NEW_DIR"; then
        run_cmd sudo rm -rf "$NEW_DIR"
        log_error "Clone failed. The current installation was left in place."
        log_info "Starting xo-server service..."
        # Running again, so the exit report must not say it is stopped. If the
        # start itself fails it still is, and the report says so.
        if run_cmd sudo systemctl start xo-server; then
            end_service_downtime
        fi
        exit 1
    fi

    # Swap the fresh clone in for the current installation
    log_info "Removing current installation directory..."
    run_cmd sudo rm -rf "$INSTALL_DIR"
    run_cmd sudo mv "$NEW_DIR" "$INSTALL_DIR"

    # Ensure service user exists before any chown operations
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        if ! id "$SERVICE_USER" &>/dev/null; then
            log_info "Creating service user: $SERVICE_USER"
            run_cmd sudo useradd -r -m -s /bin/bash "$SERVICE_USER" || true
        fi
    fi

    # Restore ownership
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
        run_cmd sudo chmod -R o-rwx "$INSTALL_DIR"
    fi

    # Record what the service ran as before, so a switch to root can clean up
    # the previous user's grants further down (create_systemd_service below
    # overwrites the unit this is read from).
    local PREV_SERVICE_USER
    PREV_SERVICE_USER=$(get_previous_service_user)

    # Ensure Node.js version matches config (upgrade/downgrade if needed)
    install_nodejs
    install_yarn

    # Clean build to ensure no stale artefacts
    build_xo clean

    # Regenerate the systemd service file to pick up any script changes
    create_systemd_service

    # Drop the previous user's sudoers/udev grants if SERVICE_USER became root
    cleanup_stale_service_user "$PREV_SERVICE_USER"

    # Restart the service
    log_info "Starting xo-server service..."
    run_cmd sudo systemctl start xo-server
    end_service_downtime
    wait_for_xo_ready

    local NEW_COMMIT
    NEW_COMMIT=$(get_installed_commit)

    echo ""
    echo "=============================================="
    log_success "Rebuild completed successfully!"
    echo "=============================================="
    log_info "Branch:      ${CURRENT_BRANCH}"
    log_info "New commit:  ${NEW_COMMIT:0:12}"

    log_info "Your settings in /etc/xo-server and /var/lib/xo-server are unchanged."
    echo ""
}

# Reconfigure Xen Orchestra from xo-config.cfg
# Regenerates /etc/xo-server/config.toml and systemd service
reconfigure_xo() {
    if [[ ! -d "$INSTALL_DIR" ]]; then
        log_error "Xen Orchestra is not installed at $INSTALL_DIR."
        log_error "Run the script without options to perform a fresh install."
        exit 1
    fi

    echo ""
    echo "=============================================="
    echo "  Xen Orchestra Reconfiguration"
    echo "=============================================="
    echo ""
    log_info "This will regenerate configuration from xo-config.cfg:"
    log_warning "  - /etc/xo-server/config.toml"
    log_warning "  - /etc/systemd/system/xo-server.service"
    log_warning "  - /etc/sudoers.d/xo-server-* (if non-root service user)"
    log_warning "  - a new self-signed certificate in ${SSL_CERT_DIR} (only if it has none)"
    echo ""
    log_info "Current configuration from xo-config.cfg:"
    echo "  - HTTP Port:        ${HTTP_PORT}"
    echo "  - HTTPS Port:       ${HTTPS_PORT}"
    echo "  - Bind Address:     ${BIND_ADDRESS:-0.0.0.0}"
    echo "  - Install Dir:      ${INSTALL_DIR}"
    echo "  - Service User:     ${SERVICE_USER:-root}"
    echo "  - SSL Cert Dir:     ${SSL_CERT_DIR}"
    [[ "${REDIRECT_TO_HTTPS}" == "true" ]] && echo "  - Redirect to HTTPS: Enabled"
    [[ -n "${REDIS_URI}" ]] && echo "  - Redis URI:        ${REDIS_URI}"
    [[ -n "${REDIS_SOCKET}" ]] && echo "  - Redis Socket:     ${REDIS_SOCKET}"
    [[ "${DEBUG_MODE}" == "true" ]] && echo "  - Debug Mode:       Enabled"

    # Detect security hardening changes from previous script versions
    detect_legacy_system_state
    local SECURITY_CHANGES=("${LEGACY_SYSTEM_CHANGES[@]+"${LEGACY_SYSTEM_CHANGES[@]}"}")

    if [[ ${#SECURITY_CHANGES[@]} -gt 0 ]]; then
        echo ""
        log_info "Security hardening changes detected (aligning with official XO docs):"
        for change in "${SECURITY_CHANGES[@]}"; do
            echo "  - $change"
        done
    fi

    echo ""
    log_warning "Database and user data in /var/lib/xo-server will NOT be affected."
    log_warning "NFS/CIFS mounts and reverse proxy settings will continue to work."
    echo ""
    prompt_yes_no "Continue with reconfiguration?" || {
        log_info "Reconfiguration cancelled."; return 0
    }

    # Stop the service
    log_info "Stopping xo-server service..."
    run_cmd timeout 30 sudo systemctl stop xo-server || true

    # Flush stale auth tokens
    flush_redis_tokens

    # Backup current config file
    if [[ -f "/etc/xo-server/config.toml" ]]; then
        log_info "Backing up current configuration..."
        local CONFIG_BACKUP
        CONFIG_BACKUP="/etc/xo-server/config.toml.backup-$(date +%Y%m%d-%H%M%S)"
        run_cmd sudo cp /etc/xo-server/config.toml "$CONFIG_BACKUP"
        # cp doesn't preserve mode by default -- the backup can hold the same
        # Redis credentials as the file it's copied from, so lock it down too.
        run_cmd sudo chmod 600 "$CONFIG_BACKUP"
        log_success "Backup created"
    fi

    # Backup current systemd service
    if [[ -f "/etc/systemd/system/xo-server.service" ]]; then
        run_cmd sudo cp /etc/systemd/system/xo-server.service "/etc/systemd/system/xo-server.service.backup-$(date +%Y%m%d-%H%M%S)"
    fi

    # Backup current sudoers if present
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        local SUDOERS_FILE="/etc/sudoers.d/xo-server-${SERVICE_USER}"
        if [[ -f "$SUDOERS_FILE" ]]; then
            run_cmd sudo cp "$SUDOERS_FILE" "${SUDOERS_FILE}.backup-$(date +%Y%m%d-%H%M%S)"
        fi
    fi

    # Ensure service user exists before regenerating config (configure_xo does chown)
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        if ! id "$SERVICE_USER" &>/dev/null; then
            log_info "Creating service user: $SERVICE_USER"
            run_cmd sudo useradd -r -m -s /bin/bash "$SERVICE_USER" || true
        fi
    fi

    # Record what the service ran as before, so a switch to root can clean up
    # the previous user's grants further down (create_systemd_service below
    # overwrites the unit this is read from).
    local PREV_SERVICE_USER
    PREV_SERVICE_USER=$(get_previous_service_user)

    # Issue a self-signed certificate if SSL_CERT_DIR has none (deleted to
    # renew an expiring one, or SSL_CERT_DIR changed to a new folder), so the
    # config.toml written next never points at missing files. An existing
    # certificate is never replaced.
    generate_ssl_certificate

    # Regenerate configuration
    configure_xo

    # Regenerate systemd service
    create_systemd_service

    # Update sudoers for non-root service user
    configure_sudo

    # Grant XenStore access if a non-root user has credential encryption enabled
    configure_xenstore_access

    # Drop the previous user's sudoers/udev grants if SERVICE_USER became root
    cleanup_stale_service_user "$PREV_SERVICE_USER"

    # Ensure the web ports are open in firewalld (Fedora/RHEL) after any port change
    configure_firewall

    # Clean up legacy group membership and fix file ownership
    if [[ -n "$SERVICE_USER" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        # Remove legacy root group membership from previous script versions
        # The old script added the service user to the root group for file access,
        # which is no longer needed (ownership is set to SERVICE_USER:SERVICE_USER)
        if grep -qw root <<<"$(id -nG "$SERVICE_USER" 2>/dev/null)"; then
            log_info "Removing ${SERVICE_USER} from root group (no longer needed)..."
            run_cmd sudo gpasswd -d "$SERVICE_USER" root 2>/dev/null || true
        fi

        # Fix file ownership — migrates from old :root group to SERVICE_USER:SERVICE_USER
        log_info "Updating file ownership for ${SERVICE_USER}..."
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
        run_cmd sudo chmod -R o-rwx "$INSTALL_DIR"
        run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /etc/xo-server
        if [[ -d "$SSL_CERT_DIR" ]]; then
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" "$SSL_CERT_DIR"
        fi
        if [[ -d /var/lib/xo-server ]]; then
            run_cmd sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/xo-server
            run_cmd sudo chmod 750 /var/lib/xo-server
        fi
        log_success "File ownership updated"
    fi

    # Reload systemd daemon
    log_info "Reloading systemd daemon..."
    run_cmd sudo systemctl daemon-reload

    # Start the service
    log_info "Starting xo-server service..."
    run_cmd sudo systemctl start xo-server
    wait_for_xo_ready

    echo ""
    echo "=============================================="
    log_success "Reconfiguration completed successfully!"
    echo "=============================================="

    echo ""
    log_info "Configuration has been updated from xo-config.cfg"
    local SERVER_IP
    SERVER_IP=$(detect_server_ip)
    log_info "Access Xen Orchestra at:"
    echo "  - http://${SERVER_IP}:${HTTP_PORT}"
    echo "  - https://${SERVER_IP}:${HTTPS_PORT}"
    echo ""
}

# Start the service
start_service() {
    log_info "Starting xo-server service..."
    run_cmd sudo systemctl start xo-server
    wait_for_xo_ready
}

# Poll the XO web interface until it responds or we hit the retry limit.
# Tries HTTPS first, falls back to HTTP.  Does not fail the overall install
# on timeout — a warning is emitted so the operator can investigate.
wait_for_xo_ready() {
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Would poll https://localhost:${HTTPS_PORT} for readiness"
        return 0
    fi

    local RETRIES=10
    local DELAY=6
    local i

    log_info "Waiting for Xen Orchestra to become ready (up to $((RETRIES * DELAY))s)..."

    for ((i = 1; i <= RETRIES; i++)); do
        # Try HTTPS endpoint; fall back to HTTP if HTTPS port is not 443
        if grep -qE '^[23]' <<<"$(curl -sk --max-time 3 "https://localhost:${HTTPS_PORT}" -o /dev/null -w "%{http_code}" 2>/dev/null)"; then
            log_success "Xen Orchestra is ready (HTTPS on port ${HTTPS_PORT})"
            return 0
        fi
        if grep -qE '^[23]' <<<"$(curl -s --max-time 3 "http://localhost:${HTTP_PORT}" -o /dev/null -w "%{http_code}" 2>/dev/null)"; then
            log_success "Xen Orchestra is ready (HTTP on port ${HTTP_PORT})"
            return 0
        fi
        log_info "  Not ready yet (attempt ${i}/${RETRIES}), retrying in ${DELAY}s..."
        sleep "$DELAY"
    done

    log_warning "Xen Orchestra did not respond after $((RETRIES * DELAY))s."
    log_warning "The service may still be starting. Check: sudo journalctl -u xo-server -n 50"
}

# Print installation summary
# Best-effort primary IP (or hostname) for display in summaries. Always succeeds,
# even on minimal systems without `hostname`/`ip`, so it can't abort under set -e.
detect_server_ip() {
    hostname -I 2>/dev/null | awk '{print $1; exit}' \
        || ip route get 1 2>/dev/null | awk '{print $7; exit}' \
        || hostname 2>/dev/null \
        || echo "your-server-ip"
}

print_summary() {
    echo ""
    echo "=============================================="
    log_success "Xen Orchestra Installation Complete!"
    echo "=============================================="
    echo ""
    echo "Configuration:"
    echo "  - HTTP Port:     ${HTTP_PORT}"
    echo "  - HTTPS Port:    ${HTTPS_PORT}"
    echo "  - Install Dir:   ${INSTALL_DIR}"
    echo "  - SSL Cert Dir:  ${SSL_CERT_DIR}"
    echo "  - Git Branch:    ${GIT_BRANCH}"
    echo "  - Service User:  ${SERVICE_USER:-root}"
    echo ""
    echo "Access Xen Orchestra:"
    local SERVER_IP
    SERVER_IP=$(detect_server_ip)
    local HTTP_URL="http://${SERVER_IP}"
    local HTTPS_URL="https://${SERVER_IP}"
    [[ "$HTTP_PORT" != "80" ]] && HTTP_URL="${HTTP_URL}:${HTTP_PORT}"
    [[ "$HTTPS_PORT" != "443" ]] && HTTPS_URL="${HTTPS_URL}:${HTTPS_PORT}"
    echo "  - HTTP:  ${HTTP_URL}"
    echo "  - HTTPS: ${HTTPS_URL}"
    echo ""
    echo "Default Credentials:"
    echo "  - Username: admin@admin.net"
    echo "  - Password: admin"
    echo ""
    echo "  These are Xen Orchestra's published defaults - every install starts"
    echo "  with them, so anyone who can reach ${HTTPS_URL} can log in"
    echo "  as a full administrator until you change them. Xen Orchestra holds"
    echo "  your pool's root credentials, so treat this as the first task, not"
    echo "  a later one:"
    echo ""
    echo "    1. Open ${HTTPS_URL} and sign in as admin@admin.net / admin"
    echo "    2. Go to Settings -> Users, or the account menu -> Profile"
    echo "    3. Set a strong, unique password (and enable OTP while you are there)"
    echo ""
    echo "Service Management:"
    echo "  - Start:   sudo systemctl start xo-server"
    echo "  - Stop:    sudo systemctl stop xo-server"
    echo "  - Status:  sudo systemctl status xo-server"
    echo "  - Logs:    sudo journalctl -u xo-server -f"
    echo ""
    echo "To update Xen Orchestra, run:"
    echo "  $0 --update"
    echo ""
    log_warning "HIGHLY RECOMMENDED: change the default admin@admin.net password now."
    log_warning "Until you do, this installation accepts a publicly known login."
    echo ""
}

# Main installation function
install_xo() {
    log_info "Starting Xen Orchestra installation..."

    check_required_commands
    check_not_root
    check_sudo
    check_systemctl
    require_build_memory
    load_config
    detect_package_manager
    detect_os
    install_dependencies
    check_git
    require_remote_branch
    install_nodejs
    install_yarn
    create_service_user
    setup_redis
    clone_repository
    build_xo
    generate_ssl_certificate
    configure_xo
    create_systemd_service
    configure_sudo
    configure_xenstore_access
    configure_firewall
    start_service
    print_summary
}

# Install XO Proxy on a Xen pool master
install_xo_proxy() {
    # Handles the XO API token or password: no XO_DEBUG trace inside, see the
    # note at the top of this file.
    local -
    set +x
    log_info "Starting XO Proxy installation..."
    echo ""

    # Detect package manager early
    detect_package_manager

    # Check if expect is installed
    if ! command -v expect &>/dev/null; then
        log_info "Installing expect for automated SSH interaction..."
        pkg_update_soft
        # shellcheck disable=SC2086
        run_cmd $PKG_INSTALL expect
    fi

    # Prompt for Pool Master connection info
    echo "=============================================="
    echo "  Pool Master Connection Information"
    echo "=============================================="
    echo ""

    while true; do
        read -rp "IP address of Pool Master: " POOL_MASTER_IP || {
            log_error "No input"; exit 1
        }
        is_ipv4 "$POOL_MASTER_IP" && break
        log_warning "Please enter an IPv4 address such as 192.168.1.10."
    done

    read -rp "Host username [root]: " HOST_USERNAME
    HOST_USERNAME=${HOST_USERNAME:-root}

    read -rsp "Host password: " HOST_PASSWORD
    echo ""
    if [[ -z "$HOST_PASSWORD" ]]; then
        log_error "Host password is required"
        exit 1
    fi

    # Check the pool master's host key before the password is sent.
    #
    # The password goes to whatever answers on that address, so the host key
    # is checked first, the same way --deploy does it: shown for confirmation,
    # or compared with XO_DEPLOY_POOL_FINGERPRINT. The checked key is pinned in
    # a run-scoped known_hosts that both ssh calls and the expect helper use.
    # deploy_verify_host_key and deploy_pin_pool_host_key work in
    # DEPLOY_WORKDIR, which --proxy has no other use for.
    DEPLOY_WORKDIR=$(mktemp -d --tmpdir xo-proxy-work-XXXXXX)
    chmod 700 "$DEPLOY_WORKDIR"
    DEPLOY_POOL_KNOWN_HOSTS=""
    add_exit_cleanup 'rm -rf "$DEPLOY_WORKDIR"'
    deploy_verify_host_key
    pool_master_hostkey_opts

    # Test SSH connection
    #
    # `sshpass -e` reading $SSHPASS, never `sshpass -p "$password"`: an argument
    # is visible in the process list for the life of the call, so any other user
    # on this workstation can read the pool master's root password out of `ps`.
    # The environment of another user's process is not readable the same way.
    # This is what dom0_exec already does; these calls predate it.
    # sshpass is a convenience, not a requirement: it feeds the password to ssh
    # so it is not typed a second time. Its absence is reported rather than
    # fixed -- installing a package onto the operator's machine to save one
    # prompt is a change they did not ask for, and the connection works without
    # it. ssh asks for the password itself, so its prompt must not be
    # redirected away here.

    log_info "Testing SSH connection to $HOST_USERNAME@$POOL_MASTER_IP..."
    local ssh_ok=0
    # ssh's errors are kept, not discarded, so a failure can say what went wrong
    # (a password prompt is written to the terminal, not to stderr).
    local ssh_err="${DEPLOY_WORKDIR}/ssh-test-err"
    if command -v sshpass >/dev/null 2>&1; then
        SSHPASS="$HOST_PASSWORD" sshpass -e ssh "${POOL_HOSTKEY_OPTS[@]}" -o ConnectTimeout=10 "$HOST_USERNAME@$POOL_MASTER_IP" "echo 'Connection successful'" >/dev/null 2>"$ssh_err" || ssh_ok=$?
    else
        log_info "sshpass is not installed, so ssh will ask for that password once more."
        log_info "  (installing sshpass would avoid the second prompt; nothing else changes)"
        ssh "${POOL_HOSTKEY_OPTS[@]}" -o ConnectTimeout=10 "$HOST_USERNAME@$POOL_MASTER_IP" "echo 'Connection successful'" >/dev/null 2>"$ssh_err" || ssh_ok=$?
    fi
    if ((ssh_ok != 0)); then
        explain_pool_master_ssh_failure "$ssh_err"
        exit 1
    fi
    log_success "SSH connection successful"

    # Get XO Proxy configuration from user
    echo ""
    echo "=============================================="
    echo "  XO Proxy Configuration"
    echo "=============================================="
    echo ""

    while true; do
        read -rp "IP address for proxy [dhcp]: " PROXY_IP || {
            log_error "No input"; exit 1
        }
        PROXY_IP=${PROXY_IP:-dhcp}
        is_ipv4_or_dhcp "$PROXY_IP" && break
        log_warning "Please enter an IPv4 address, or press Enter for dhcp."
    done

    while true; do
        read -rp "Custom NTP server (leave blank for default): " NTP_SERVER || {
            log_error "No input"; exit 1
        }
        [[ -z "$NTP_SERVER" ]] && break
        is_host_or_ipv4 "$NTP_SERVER" && break
        log_warning "Please enter a host name or IPv4 address, or leave blank."
    done

    # With XO_API_TOKEN set, xo-cli is registered with the token, so the XO web
    # login is never used. Vates' deploy script still asks for an account and
    # password; they only become the proxy's updater credentials, which
    # have to be re-entered with `xoa-updater register` on the proxy in any
    # case (see the README), so empty answers are sent instead of prompting.
    if [[ -n "${XO_API_TOKEN:-}" ]]; then
        log_info "XO_API_TOKEN is set: not asking for a Xen Orchestra login."
        XO_USERNAME=""
        XO_PASSWORD=""
    else
        echo ""
        echo "=============================================="
        echo "  Xen Orchestra Credentials"
        echo "=============================================="
        echo ""

        read -rp "Xen Orchestra login username: " XO_USERNAME
        if [[ -z "$XO_USERNAME" ]]; then
            log_error "Xen Orchestra username is required"
            exit 1
        fi

        read -rsp "Xen Orchestra login password: " XO_PASSWORD
        echo ""
        if [[ -z "$XO_PASSWORD" ]]; then
            log_error "Xen Orchestra password is required"
            exit 1
        fi
    fi

    # Copy the companion expect script to a temp file for execution
    log_info "Creating installation script..."

    local HELPER_SCRIPT="${SCRIPT_DIR}/xo-proxy-helper.exp"
    if [[ ! -f "$HELPER_SCRIPT" ]]; then
        log_error "xo-proxy-helper.exp not found at ${HELPER_SCRIPT}"
        log_error "Ensure xo-proxy-helper.exp is in the same directory as this script."
        exit 1
    fi

    TEMP_SCRIPT=$(mktemp --tmpdir xo-proxy-XXXXXX)
    cp "$HELPER_SCRIPT" "$TEMP_SCRIPT"
    chmod 700 "$TEMP_SCRIPT"
    # Matches deploy_cleanup/tpl_cleanup elsewhere: an EXIT trap so a failure
    # between here and the explicit rm below (a signal, a parsing error under
    # set -euo pipefail) doesn't leave a copy of the helper script in /tmp.
    add_exit_cleanup 'rm -f "$TEMP_SCRIPT"; rm -rf "$DEPLOY_WORKDIR"'

    # Run the expect script
    log_info "Starting XO Proxy installer on Pool Master..."
    log_info "This may take several minutes..."
    echo ""

    # Passwords go via environment, not argv: a process's command line is
    # readable by any other local user (ps, /proc/<pid>/cmdline) for as long
    # as it runs, while its environment is not. Matches the SSHPASS/-e
    # pattern used for the sshpass calls elsewhere in this script.
    #
    # XO_HELPER_KNOWN_HOSTS: the pinned pool master key from above, so the
    # helper's own ssh is held to it too. Empty when the key was already in
    # the operator's known_hosts, which ssh enforces by itself.
    OUTPUT=$(XO_HELPER_HOST_PASSWORD="$HOST_PASSWORD" XO_HELPER_XO_PASSWORD="$XO_PASSWORD" \
        XO_HELPER_KNOWN_HOSTS="$DEPLOY_POOL_KNOWN_HOSTS" \
        "$TEMP_SCRIPT" "$POOL_MASTER_IP" "$HOST_USERNAME" "$PROXY_IP" "$NTP_SERVER" "$XO_USERNAME" 2>&1 | tee /dev/tty)

    # Extract values from output (look after CAPTURED_VALUES marker)
    ACTUAL_PROXY_IP=$(echo "$OUTPUT" | grep "^PROXY_IP=" | tail -1 | cut -d'=' -f2)
    PROXY_UUID=$(echo "$OUTPUT" | grep "^PROXY_UUID=" | tail -1 | cut -d'=' -f2)
    AUTH_TOKEN=$(echo "$OUTPUT" | grep "^AUTH_TOKEN=" | tail -1 | cut -d'=' -f2)

    # Clean up temp script and the pinned host key; nothing below uses ssh.
    rm -f "$TEMP_SCRIPT"
    rm -rf "$DEPLOY_WORKDIR"
    DEPLOY_WORKDIR=""
    DEPLOY_POOL_KNOWN_HOSTS=""
    remove_exit_cleanup 'rm -f "$TEMP_SCRIPT"; rm -rf "$DEPLOY_WORKDIR"'
    remove_exit_cleanup 'rm -rf "$DEPLOY_WORKDIR"'

    # Use user-specified IP if not captured
    if [[ -z "$ACTUAL_PROXY_IP" ]]; then
        if [[ "$PROXY_IP" != "dhcp" ]] && [[ "$PROXY_IP" != "DHCP" ]]; then
            ACTUAL_PROXY_IP="$PROXY_IP"
        else
            log_warning "Could not detect DHCP-assigned IP address"
            read -rp "Please enter the assigned IP address: " ACTUAL_PROXY_IP
        fi
    fi

    # Validate we got the required information
    if [[ -z "$PROXY_UUID" ]] || [[ -z "$AUTH_TOKEN" ]]; then
        log_warning "Could not automatically extract UUID and/or authentication token"

        if [[ -z "$PROXY_UUID" ]]; then
            read -rp "Please enter the XO Proxy UUID: " PROXY_UUID
        fi

        if [[ -z "$AUTH_TOKEN" ]]; then
            read -rp "Please enter the authentication token: " AUTH_TOKEN
        fi
    fi

    echo ""
    log_success "XO Proxy installation completed on Pool Master"
    log_info "Proxy IP:   $ACTUAL_PROXY_IP"
    log_info "Proxy UUID: $PROXY_UUID"
    log_info "Auth Token: ${AUTH_TOKEN:0:20}..."

    # Install xo-cli locally
    echo ""
    log_info "Installing xo-cli..."
    if command -v xo-cli &>/dev/null; then
        log_info "xo-cli is already installed"
    else
        if ! command -v npm &>/dev/null; then
            log_error "npm is not installed. Please install Node.js first."
            exit 1
        fi
        run_cmd sudo npm i -g xo-cli
        log_success "xo-cli installed"
    fi

    # Register xo-cli with local Xen Orchestra
    log_info "Registering xo-cli with Xen Orchestra..."

    # The XO this installer was configured for, which is not always this
    # machine (XO_URL), so not a hardcoded http://localhost.
    local XO_REGISTER_URL
    XO_REGISTER_URL=$(tpl_api_base_url)

    # Create a temporary expect script for xo-cli registration
    XO_CLI_SCRIPT=$(mktemp --tmpdir xo-cli-XXXXXX)
    chmod 700 "$XO_CLI_SCRIPT"
    add_exit_cleanup 'rm -f "$XO_CLI_SCRIPT"'
    cat >"$XO_CLI_SCRIPT" <<'XO_CLI_EXPECT_END'
#!/usr/bin/expect -f

set timeout 30
set username [lindex $argv 0]
set url      [lindex $argv 1]
# From the environment, not argv: see the caller.
set password $env(XO_CLI_REG_PASSWORD)

spawn xo-cli register --au $url $username

expect {
    -re "Password:" {
        send "$password\r"
        exp_continue
    }
    timeout {
        send_user "\nTimeout during xo-cli registration\n"
        exit 1
    }
    eof
}

# Hand xo-cli's own exit status back to the caller. Without this the script
# always exited 0, so a rejected login was reported
# as a successful registration.
lassign [wait] pid spawnid os_error status
exit $status
XO_CLI_EXPECT_END

    chmod +x "$XO_CLI_SCRIPT"

    # A configured API token is used instead of the username and password.
    # It works for accounts with MFA, which the password login cannot.
    # `xo-cli register --token` takes the token only as an argument, visible
    # to every local user in ps, and all it does is write xo-cli's settings
    # file -- so that file is written directly instead (xo_cli_write_config).
    # Like `register --token`, this does not contact XO; a bad token shows up
    # at proxy.register below.
    if [[ -n "${XO_API_TOKEN:-}" ]]; then
        log_info "Using XO_API_TOKEN from the config to register xo-cli."
        if xo_cli_write_config "${XDG_CONFIG_HOME:-$HOME/.config}" "$XO_REGISTER_URL" XO_API_TOKEN; then
            log_success "xo-cli registered with Xen Orchestra"
        else
            log_warning "Failed to register xo-cli with XO_API_TOKEN"
            log_info "Check the token in xo-config.cfg, or remove it to log in with a username and password."
            rm -f "$XO_CLI_SCRIPT"
            remove_exit_cleanup 'rm -f "$XO_CLI_SCRIPT"'
            exit 1
        fi
    # The password goes to the expect script through its environment, which
    # other local users cannot read, not as an argument, which they can (ps,
    # /proc/<pid>/cmdline) for as long as the login takes.
    elif XO_CLI_REG_PASSWORD="$XO_PASSWORD" "$XO_CLI_SCRIPT" "$XO_USERNAME" "$XO_REGISTER_URL"; then
        log_success "xo-cli registered with Xen Orchestra"
    else
        log_warning "Failed to register xo-cli automatically"
        log_info "If this account uses MFA, set XO_API_TOKEN in xo-config.cfg and run again."
        log_info "Or run manually: xo-cli register --au $XO_REGISTER_URL $XO_USERNAME"
        rm -f "$XO_CLI_SCRIPT"
        remove_exit_cleanup 'rm -f "$XO_CLI_SCRIPT"'
        exit 1
    fi

    rm -f "$XO_CLI_SCRIPT"
    remove_exit_cleanup 'rm -f "$XO_CLI_SCRIPT"'

    # Register the proxy with Xen Orchestra
    log_info "Registering XO Proxy with Xen Orchestra..."

    if xo_cli_proxy_register "${XDG_CONFIG_HOME:-$HOME/.config}" "$ACTUAL_PROXY_IP:443" "$PROXY_UUID" AUTH_TOKEN; then
        log_success "XO Proxy registered successfully!"
    else
        log_error "Failed to register XO Proxy"
        # The command carries the proxy's full token, so it goes to the
        # terminal only: log_info would also write it to --log-file.
        log_info "You can register manually with the command below (not written to the log file):"
        echo "xo-cli proxy.register authenticationToken=\"$AUTH_TOKEN\" address=\"$ACTUAL_PROXY_IP:443\" vmUuid=\"$PROXY_UUID\""
        exit 1
    fi

    # Print summary
    echo ""
    echo "=============================================="
    log_success "XO Proxy Installation Complete!"
    echo "=============================================="
    echo ""
    echo "Proxy Details:"
    echo "  - IP Address: $ACTUAL_PROXY_IP"
    echo "  - UUID:       $PROXY_UUID"
    echo "  - Auth Token: ${AUTH_TOKEN:0:20}..."
    echo ""
    echo "The proxy has been registered with your Xen Orchestra instance."
    echo "You can manage it from the Xen Orchestra web interface."
    echo ""
    echo "Next: register the proxy's updater and move it to the '${XO_PROXY_CHANNEL:-latest}' channel."
    echo ""
    echo "1. On the pool master ($POOL_MASTER_IP), set a password for the proxy's 'xoa' user"
    echo "   (choose your own) and reboot the proxy VM:"
    echo "     xe vm-param-set uuid=$PROXY_UUID xenstore-data:vm-data/system-account-xoa-password='<your password>'"
    echo "     xe vm-reboot uuid=$PROXY_UUID"
    echo "2. SSH to the proxy as 'xoa' ($ACTUAL_PROXY_IP) and run:"
    echo "     sudo xoa-updater register"
    echo "     sudo xoa-updater configure-channel xo-proxy-appliance-${XO_PROXY_CHANNEL:-latest}"
    echo "     sudo xoa-updater upgrade"
    echo "     sudo xoa-updater upgrade     (run it twice: the first run only updates xoa-updater itself)"
    echo "   The Upgrade button on XO's Proxies page does the same, also pressed twice."
    echo "   register needs a free xen-orchestra.com account; see the README."
    echo ""
}

# ============================================================================
# Deploy Xen Orchestra to a new VM on a XenServer/XCP-ng pool
#
# Unlike every other operation in this script, --deploy runs on your
# workstation rather than on the machine XO will live on. It:
#
#   1. Opens one multiplexed SSH connection to the pool master and drives `xe`
#      over it (the pool master already has `xe`; your workstation needs no
#      XAPI tooling at all).
#   2. Creates a VM and streams a stock Debian cloud image straight from
#      cloud.debian.org into its root disk, so nothing lands on dom0's small
#      root filesystem and there is no appliance image to host or keep current.
#   3. Attaches a cloud-init NoCloud config drive that creates the admin user,
#      installs your SSH key, sets the static address, and clones this repo.
#   4. SSHes into the finished VM and runs this same script with
#      --install --non-interactive, streaming the output to your terminal.
#
# The result is an ordinary VM with a checkout of this repo in it, so --update
# and friends work there from then on exactly as they do anywhere else.
# ============================================================================

# Debian cloud image used for the guest. Overridable from the environment for
# testing or to pin an older release. The `.raw` variant is deliberate: XAPI
# imports raw disks natively, so nothing has to convert a qcow2 and no qemu-img
# is needed on either end.
#
# `generic`, not `genericcloud`. The two are published side by side, are the
# same size, and differ in the kernel they carry:
#
#   genericcloud  vmlinuz-6.12.107+deb13-cloud-amd64
#   generic       vmlinuz-6.12.107+deb13-amd64
#
# The cloud kernel is trimmed for headless VMs and ships neither the `bochs`
# framebuffer driver nor a compiled-in `efi-framebuffer`. XCP-ng documents the
# consequence (https://xcp-ng.org/docs/guests.html, "Distorted display console
# on Ubuntu UEFI VMs"): with no suitable driver the guest falls back to
# simple-framebuffer, which OVMF's VGA initialisation does not agree with, and
# the console renders as scrambled colour. The VM itself is fine -- it boots,
# gets an IP and runs the guest agent -- so nothing reports an error. Under BIOS
# the guest uses plain VGA text mode and the problem does not appear, which is
# what makes it look like a firmware bug rather than a missing driver.
XO_DEPLOY_IMAGE_VERSION="${XO_DEPLOY_IMAGE_VERSION:-13}"
XO_DEPLOY_IMAGE_RELEASE="${XO_DEPLOY_IMAGE_RELEASE:-trixie}"
XO_DEPLOY_IMAGE_URL="${XO_DEPLOY_IMAGE_URL:-https://cloud.debian.org/images/cloud/${XO_DEPLOY_IMAGE_RELEASE}/latest/debian-${XO_DEPLOY_IMAGE_VERSION}-generic-amd64.raw}"

# The raw image is 3 GB; the root VDI must be at least that large for the
# import to fit, and cloud-init's growpart expands the filesystem to whatever
# size we actually create.
XO_DEPLOY_MIN_DISK_GB=10
# The admin password is the credential the finished VM is left with -- the
# deploy key is destroyed on the way out -- so it carries more weight than a
# convenience password and the floor is set accordingly.
XO_DEPLOY_MIN_PASSWORD_LEN=12

# Populated by the deploy_* prompt functions below.
DEPLOY_SSH_CTL=""
DEPLOY_WORKDIR=""
DEPLOY_CHOICE=""
DEPLOY_ADMIN_PASSWORD_HASH=""
DEPLOY_ADMIN_SSH_PWAUTH="false"
DEPLOY_REPO_DIR="/opt/install_xen_orchestra"
DEPLOY_CIDATA_VDI=""
DEPLOY_CIDATA_VBD=""
DEPLOY_CONFIG_BASE=""
DEPLOY_CONFIG_BASE_LABEL="sample-xo-config.cfg (defaults)"
DEPLOY_VM_STARTED="false"
DEPLOY_VM_UUID=""
DEPLOY_ROOT_VDI=""
# The pool storage and network everything built on the pool lands on -- the
# deploy VM, and both template build paths. Set by deploy_pick_sr /
# deploy_pick_network when the operator is asked, by tpl_resolve_storage and
# tpl_resolve_network on the SSH build path, and by tpl_api_resolve_targets on
# the API one. Declared empty here because tpl_api_vm_create_body reads
# both while assembling a request body, and under `set -u` an unset one kills
# the run rather than sending a wrong value.
DEPLOY_SR_UUID=""
DEPLOY_NETWORK_UUID=""
# Whether the guest tools ISO was attached. A pool missing the ISO is a warning
# rather than a failure, so the eject step needs to know whether there is
# anything to eject.
DEPLOY_TOOLS_ATTACHED="false"
# Set once the deploy has actually finished. deploy_cleanup runs on every exit,
# success included, so the failure paths it drives need a way to tell the two
# apart -- without this, a perfectly good deploy ends by offering to destroy
# the VM it just built.
DEPLOY_SUCCEEDED="false"
DEPLOY_SUDO_HARDENED="false"
# The operator's own public key, if they gave one, and the throwaway deployment
# key's public half, which deploy_revoke_deploy_key needs in order to find and
# remove exactly its own line from the guest's authorized_keys.
DEPLOY_USER_PUBKEY=""
DEPLOY_PUBKEY=""
DEPLOY_KEY_REVOKED="false"
# Declared here so the post-install hardening steps can test it under `set -u`
# even on a path that never reached deploy_wait_for_guest.
DEPLOY_SSH_OPTS=()
# The run-scoped known_hosts holding the pool master key deploy_verify_host_key
# checked. Empty until then, which is what keeps dom0_exec usable under `set -u`
# on the paths that run before the check.
DEPLOY_POOL_KNOWN_HOSTS=""
# Set by pool_master_hostkey_opts.
POOL_HOSTKEY_OPTS=()

# Suppressing `set -x` around anything that touches the pool password.
#
# XO_DEBUG=1 traces the whole run, and the deploy path hands the password to
# sshpass and into XAPI's XML-RPC body on nearly every call — all of which
# xtrace prints verbatim, which is exactly what the "sensitive values are
# masked" note at the top of this file promises it does not do. The functions
# that touch the password therefore open with:
#
#     local -     # bash restores the shell options when this function returns
#     set +x
#
# which is nesting-safe: each function restores the state it was called with,
# so deploy_xapi_login calling dom0_exec puts tracing back exactly once.

# Escape a value for an XML text node.
#
# XAPI is spoken to over XML-RPC, so a perfectly valid password containing &,
# < or > would otherwise produce a malformed request and a login failure with
# no visible cause.
xml_escape() {
    local s="$1"
    # The backslashes matter: since bash 5.2 an unquoted & in the replacement
    # of ${var//pat/repl} stands for the matched text, so "&lt;" would expand
    # to "<lt;". \& is the literal ampersand on every bash that runs this.
    s="${s//&/\&amp;}"
    s="${s//</\&lt;}"
    s="${s//>/\&gt;}"
    printf '%s' "$s"
}

# The one definition of an IPv4 address's shape. Every prompt and is_ipv4 use
# this; do not write the pattern out again.
IPV4_SHAPE_REGEX='^([0-9]{1,3}\.){3}[0-9]{1,3}$'

# Validate a dotted-quad IPv4 address, octet by octet.
#
# The shape regex used at the prompts accepts 999.999.999.999, which would go
# straight into cloud-init's network-config and produce a guest that never
# comes up — and that we would then wait 10 minutes for.
is_ipv4() {
    local addr="$1" octet
    [[ "$addr" =~ $IPV4_SHAPE_REGEX ]] || return 1
    local IFS='.'
    for octet in $addr; do
        ((10#$octet <= 255)) || return 1
    done
    return 0
}

# Accept a host name or an IPv4 address (for example an NTP server). Anything
# made only of digits and dots must be a real IPv4 address, so 999.1.1.1 and
# 10.0.0. are refused rather than treated as odd-looking names.
is_host_or_ipv4() {
    local v="$1"
    [[ -n "$v" && ${#v} -le 253 ]] || return 1
    [[ "$v" =~ ^[0-9.]+$ ]] && {
        is_ipv4 "$v"; return
    }
    [[ "$v" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] && [[ "$v" != *..* ]]
}

# The proxy's address: an IPv4 address, or "dhcp" to let the network assign one.
is_ipv4_or_dhcp() {
    [[ "${1,,}" == "dhcp" ]] || is_ipv4 "$1"
}

# Validate a TCP port. The installer inside the VM rejects anything outside
# 1-65535, but by the time it runs the VM already exists — so the same bound
# is enforced at the prompt.
is_port() {
    [[ "$1" =~ ^[0-9]+$ ]] || return 1
    ((10#$1 >= 1 && 10#$1 <= 65535))
}

# Accept only a URL we are willing to hand to a remote shell.
#
# The image URL reaches the pool master inside a single-quoted `curl` argument.
# Inside single quotes the one character that can break out is another single
# quote; whitespace and control characters are never valid in a URL anyway and
# would split the argument.
is_safe_url() {
    case "$1" in
        http://* | https://*) ;;
        *) return 1 ;;
    esac
    [[ "$1" != *"'"* ]] || return 1
    [[ "$1" != *[[:space:]]* ]] || return 1
    return 0
}

# Run a command on the pool master.
#
# Every call multiplexes over one master SSH connection, so authentication
# happens exactly once no matter how many `xe` commands the deploy runs.
#
# sshpass is used when present — it feeds the password from $SSHPASS rather
# than argv, keeping it out of `ps`, and means a single prompt for the whole
# run. It is not required though: without it plain ssh asks for the password
# itself when the master connection opens, which is one extra prompt and no
# package to install. Set by deploy_connect_pool_master.
DEPLOY_AUTH_MODE="prompt"

# The ssh options that bind a connection to the pool master's checked key,
# left in POOL_HOSTKEY_OPTS. Used by dom0_exec (--deploy, the template
# builder's SSH path) and by --proxy's ssh calls; the expect helper gets the
# same file through XO_HELPER_KNOWN_HOSTS.
#
# Fingerprinting a key and then connecting under `accept-new` against the
# default known_hosts verifies one transaction and trusts another: nothing
# stops a different key -- or the same host's RSA key, when the ED25519 one
# was what was shown -- being accepted at connect time. Pinning the checked
# key into a run-scoped file and demanding StrictHostKeyChecking=yes is what
# makes the check bind to the session that carries the host password. This
# is the same pattern deploy_wait_for_guest already uses for the guest.
#
# Before the check has run (DEPLOY_POOL_KNOWN_HOSTS empty) there is nothing to
# pin against, so `accept-new` stands -- but every caller runs
# deploy_verify_host_key before the first connection that carries the
# password. It also stands when the key was already in the operator's own
# known_hosts, where ssh enforces it anyway.
pool_master_hostkey_opts() {
    if [[ -n "$DEPLOY_POOL_KNOWN_HOSTS" && -s "$DEPLOY_POOL_KNOWN_HOSTS" ]]; then
        POOL_HOSTKEY_OPTS=(
            -o UserKnownHostsFile="$DEPLOY_POOL_KNOWN_HOSTS"
            -o StrictHostKeyChecking=yes
        )
    else
        POOL_HOSTKEY_OPTS=(-o StrictHostKeyChecking=accept-new)
    fi
}

# Say why an ssh login to the pool master failed, from ssh's own error text.
#
# ssh exits 255 for every failure -- a changed host key, a wrong password, an
# unreachable host -- so the exit status cannot tell them apart. The text can.
# Both --proxy and --deploy used to answer every failure with "check your
# credentials", which sent someone whose password was fine (the host had been
# reinstalled, so its host key changed and ssh stopped before asking for the
# password) to retype it. Do not add a third copy of this message. (#129)
#
# Argument: a file holding what ssh wrote to stderr.
explain_pool_master_ssh_failure() {
    local err_file="$1" err="" last
    [[ -r "$err_file" ]] && err=$(<"$err_file")

    case "$err" in
        *"REMOTE HOST IDENTIFICATION HAS CHANGED"* | *"Host key verification failed"*)
            log_error "The SSH host key of ${POOL_MASTER_IP} is not the one this machine saved earlier."
            log_error "Your password was not tried. This happens after a host is reinstalled."
            log_error "  1. On that host's own console, run:"
            log_error "       ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
            log_error "  2. If that fingerprint is the one you expect, make this machine forget the old key:"
            log_error "       ssh-keygen -R ${POOL_MASTER_IP}"
            log_error "  3. Run this again. It will show the new fingerprint for you to confirm."
            log_error "If the fingerprints differ, stop: something else is answering on that address."
            ;;
        *"Permission denied"*)
            log_error "The pool master refused the login. Check the user name and password."
            ;;
        *"timed out"* | *"Connection refused"* | *"No route to host"* | *"Could not resolve"* | *"unreachable"*)
            log_error "Could not reach ${POOL_MASTER_IP} on port 22. Check the address and that the host is up."
            ;;
        *)
            log_error "Could not log in to the pool master."
            ;;
    esac

    # Whatever the cause, show what ssh itself said last.
    last=$(printf '%s\n' "$err" | grep -v '^[[:space:]]*$' | tail -n 1)
    [[ -n "$last" ]] && log_error "ssh said: ${last}"
    return 0
}

dom0_exec() {
    # sshpass reads the password from the environment, which xtrace would print.
    local -
    set +x

    local rc=0
    local common=(
        -o ControlMaster=auto
        -o ControlPath="$DEPLOY_SSH_CTL"
        -o ControlPersist=600
        -o ConnectTimeout=15
    )

    pool_master_hostkey_opts
    common+=("${POOL_HOSTKEY_OPTS[@]}")
    if [[ "$DEPLOY_AUTH_MODE" == "sshpass" ]]; then
        SSHPASS="$HOST_PASSWORD" sshpass -e ssh "${common[@]}" \
            "${HOST_USERNAME}@${POOL_MASTER_IP}" "$@" || rc=$?
    else
        ssh "${common[@]}" "${HOST_USERNAME}@${POOL_MASTER_IP}" "$@" || rc=$?
    fi
    return $rc
}

# Run an `xe` command on the pool master and return its output with the
# trailing whitespace and CRs that xe likes to emit stripped off.
dom0_xe() {
    dom0_exec "xe $*" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

# ---------------------------------------------------------------------------
# Getting bytes into a VDI
#
# `xe vdi-import filename=/dev/stdin` does not work: XCP-ng 8.3 fails it with
# VDI_IO_ERROR whether the pipe comes from a local command or from SSH, because
# XAPI needs a seekable source of known length. XAPI's own HTTP endpoint,
# /import_raw_vdi, is the supported path, and it likewise rejects chunked
# transfer encoding.
#
# So we PUT to that endpoint from the pool master itself, streaming, with the
# length supplied by hand:
#
#   curl <image> | curl -T - -H 'Transfer-Encoding:' -H 'Content-Length: N'
#
# -T - streams stdin through a read callback instead of buffering it, which
# matters enormously: the obvious alternative (--data-binary @-) reads the
# whole body into memory first and dies with "out of memory" on a 1 GiB
# payload, let alone a 3 GiB image.
#
# Running it on the pool master means the image never crosses the operator's
# link. This streaming PUT is the fallback, though: by default the image is
# first staged in /var/tmp on dom0 and PUT from that file (see
# deploy_import_vdi_staged and deploy_import_vdi_from_url).
#
# All of this is verified by tests/probe-xapi-deploy.sh against a real host.
# ---------------------------------------------------------------------------

DEPLOY_SESSION=""

# Log in to XAPI and set DEPLOY_SESSION to the resulting opaque reference.
#
# The login runs on the pool master against localhost, so --deploy needs only
# SSH to the host and never requires the operator's machine to reach port 443.
# The XML body goes over stdin and straight into curl's stdin on the far end:
# it never appears in dom0's process list and never lands on dom0's disk, where
# a fixed /tmp path would have been readable by any other local account for the
# duration of the request (and would have collided with a concurrent deploy).
# DELIBERATELY NOT deploy_xapi_call, and this is the only pair that is not.
#
# Two reasons, both specific to the session calls. This one carries the host
# password, so it pipes the body through stdin under `set +x` and must not go
# near a shared helper whose tracing behaviour could change under it. And it
# has no session to pass -- it is the call that creates one -- so the helper's
# whole shape, "method plus session plus arguments", does not fit.
# deploy_xapi_logout stays beside it for symmetry: the two are read together.
#
# Every other XAPI call goes through deploy_xapi_call. Do not add a third
# hand-rolled envelope; there was one, and it silently missed the --max-time
# the shared helper applies.
deploy_xapi_login() {
    local -
    set +x

    local xml
    xml=$(printf '<?xml version="1.0"?><methodCall><methodName>session.login_with_password</methodName><params><param><value><string>%s</string></value></param><param><value><string>%s</string></value></param></params></methodCall>' \
        "$(xml_escape "$HOST_USERNAME")" "$(xml_escape "$HOST_PASSWORD")")

    local reply
    reply=$(printf '%s' "$xml" | dom0_exec \
        "curl -sk --max-time 30 -H 'Content-Type: text/xml' \
              --data-binary @- https://localhost/" 2>/dev/null) || true

    DEPLOY_SESSION=$(grep -o 'OpaqueRef:[A-Za-z0-9._-]*' <<<"$reply" | head -1 || true)

    if [[ -z "$DEPLOY_SESSION" ]]; then
        log_error "Could not log in to XAPI on the pool master."
        log_error "SSH works, so this is usually a wrong password for the XAPI user."
        exit 1
    fi
}

# Release the XAPI session. Best-effort: sessions expire on their own.
deploy_xapi_logout() {
    [[ -n "$DEPLOY_SESSION" ]] || return 0
    local xml
    xml=$(printf '<?xml version="1.0"?><methodCall><methodName>session.logout</methodName><params><param><value><string>%s</string></value></param></params></methodCall>' \
        "$(xml_escape "$DEPLOY_SESSION")")
    printf '%s' "$xml" | dom0_exec \
        "curl -sk --max-time 10 -H 'Content-Type: text/xml' \
              --data-binary @- https://localhost/ >/dev/null" >/dev/null 2>&1 || true
    DEPLOY_SESSION=""
}

# Stream a remote image straight into a VDI, entirely on the pool master.
# Arguments: VDI uuid, source URL
# The streaming import's remote program, in its own function so it survives one
# round of shell quoting instead of three, and so the tests can read it.
#
# The pipeline is built by hand rather than written as `curl | curl` because a
# plain pipe deadlocks when the download dies: the upload has already promised
# XAPI an exact Content-Length, so it sits waiting to send bytes that are never
# coming while XAPI waits for them, and neither notices. --speed-time does not
# save it -- by then curl is waiting for a response, not transferring, so the
# speed meter has stopped ticking and only --max-time 3600 eventually fires.
# Watching the download's exit status and killing the upload ends it at once.
deploy_stream_script() {
    cat <<'STREAM_EOF'
set -o pipefail
url=$1; size=$2; target=$3

# mktemp -d, not mktemp -u: -u hands back a name without creating anything,
# leaving a window in dom0's world-writable /tmp where another process can take
# the path first. A directory is created atomically at mode 700, so the fifo
# inside it cannot be pre-empted or opened by anyone else.
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
fifo="$d/pipe"
mkfifo "$fifo" || exit 1

curl -fsS -L --speed-limit 1024 --speed-time 60 --max-time 3600 "$url" > "$fifo" &
dl=$!

# -L: on a multi-host pool XAPI answers 302 to whichever host can see the SR,
# and an unfollowed redirect uploads nothing while exiting 0. A redirected PUT
# from a fifo cannot be replayed, so the body is read once and the hop is made
# before any of it is sent -- which is what --post302 with -T - gives us here.
curl -sk -f -L --post301 --post302 --post303 \
     --speed-limit 1024 --speed-time 60 --max-time 3600 -T - \
     -H 'Transfer-Encoding:' -H "Content-Length: $size" "$target" < "$fifo" &
ul=$!

if ! wait "$dl"; then
    kill "$ul" 2>/dev/null
    wait "$ul" 2>/dev/null
    exit 1
fi
wait "$ul"
STREAM_EOF
}

# Get the cloud image into a VDI, staging it on the host by preference.
#
# Check a staged image against the checksum its origin publishes.
#
# The size check above catches a download that was cut short. It cannot catch a
# download that arrived complete from the wrong place -- a poisoned mirror, a
# hijacked redirect, a stale cache -- because a substituted image has a
# perfectly consistent Content-Length. Only a cryptographic digest separates
# those, and the whole point of this image is that it becomes the appliance
# holding the pool's root credentials.
#
# Two sources, in order of authority:
#
#   XO_DEPLOY_IMAGE_SHA512  an explicit pin. Like XO_DEPLOY_POOL_FINGERPRINT,
#                           setting it means the check is mandatory: if it
#                           cannot be made, the deploy stops. Always SHA-512,
#                           whatever the origin publishes, because it names the
#                           algorithm in the variable.
#   the origin's sums file  fetched from the image's own directory. Which file
#                           and which algorithm is decided by
#                           deploy_checksum_source. Best effort, because a
#                           private mirror may not carry one -- a missing file
#                           warns, a mismatched digest always fails.
#
# Fetching the sums over the same connection as the image is not the strong
# guarantee a detached signature would be; it defends against a bad mirror or a
# corrupted cache, not against an attacker holding the TLS session for both
# requests. Pin the digest when that distinction matters.
#
# Returns 0 when verified or legitimately skipped, 1 when the image must not be
# imported.
# Decide which checksum file an origin publishes, and in which algorithm.
#
# Prints "<filename> <sha-bits>". Derived from the URL rather than declared in
# the catalogue, so it is one fact in one place for both the deploy path and
# every template row, and adding an image does not mean remembering to state
# its checksum algorithm alongside it.
#
# Two on-disk shapes are handled, and which one a file uses is a property of
# the mirror rather than of the distribution -- so it is read from the file,
# not declared here. See deploy_verify_image_checksum for the parse.
#
#   coreutils   "<hash>  <file>", optionally "*<file>" for binary mode.
#               Debian, Ubuntu and AlmaLinux.
#   BSD tag     "SHA256 (<file>) = <hash>". CentOS Stream, Rocky and Fedora.
#   bare digest the hash alone, in a file named for the one image it covers
#               ("<image>.sha512"). Alpine.
#
# Fedora wraps its file in a PGP clearsigned envelope. That costs the parse
# nothing -- the digest lines inside are ordinary BSD tag lines and the awk
# match ignores the armour -- but note the signature is not checked here, so it
# buys no more trust than any other sums file fetched over the same connection.
#
# AlmaLinux was expected to need the second shape and does not. The comment
# here used to say the whole RHEL family publishes the BSD form and that this
# was why those rows were placeholders. Checked against the mirrors rather than
# taken on trust: repo.almalinux.org publishes a file named CHECKSUM in the
# ordinary coreutils shape with SHA-256 digests, while cloud.centos.org
# publishes a file of the same name in the BSD tag shape. Same filename, same
# family, different format -- which is why the parser tries both rather than
# keying the shape off the origin. Both carry an entry for the "-latest" name
# this catalogue actually requests, not only for the dated filename it points
# at. Fedora has since been read the same way: BSD tag shape, SHA-256, but
# under a version-stamped filename rather than a constant one, which is the
# case the branch below derives instead of naming. Rocky is the same as CentOS
# Stream: dl.rockylinux.org publishes a CHECKSUM in the BSD tag shape with
# SHA-256 digests, filename and all, and the 8, 9 and 10 files each carry an
# entry for the ".latest" name this catalogue requests -- checked on all three
# mirrors -- so it needs the case below and no new parser.
#
# The default is Debian's SHA512SUMS. An unknown origin therefore gets that
# name, does not find it, and warns that the image could not be verified --
# which is the same outcome an unknown origin had before this function existed.
deploy_checksum_source() {
    local url="$1"
    case "$url" in
        *//cloud-images.ubuntu.com/*) printf 'SHA256SUMS 256' ;;
        *//repo.almalinux.org/*) printf 'CHECKSUM 256' ;;
        *//cloud.centos.org/*) printf 'CHECKSUM 256' ;;
        *//dl.rockylinux.org/*) printf 'CHECKSUM 256' ;;
        *//dl-cdn.alpinelinux.org/*)
            # Alpine publishes no shared sums file for its cloud images: each
            # one has its own "<image>.sha512" beside it, holding the SHA-512
            # digest and nothing else -- no filename. Read off the mirror for
            # the 3.24 image this catalogue requests.
            local alpine_base="${url##*/}"
            alpine_base="${alpine_base%%\?*}"
            printf '%s.sha512 512' "$alpine_base"
            ;;
        *//dl.fedoraproject.org/*)
            # Fedora is the one origin here that does not publish a fixed
            # filename: the sums file carries the release and compose in its
            # name, so 43 is Fedora-Cloud-43-1.6-x86_64-CHECKSUM and 44 is
            # Fedora-Cloud-44-1.7-x86_64-CHECKSUM. A constant like the rows
            # above cannot name it, and hardcoding today's compose would break
            # the next respin -- which is exactly what this table avoids by
            # deriving from the URL.
            #
            # Both halves come out of the image's own filename,
            # Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2: drop the
            # "Base-Generic-" that only the image carries, and swap the "."
            # before the architecture for a "-". Read off the mirror, not
            # guessed.
            local base="${url##*/}"
            base="${base%%\?*}"
            local stem="${base%.qcow2}"
            stem="${stem/Cloud-Base-Generic-/Cloud-}"
            stem="${stem/.x86_64/-x86_64}"
            printf '%s-CHECKSUM 256' "$stem"
            ;;
        *) printf 'SHA512SUMS 512' ;;
    esac
}

# The width to tell curl the terminal is, when drawing a progress bar.
#
# One column narrower than it really is, and that subtraction is the whole
# point of this function.
#
# curl draws --progress-bar to exactly COLUMNS characters and redraws with a
# bare carriage return -- no clear-to-end-of-line. A line that exactly fills the
# row leaves the cursor in the final column, and terminals disagree about what
# happens next: some hold the cursor there, others wrap it to the next line, at
# which point curl's next carriage return returns to the wrong line and the bar
# walks down the screen writing over its own percentage. Measured, not assumed:
# `COLUMNS=80 curl --progress-bar` emits a line exactly 80 characters wide.
#
# Reporting one column less leaves a trailing space, so the cursor never
# reaches the edge and no terminal has to make that choice. Reported on
# Termius, where the bar redrew over itself on every update.
#
# curl honours COLUMNS over its own ioctl, which is what makes this fixable
# from here at all. The value is also clamped: 200 is wide enough for any
# sensible bar and stops an absurd width producing an absurd line, and 40 keeps
# it readable at the bottom end. 80 is the fallback when there is no terminal
# to ask, matching menu_compute_layout.
deploy_progress_columns() {
    local cols
    cols=$(tput cols 2>/dev/null) || cols=80
    [[ "$cols" =~ ^[0-9]+$ ]] || cols=80
    ((cols > 200)) && cols=200
    ((cols < 40)) && cols=40
    # The -1 is the fix; the clamp above only bounds it.
    printf '%s' "$((cols - 1))"
}

# Draw a transfer progress bar that grows instead of repainting.
#
# Reads curl's machine-readable progress on stdin and renders it. Used instead
# of curl's own --progress-bar, which redraws the *entire* line on every update
# -- carriage return, every '#', all the padding, the percentage -- so the
# cursor is visibly dragged across the line several times a second. On a local
# terminal that is fast enough to look solid; over SSH, and on clients like
# Termius, it is a cursor visibly scribbling back and forth. Measured, not
# assumed: curl emits "\r" followed by the whole bar per update.
#
# This writes only what changed. The bar is redrawn from the start of the line
# each time, but the line is emitted as one printf and terminated with
# \033[K (clear to end of line) rather than padded with spaces, which is the
# same technique draw_menu uses to repaint without flicker. The cursor is also
# parked at column 0 rather than after the percentage, so it is not left
# hovering in the middle of the output.
#
# --no-progress-meter silences curl's own bar; -w '%{...}' is not usable here
# because it only fires at the end, so the progress comes from curl's
# --progress-bar replacement: reading the transferred byte count from
# curl's stderr is not machine-readable, so this instead polls the output file.
# The caller passes the expected total; without one there is nothing to compute
# a percentage from and a simple byte count is printed.
#
# Deliberately not a second implementation of the menu's drawing code: that
# renders a full screen from an array of items, this renders one line from two
# numbers, and the only thing they share is the escape sequence.
deploy_draw_progress() {
    local file="$1" total="$2" label="${3:-}"
    local got

    got=$(stat -c %s "$file" 2>/dev/null || echo 0)
    [[ "$got" =~ ^[0-9]+$ ]] || got=0
    deploy_draw_progress_n "$got" "$total" "$label"
}

# Draw the bar from a byte count that is already known.
#
# Split out from deploy_draw_progress so the upload can share it: a download
# measures progress by the size of the file arriving, an upload by what has
# been fed to curl, but from there the rendering is identical and must not be
# written twice.
deploy_draw_progress_n() {
    local got="$1" total="$2" label="${3:-}"
    local width cols pct filled i bar eol=$'\033[K'

    [[ "$got" =~ ^[0-9]+$ ]] || got=0

    # Re-read on every draw rather than once per transfer, so resizing the
    # window mid-download re-fits the bar instead of leaving it wrapped. The
    # \033[K below is what clears the tail of a longer previous line when the
    # window is made narrower.
    cols=$(deploy_progress_columns)
    # Leave room for " 100.0%" (7) plus a space, so the bar itself never
    # collides with the percentage the way curl's own can.
    width=$((cols - 9))
    ((width < 10)) && width=10

    if [[ "$total" =~ ^[0-9]+$ ]] && ((total > 0)); then
        ((got > total)) && got=$total
        # Tenths of a percent, integer-only: bash has no floating point, and
        # printing "0%" for the first half-gigabyte of a large image reads as a
        # stalled transfer.
        pct=$((got * 1000 / total))
        filled=$((got * width / total))

        # Nothing to show yet, and nothing has moved since the last draw:
        # return rather than repaint an identical line. Without this the bar
        # is rewritten twice a second even on a stalled transfer.
        if ((filled == DEPLOY_PROGRESS_FILLED && pct == DEPLOY_PROGRESS_PCT)); then
            return 0
        fi

        # Save the cursor, draw the whole line, restore the cursor.
        #
        # \033[7 and \033[8 are the terminal's own save- and restore-cursor
        # controls, and using them is what stops the cursor being visibly
        # dragged across the bar: it is put back exactly where it started, so
        # between updates it never sits inside the bar and never lands in the
        # last column where terminals disagree about wrapping.
        #
        # An earlier version wrote only the newly-filled blocks and then walked
        # the cursor back by hand. That is fewer bytes but the offset has to
        # account for the width of everything printed -- padding that shrinks
        # as the bar grows, a percentage that is four to six characters -- and
        # any drift puts the next blocks in the wrong column, which showed up
        # as gaps in the bar. Save/restore cannot drift, so it is used instead
        # even though it redraws the line.
        #
        # \033[K clears to end of line rather than padding with spaces, the
        # same technique draw_menu uses to repaint without flicker.
        bar=""
        for ((i = 0; i < filled; i++)); do bar+="#"; done
        printf '\0337\r%s%s%*s %5s.%s%%\0338' "$eol" "$bar" \
            "$((width - filled))" "" \
            "$((pct / 10))" "$((pct % 10))" >&2

        DEPLOY_PROGRESS_FILLED=$filled
        DEPLOY_PROGRESS_PCT=$pct
    else
        ((got == DEPLOY_PROGRESS_BYTES)) && return 0
        DEPLOY_PROGRESS_BYTES=$got
        printf '\r%s %s%s' "${label:-transferred}" \
            "$(deploy_human_bytes "$got")" "$eol" >&2
    fi
}

# Bytes as a human-readable size, for progress output.
#
# Integer arithmetic with one decimal place, for the same reason the conversion
# step prints one: a 3.5 GiB image shown as "3 GiB" reads as a wrong number
# rather than a rounded one.
deploy_human_bytes() {
    local b="${1:-0}" tenths
    [[ "$b" =~ ^[0-9]+$ ]] || b=0
    if ((b >= 1073741824)); then
        tenths=$((b / 107374182))
        printf '%s.%s GiB' "$((tenths / 10))" "$((tenths % 10))"
    elif ((b >= 1048576)); then
        tenths=$((b / 104857))
        printf '%s.%s MiB' "$((tenths / 10))" "$((tenths % 10))"
    elif ((b >= 1024)); then
        printf '%s KiB' "$((b / 1024))"
    else
        # Sub-kilobyte is printed as bytes rather than rounded to "0 KiB",
        # which reads as nothing having transferred at all.
        printf '%s B' "$b"
    fi
}

# Run curl with its own meter silenced, drawing ours instead.
#
# The transfer runs in the background so the foreground can poll the growing
# file and redraw. Its exit status is recovered with `wait`, so a failed
# download still fails the build -- the bar must never swallow that.
deploy_curl_with_progress() {
    local file="$1" total="$2"; shift 2
    local pid rc=0

    # Per-transfer state for deploy_draw_progress, which needs to know how much
    # of the bar it has already put on screen in order to append to it. Reset
    # here rather than in the drawing function, which is called once per tick
    # and must not forget what it drew a moment ago. -1 rather than 0 so the
    # first draw always happens, including for a zero-length transfer.
    DEPLOY_PROGRESS_FILLED=0
    DEPLOY_PROGRESS_PCT=-1
    DEPLOY_PROGRESS_BYTES=-1

    curl "$@" &
    pid=$!

    # Two updates a second: fast enough to look live, slow enough that the
    # redraw is not itself the thing chewing the terminal.
    while kill -0 "$pid" 2>/dev/null; do
        deploy_draw_progress "$file" "$total"
        sleep 0.5
    done
    wait "$pid" || rc=$?

    # One final draw so the line ends at the real figure rather than wherever
    # the last poll happened to land, then a newline to release it.
    ((rc == 0)) && deploy_draw_progress "$file" "$total"
    printf '\n' >&2
    return "$rc"
}

# Run a downloading curl on the pool master, drawing our bar from here.
#
# Same problem and same fix as deploy_curl_with_progress, one host removed.
# curl's own --progress-bar repaints the entire line on every update, which is
# what the local paths stopped using; running it over SSH does not change that,
# it only puts the scribbling on the far end of a link that is slower to draw.
#
# Deliberately not a second renderer: the drawing is deploy_draw_progress_n,
# exactly as the local download and the upload use. The only thing that differs
# is where the byte count comes from -- a local download stats the file it is
# writing, and this stats the file on dom0 instead.
#
# The poll is a second dom0_exec per tick. That is affordable only because
# dom0_exec sets ControlMaster/ControlPersist, so each one rides the connection
# already open rather than paying for a fresh SSH handshake twice a second.
#
# curl runs with --no-progress-meter for the same reason the local wrapper
# passes it: its bar is being replaced, not supplemented, and leaving it on
# would put both on the line at once.
deploy_dom0_curl_with_progress() {
    local remote_file="$1" total="$2"; shift 2
    local pid rc=0 got

    DEPLOY_PROGRESS_FILLED=0
    DEPLOY_PROGRESS_PCT=-1
    DEPLOY_PROGRESS_BYTES=-1

    dom0_exec "$@" &
    pid=$!

    while kill -0 "$pid" 2>/dev/null; do
        got=$(dom0_exec "stat -c %s '${remote_file}' 2>/dev/null" | tr -d '\r')
        [[ "$got" =~ ^[0-9]+$ ]] && deploy_draw_progress_n "$got" "$total"
        sleep 0.5
    done
    wait "$pid" || rc=$?

    if ((rc == 0)); then
        got=$(dom0_exec "stat -c %s '${remote_file}' 2>/dev/null" | tr -d '\r')
        [[ "$got" =~ ^[0-9]+$ ]] && deploy_draw_progress_n "$got" "$total"
    fi
    printf '\n' >&2
    return "$rc"
}

# Run an uploading curl, drawing our progress bar from the bytes it has sent.
#
# The download bar can poll the output file as it grows. An upload has no such
# file -- the bytes are leaving, not arriving -- and curl offers no live
# machine-readable progress: --write-out only fires at the end, and its own
# meter is block-buffered when stderr is not a terminal, so a redirected copy
# of it stays empty until the transfer finishes. Checked, not assumed.
#
# So the body is fed through `dd`, which counts what it has written, and curl
# reads from a fifo. dd is run with status=progress, which writes its running
# total to stderr continuously; that is redirected to a file the drawing loop
# reads. Deliberately not `kill -USR1`, dd's other way of reporting: a signal
# sent before dd has installed its handler kills it instead, which is a race
# that would abort the upload carrying the image. status=progress needs no
# signal at all.
#
# The fifo and the mktemp -d around it follow the streaming upload helper
# already in this file: a directory created atomically at mode 700, so the
# path cannot be pre-empted in a world-writable /tmp.
#
# Content-Length is passed explicitly because a fifo has no length curl can
# discover, and XAPI refuses a chunked body. The caller has the size already.
deploy_curl_upload_with_progress() {
    local file="$1" size="$2" outvar="$3"; shift 3
    local d fifo ddpid clpid rc=0 sent

    d=$(mktemp -d) || return 1
    fifo="$d/pipe"
    if ! mkfifo "$fifo" 2>/dev/null; then
        rm -rf "$d"; return 1
    fi
    # Created here, not by dd's 2> in the background job: the poll below can
    # run first, and its `< dd.err` then printed "No such file or directory"
    # over the progress bar.
    : >"$d/dd.err"

    # Writer. Blocks until curl opens the read end, which is why it is
    # backgrounded before curl rather than after.
    dd if="$file" of="$fifo" bs=1M status=progress 2>"$d/dd.err" &
    ddpid=$!

    # The transfer itself. Its stdout is the status code the caller wants, so
    # it is captured rather than printed.
    {
        curl "$@" -H "Content-Length: ${size}" <"$fifo" >"$d/code" 2>/dev/null
        echo $? >"$d/rc"
    } &
    clpid=$!

    DEPLOY_PROGRESS_FILLED=0
    DEPLOY_PROGRESS_PCT=-1
    DEPLOY_PROGRESS_BYTES=-1

    while kill -0 "$clpid" 2>/dev/null; do
        # dd rewrites its progress line with carriage returns, so the last
        # "<n> bytes ..." line is the current total.
        sent=$(tr '\r' '\n' <"$d/dd.err" 2>/dev/null \
            | grep -E '^[0-9]+ bytes' | tail -1 | awk '{print $1}')
        [[ "$sent" =~ ^[0-9]+$ ]] && deploy_draw_progress_n "$sent" "$size"
        sleep 0.5
    done

    wait "$clpid" 2>/dev/null
    wait "$ddpid" 2>/dev/null
    rc=$(cat "$d/rc" 2>/dev/null || echo 1)
    [[ "$rc" =~ ^[0-9]+$ ]] || rc=1

    # Finish the bar at the real figure rather than wherever the last poll
    # landed, then release the line.
    ((rc == 0)) && deploy_draw_progress_n "$size" "$size"
    printf '\n' >&2

    printf -v "$outvar" '%s' "$(cat "$d/code" 2>/dev/null)"
    rm -rf "$d"
    return "$rc"
}

# Stream one curl into another, drawing our bar from the bytes in flight.
#
# The third shape of the same transfer. The download wrapper polls a file that
# is growing, the upload wrapper counts what it has fed to curl, and this one
# has neither: nothing is written to disk on either side, because the whole
# point of the streaming path is that the machine running it may not have room
# for a multi-gigabyte staging file.
#
# So the count comes from the middle of the pipe. `dd status=progress` sits
# between the two curls and reports its running total to stderr, which is the
# same mechanism deploy_curl_upload_with_progress uses and for the same reason
# -- it needs no signal, so there is no race that could kill the transfer.
# Deliberately not a third renderer: the drawing is deploy_draw_progress_n, as
# everywhere else.
#
# dd is passed bs=1M for throughput and, unlike the upload helper, cannot use
# a fifo: this is one pipeline, so the shell wires the stages together.
#
# The uploading curl's stdout is the status code, so it is captured into the
# caller's variable rather than printed. The download curl keeps
# --no-progress-meter: its bar is being replaced, not supplemented.
#
# A total is optional. Without one deploy_draw_progress_n falls back to a
# running byte count, which is still better than several minutes of silence.
#
# Optional leading `--digest BITS VAR`: also hash the bytes as they pass
# (shaBITSsum, read from a fifo that tee feeds) and put the hex digest in VAR,
# empty if it could not be computed. The API build path uses this to check a
# raw image it never writes to disk. The fetch keeps its own exit status
# through the tee (pipefail in that stage), so PIPESTATUS[0] still means the
# download.
deploy_curl_stream_with_progress() {
    local bits="" digestvar=""
    if [[ "${1:-}" == "--digest" ]]; then
        bits="$2" digestvar="$3"; shift 3
    fi
    local url="$1" total="$2" outvar="$3"; shift 3
    local d rc=0 pipepid sent

    d=$(mktemp -d) || return 1
    # Created before the background job, as in
    # deploy_curl_upload_with_progress: the poll can run before dd's 2>
    # creates it, which printed "No such file or directory" over the bar.
    : >"$d/dd.err"

    DEPLOY_PROGRESS_FILLED=0
    DEPLOY_PROGRESS_PCT=-1
    DEPLOY_PROGRESS_BYTES=-1

    local -a fetch=(curl -fL --no-progress-meter --max-time 0
        --speed-limit 1024 --speed-time 120 "$url")

    # PIPESTATUS is captured inside the subshell because the foreground shell
    # goes on to poll: by the time it could look, the pipeline is long gone.
    # Both stages matter -- a mirror that 404s and an XO that refuses the body
    # are different failures and either one must fail the build.
    {
        local hashpid=""
        if [[ -n "$bits" ]]; then
            mkfifo "$d/digest.fifo"
            "sha${bits}sum" <"$d/digest.fifo" 2>/dev/null \
                | awk '{print $1}' >"$d/digest" &
            hashpid=$!
        fi
        {
            if [[ -n "$bits" ]]; then
                (
                    set -o pipefail
                    "${fetch[@]}" | tee "$d/digest.fifo"
                )
            else
                "${fetch[@]}"
            fi
        } \
            | dd bs=1M status=progress 2>"$d/dd.err" \
            | curl "$@" >"$d/code" 2>/dev/null
        printf '%s %s\n' "${PIPESTATUS[0]}" "${PIPESTATUS[2]}" >"$d/rc"
        [[ -n "$hashpid" ]] && wait "$hashpid"
    } &
    pipepid=$!

    while kill -0 "$pipepid" 2>/dev/null; do
        sent=$(tr '\r' '\n' <"$d/dd.err" 2>/dev/null \
            | grep -E '^[0-9]+ bytes' | tail -1 | awk '{print $1}')
        [[ "$sent" =~ ^[0-9]+$ ]] && deploy_draw_progress_n "$sent" "$total"
        sleep 0.5
    done
    wait "$pipepid" 2>/dev/null

    local dl_rc up_rc
    read -r dl_rc up_rc <"$d/rc" 2>/dev/null || true
    [[ "$dl_rc" =~ ^[0-9]+$ ]] || dl_rc=1
    [[ "$up_rc" =~ ^[0-9]+$ ]] || up_rc=1
    rc=$dl_rc
    ((rc == 0)) && rc=$up_rc

    if ((rc == 0)) && [[ "$total" =~ ^[0-9]+$ ]] && ((total > 0)); then
        deploy_draw_progress_n "$total" "$total"
    fi
    printf '\n' >&2

    printf -v "$outvar" '%s' "$(cat "$d/code" 2>/dev/null)"
    [[ -n "$digestvar" ]] && printf -v "$digestvar" '%s' "$(cat "$d/digest" 2>/dev/null)"
    rm -rf "$d"
    return "$rc"
}

# True when an image has to be converted before it can be imported.
#
# XAPI's /import_raw_vdi takes raw bytes and nothing else, so anything the
# origin publishes in another format has to be converted on the pool master
# first. Judged by extension, which is what the catalogue gives us before
# anything has been downloaded.
#
# `.img` counts. Ubuntu's cloud images are named "...-cloudimg-amd64.img" and
# are qcow2 -- verified by their magic, "QFI\xfb" in the first four bytes, not
# inferred from the name. An extension-based test that trusted ".img" to mean
# raw would import a qcow2 header onto the disk and produce a VM that does not
# boot, with nothing reporting an error, so .img is treated as needing
# conversion rather than as raw.
#
# Only .raw is taken to be raw. An unknown extension is converted, which is the
# safe direction: qemu-img detects the real format itself and converting an
# image that was already raw costs a copy rather than a broken template.
deploy_needs_conversion() {
    local url="$1"
    local base="${url##*/}"
    base="${base%%\?*}"
    [[ "$base" != *.raw ]]
}

# Make sure the pool master can convert an image.
#
# Checked *before* the download rather than after, because the alternative is
# discovering it once several gigabytes have already been fetched -- the same
# reason the tools ISO is checked up front.
#
# Missing qemu-img stops the build; it is never installed. dom0 runs QEMU to
# emulate device models for HVM guests, so qemu-img is part of the base system
# and its absence means something is wrong with the host rather than something
# this script should paper over. It is not in XCP-ng's supported additional
# packages either (reports.xcp-ng.org/8.3/extra_installable.txt), so there is no
# blessed way to add it.
#
# In particular, do not reach for `yum install --enablerepo=base`. XCP-ng's own
# documentation makes enabling extra repositories rule 1 of what not to do: the
# update process assumes only XCP-ng repositories are enabled, and CentOS/EPEL
# carry higher version numbers than XCP-ng's own packages, so yum will happily
# overwrite core dom0 packages and break the host. XCP-ng's repositories are
# already enabled, so anything legitimately installable needs no switch at all.
# https://docs.xcp-ng.org/management/additional-packages/
deploy_ensure_qemu_img() {
    if dom0_exec "command -v qemu-img" >/dev/null 2>&1; then
        return 0
    fi

    log_error "This image is not raw, so it has to be converted on the pool master,"
    log_error "but qemu-img is not available there."
    log_error ""
    log_error "qemu-img is normally part of dom0, so this suggests a problem with the"
    log_error "host rather than a missing optional package. Check it directly:"
    log_error "  ssh ${HOST_USERNAME}@${POOL_MASTER_IP} which qemu-img"
    log_error ""
    log_error "Do not install it from the CentOS or EPEL repositories: XCP-ng's"
    log_error "documentation warns that enabling those lets yum overwrite core dom0"
    log_error "packages and break the host."
    log_error "  https://docs.xcp-ng.org/management/additional-packages/"
    log_error ""
    log_error "A template whose image is already raw -- the Debian ones -- needs no"
    log_error "conversion and will build on this pool as it is."
    return 1
}

# Check a downloaded image against the digest its origin publishes.
#
# Arguments: the image URL, then what to check, then where:
#   dom0    (default) the second argument is a file on the pool master; the
#           sums file is fetched and the file hashed there, over SSH
#   local   the second argument is a file on this machine (the API build
#           path, which downloads here); fetched and hashed here
#   digest  the second argument is the image's digest, already computed
#           while it streamed past (the API path's raw upload); the sums
#           file is fetched here
#
# Returns 1 only for a mismatch or a pin that cannot be honoured. An origin
# with no sums entry, or a digest that could not be computed, warns and
# returns 0, so DEPLOY_IMAGE_VERIFIED says whether the image really was
# checked: callers print "checksum verified" only when it is true.
DEPLOY_IMAGE_VERIFIED=false
deploy_verify_image_checksum() {
    local url="$1" tmp="$2" where="${3:-dom0}"
    local pinned="${XO_DEPLOY_IMAGE_SHA512:-}"
    local want=""
    DEPLOY_IMAGE_VERIFIED=false

    # The pin is SHA-512 by name, so it overrides whatever the origin would
    # otherwise have been read in.
    local sums_file sums_bits
    read -r sums_file sums_bits <<<"$(deploy_checksum_source "$url")"
    sums_bits=$(deploy_image_digest_bits "$url")

    if [[ -n "$pinned" ]]; then
        want="$pinned"
        log_info "  verifying the image against XO_DEPLOY_IMAGE_SHA512..."
    else
        # Both derived from a URL is_safe_url has already cleared of quotes and
        # whitespace, so they stay safe inside the single-quoted remote argument.
        local base="${url##*/}"
        base="${base%%\?*}"
        local dir="${url%/*}"

        local sums
        if [[ "$where" == "dom0" ]]; then
            sums=$(dom0_exec "curl -fsSL --max-time 120 '${dir}/${sums_file}' 2>/dev/null" 2>/dev/null | tr -d '\r' || true)
        else
            sums=$(curl -fsSL --max-time 120 "${dir}/${sums_file}" 2>/dev/null | tr -d '\r' || true)
        fi
        if [[ -n "$sums" ]]; then
            # Lines are "<digest>  <name>"; coreutils marks binary mode with a
            # leading '*' on the name. Ubuntu's SHA256SUMS uses that '*' form
            # for every entry, so the second half of this test is not a corner
            # case there -- it is the only branch that matches.
            want=$(awk -v f="$base" '$2 == f || $2 == "*" f { print $1; exit }' <<<"$sums")

            # BSD tag format: "SHA256 (<name>) = <digest>". cloud.centos.org and
            # dl.rockylinux.org publish this, under a file named CHECKSUM -- the
            # same filename AlmaLinux uses for the coreutils shape, so the format
            # cannot be decided from the origin and has to be tried here.
            #
            # Tried second, and only when the first found nothing, so the
            # coreutils parse stays the path every existing row takes. The two
            # cannot both match: a coreutils line has the digest in $1, a BSD
            # line has the literal algorithm name there, and the regex below
            # rejects that either way.
            if [[ -z "$want" ]]; then
                want=$(awk -v f="($base)" '$2 == f && $3 == "=" { print $4; exit }' <<<"$sums")
            fi

            # A bare digest, the shape of Alpine's per-image "<image>.sha512".
            # Read only from a file named for this one image: a shared sums
            # file never holds a line with no filename, and taking one from it
            # would be taking some other image's hash. The digest is still
            # checked for length and hex below like any other.
            if [[ -z "$want" && "$sums_file" == "${base}".* ]]; then
                want=$(awk 'NF == 1 { print $1; exit }' <<<"$sums")
            fi
        fi

        if [[ -z "$want" ]]; then
            log_warning "  no published ${sums_file} entry for $(basename "$base") at the image origin."
            log_warning "  The image cannot be verified, only size-checked. Set"
            log_warning "  XO_DEPLOY_IMAGE_SHA512 to require a digest match."
            return 0
        fi
        log_info "  verifying the image against the origin's ${sums_file}..."
    fi

    # A hex digest is two characters per byte: 128 for SHA-512, 64 for SHA-256.
    local hex_len=$((sums_bits / 4))
    if [[ ! "$want" =~ ^[a-fA-F0-9]{$hex_len}$ ]]; then
        log_error "The expected SHA-${sums_bits} digest is not ${hex_len} hex characters:"
        log_error "  ${want}"
        return 1
    fi

    local got
    case "$where" in
        dom0) got=$(dom0_exec "sha${sums_bits}sum '${tmp}' 2>/dev/null | awk '{print \$1}'" | tr -d '\r') ;;
        local) got=$("sha${sums_bits}sum" "$tmp" 2>/dev/null | awk '{print $1}') ;;
        digest) got="$tmp" ;;
    esac
    if [[ ! "$got" =~ ^[a-fA-F0-9]{$hex_len}$ ]]; then
        # A pin is a demand for proof, so failing to produce one is fatal.
        if [[ -n "$pinned" ]]; then
            log_error "Could not compute the image's SHA-512, and"
            log_error "XO_DEPLOY_IMAGE_SHA512 is set. Refusing to import it unverified."
            return 1
        fi
        log_warning "  could not compute the image's checksum; skipping."
        return 0
    fi

    if [[ "${got,,}" != "${want,,}" ]]; then
        log_error "The downloaded image does not match its published checksum."
        log_error "  expected: ${want,,}"
        log_error "  actual:   ${got,,}"
        log_error "Refusing to import it. This is a corrupted download or the wrong"
        log_error "file; if it repeats, treat the mirror as suspect."
        return 1
    fi

    DEPLOY_IMAGE_VERIFIED=true
    log_success "  image checksum verified"
    return 0
}

# The SHA width (256 or 512) an image is checked with: the origin's sums file
# decides it, except that the XO_DEPLOY_IMAGE_SHA512 pin is SHA-512 by name.
# Shared by deploy_verify_image_checksum and the API path's streamed upload,
# which has to pick the algorithm before the bytes go past.
deploy_image_digest_bits() {
    local sums_file sums_bits
    read -r sums_file sums_bits <<<"$(deploy_checksum_source "$1")"
    [[ -n "${XO_DEPLOY_IMAGE_SHA512:-}" ]] && sums_bits=512
    printf '%s' "$sums_bits"
}

# Staging wins on every count that matters. The download lands in a file, so it
# can be resumed with -C - and retried, and its size can be checked against
# what the server advertised before a byte reaches the disk. Streaming can do
# none of those: one dropped TLS record and the transfer is gone, with no way
# to resume a pipe that has already fed bytes to a fixed-Content-Length PUT.
# Over a link that drops the occasional record -- which a multi-gigabyte
# transfer will eventually meet -- streaming fails every attempt while staging
# rides it out.
#
# So streaming is now what it should always have been: the fallback for a host
# without the few gigabytes of scratch space staging needs.
deploy_import_vdi_from_url() {
    local vdi="$1" url="$2"
    # Set by deploy_verify_image_checksum on the staged path only; the
    # streaming fallback below cannot check anything, so it stays false.
    DEPLOY_IMAGE_VERIFIED=false

    # `|| rc=$?` rather than a bare call: under `set -e` a function returning
    # non-zero on its own line takes the script down with it, so the fallback
    # below would never be reached -- a host short on scratch space would fail
    # the whole deploy instead of streaming the image in.
    local rc=0
    deploy_import_vdi_staged "$vdi" "$url" || rc=$?

    # Anything but "no room to stage" is a real failure. Falling through to
    # streaming after a download that already exhausted its retries would just
    # spend another few minutes arriving at the same place.
    if ((rc != 2)); then
        return $rc
    fi

    # Nor can an image that has to be converted. Streaming pipes the origin's
    # bytes straight into the VDI, so there is no file for qemu-img to read and
    # a qcow2 would be written onto the disk verbatim -- which XAPI accepts
    # without complaint and which produces a VM that does not boot. Staging is
    # the only path that can take one, so this stops rather than importing
    # something unusable.
    if deploy_needs_conversion "$url"; then
        log_error "Not enough scratch space on the pool master to stage the image."
        log_error "This image is not raw, so it has to be staged and converted --"
        log_error "it cannot be streamed straight into the disk."
        log_error "Free up space in /var/tmp on the pool master and retry:"
        log_error "  ssh ${HOST_USERNAME}@${POOL_MASTER_IP} df -h /var/tmp"
        return 1
    fi

    # A pinned digest cannot be honoured by the streaming path: the bytes go
    # straight from the origin into the VDI, so there is no file to hash and
    # nothing to reject if it does not match. Silently importing an unverified
    # image because the host was short on scratch space would make the pin mean
    # whatever the disk happened to allow, so this stops instead.
    if [[ -n "${XO_DEPLOY_IMAGE_SHA512:-}" ]]; then
        log_error "Not enough scratch space on the pool master to stage the image, and"
        log_error "XO_DEPLOY_IMAGE_SHA512 is set. A streamed image cannot be verified,"
        log_error "so it will not be imported."
        log_error "Free up space in /var/tmp on the pool master and retry."
        return 1
    fi

    log_warning "Not enough scratch space on the pool master to stage the image."
    log_warning "Falling back to streaming it straight into the disk."
    log_warning "This cannot resume a broken transfer, so a flaky link may fail it."
    log_warning "It also cannot be checksummed -- nothing verifies what arrives."

    # The PUT needs an exact Content-Length, so ask the origin how big the
    # image is before starting. -L follows the redirects Debian's mirrors use.
    local size
    size=$(dom0_exec "curl -fsSLI '${url}' 2>/dev/null | tr -d '\r' | grep -i '^content-length:' | tail -1 | awk '{print \$2}'" | tr -d '\r')

    if [[ -z "$size" || ! "$size" =~ ^[0-9]+$ ]]; then
        log_error "The image server did not report a size, so it cannot be streamed"
        log_error "either. Free up space in /var/tmp on the pool master and retry."
        return 1
    fi

    log_info "  image is $((size / 1048576)) MiB; streaming it into the disk"

    local vdi_ref
    if ! vdi_ref=$(deploy_vdi_ref "$vdi"); then
        log_error "Could not resolve the disk ${vdi} to an XAPI reference."
        return 1
    fi
    local task
    task=$(deploy_task_create "import ${vdi}")
    local target
    target=$(deploy_import_url "$vdi_ref" "$task")
    # A here-string, not a pipe: if the remote shell ever exits before reading
    # the program, a pipe hands back SIGPIPE (141) instead of whatever actually
    # went wrong. This is also how the config-drive upload feeds dom0_exec.
    local rc=0
    dom0_exec "bash -s -- '${url}' '${size}' '${target}'" <<<"$(deploy_stream_script)" || rc=$?
    if ((rc == 0)) && ! deploy_task_check "$task"; then
        rc=1
    fi
    deploy_task_destroy "$task"
    return $rc
}

# Translate a VDI uuid into the opaque reference XAPI's HTTP endpoints expect.
#
# `xe vdi-create` returns a uuid, but /import_raw_vdi takes an OpaqueRef. Given
# a uuid it does not reject the request outright: it accepts the connection,
# writes a few kilobytes of header, and then stops -- leaving a VDI with about
# 19 KB in it and an import that reported success. That failure looks exactly
# like a disk too small for its image, which is the wrong thing to go and fix.
deploy_vdi_ref() {
    local uuid="$1" ref=""
    ref=$(dom0_exec "xe vdi-param-get uuid='${uuid}' param-name=_ref 2>/dev/null" | tr -d '\r')

    # Not every XAPI build exposes _ref as a parameter. Ask the API directly
    # when it does not, rather than falling back to the uuid and failing in the
    # confusing way described above.
    if [[ ! "$ref" =~ ^OpaqueRef: ]]; then
        # Through deploy_xapi_call, which builds and sends exactly this --
        # escaping, envelope and transport. Hand-rolling the XML here meant two
        # ways to make the same call, and only one of them would have got the
        # next fix to either.
        local reply
        reply=$(deploy_xapi_call "VDI.get_by_uuid" "$DEPLOY_SESSION" "$uuid")
        ref=$(grep -o 'OpaqueRef:[A-Za-z0-9._-]*' <<<"$reply" | head -1 || true)
    fi

    [[ "$ref" =~ ^OpaqueRef: ]] || return 1
    printf '%s' "$ref"
}

# ---------------------------------------------------------------------------
# Watching an import through XAPI's task, not through curl's exit status
#
# /import_raw_vdi answers the HTTP request as soon as it has accepted the
# stream. Whether the import then *worked* is reported on a task object, and
# only there: an import that dies inside XAPI still returns 200 and still lets
# curl exit 0, leaving a VDI with a few kilobytes of header in it and a caller
# that believes it succeeded. That is exactly the failure this code spent
# several runs mistaking for a disk that was too small.
#
# So every import creates a task first, passes its reference as task_id, and
# reads status and error_info back afterwards. XAPI's own description of the
# failure is worth more than any guess made from the outside.
# ---------------------------------------------------------------------------

# Send one XML-RPC call to XAPI on the pool master and print the raw response.
# Arguments: method name, then each parameter as an already-escaped string.
deploy_xapi_call() {
    local method="$1"; shift
    local xml params=""
    local p
    for p in "$@"; do
        params+="$(printf '<param><value><string>%s</string></value></param>' "$(xml_escape "$p")")"
    done
    xml=$(printf '<?xml version="1.0"?><methodCall><methodName>%s</methodName><params>%s</params></methodCall>' \
        "$method" "$params")
    dom0_exec "curl -sk --max-time 30 -H 'Content-Type: text/xml' \
        --data-binary @- https://localhost/ 2>/dev/null" <<<"$xml" || true
}

# The XAPI endpoint URL for reading a VDI's raw bytes back.
#
# ONE builder, for the same reason as deploy_import_url below: both callers --
# the partition-table check and the ESP check -- need exactly this URL, and a
# second copy is a second place for it to drift.
deploy_export_url() {
    printf 'https://localhost/export_raw_vdi?session_id=%s&vdi=%s&format=raw' \
        "$DEPLOY_SESSION" "$1"
}

# The XAPI endpoint URL for importing raw bytes into a VDI.
#
# ONE builder, for all three import paths (streamed, staged and from a file).
# Every one of them needs the same session, the same vdi ref, the same
# format=raw and the same optional task id, and there is nothing path-specific
# about any of it -- so a second copy is a second place for the query string to
# go wrong. Add a caller, not another printf.
#
# Arguments: the VDI's OpaqueRef, and the task OpaqueRef or "" for none.
deploy_import_url() {
    local vdi_ref="$1" task="$2" task_q=""
    [[ "$task" =~ ^OpaqueRef: ]] && task_q="&task_id=${task}"
    printf 'https://localhost/import_raw_vdi?session_id=%s&vdi=%s&format=raw%s' \
        "$DEPLOY_SESSION" "$vdi_ref" "$task_q"
}

# Create a task for an import to report itself through. Prints its OpaqueRef,
# or nothing when the task could not be made -- in which case the caller goes
# ahead without one rather than refusing to import at all.
deploy_task_create() {
    local label="$1"
    local reply
    reply=$(deploy_xapi_call "task.create" "$DEPLOY_SESSION" "$label" "$label")
    grep -o 'OpaqueRef:[A-Za-z0-9._-]*' <<<"$reply" | tail -1 || true
}

# Read a finished task and decide whether the import actually worked.
#
# Returns 0 when the task says success, 1 otherwise, printing whatever XAPI
# gave as the reason. A task that cannot be read is not treated as a failure:
# the template build still reads the imported disk's partition table behind
# this, and a missing task should not turn a good import into a reported one.
deploy_task_check() {
    local task="$1"
    if [[ ! "$task" =~ ^OpaqueRef: ]]; then
        # Silence here is not evidence of success: it means the task was never
        # made, so nothing was watching the import at all. Say so rather than
        # letting a missing task read as a clean run.
        log_warning "  no XAPI task was created for this import, so it was not watched."
        return 0
    fi

    local reply status
    reply=$(deploy_xapi_call "task.get_status" "$DEPLOY_SESSION" "$task")
    status=$(sed -n 's/.*<value>\(pending\|success\|failure\|cancelling\|cancelled\)<\/value>.*/\1/p' <<<"$reply" | head -1)

    # A pending task here means XAPI answered the HTTP request before it had
    # finished writing. Give it a bounded moment rather than calling it broken.
    local waited=0
    while [[ "$status" == "pending" ]] && ((waited < 60)); do
        sleep 2
        waited=$((waited + 2))
        reply=$(deploy_xapi_call "task.get_status" "$DEPLOY_SESSION" "$task")
        status=$(sed -n 's/.*<value>\(pending\|success\|failure\|cancelling\|cancelled\)<\/value>.*/\1/p' <<<"$reply" | head -1)
    done

    case "$status" in
        success) return 0 ;;
        pending)
            log_warning "  the import task was still pending after 60s; not waiting further."
            return 0
            ;;
        "")
            # An unparsed reply is not a success. Print what XAPI actually sent
            # so the next run does not have to guess at it as well.
            log_warning "  could not read the import task's status. XAPI replied:"
            log_warning "    ${reply:0:400}"
            return 0
            ;;
    esac

    log_error "  XAPI reported the import as ${status}:"
    local err
    err=$(deploy_xapi_call "task.get_error_info" "$DEPLOY_SESSION" "$task")
    # error_info is an array of strings; print each one rather than the XML.
    # error_info is an array of strings that XAPI returns on a single line, so
    # each <string> has to be split out rather than matched one per line -- the
    # first element is the error code (SR_BACKEND_FAILURE_44 and friends) and
    # dropping it loses the half worth searching for.
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && log_error "    ${line}"
    done < <(printf '%s' "$err" | grep -o '<string>[^<]*</string>' \
        | sed -e 's/<string>//' -e 's|</string>||' | head -8)
    return 1
}

# Release a task once it has been read. XAPI keeps finished tasks around until
# they are destroyed, and a run that builds several templates would otherwise
# leave one behind for each import.
deploy_task_destroy() {
    local task="$1"
    [[ "$task" =~ ^OpaqueRef: ]] || return 0
    deploy_xapi_call "task.destroy" "$DEPLOY_SESSION" "$task" >/dev/null 2>&1 || true
}

# The default import path: download to dom0, PUT from the file, delete it.
#
# Needs the image's size free in /var/tmp, and pays an extra disk round trip
# for it. What that buys is every property the streaming path cannot have -- a
# download that resumes and retries, and a size that can be checked before
# anything is written into the VDI.
#
# Returns 0 on success, 2 when there is not enough scratch space to try (the
# caller falls back to streaming), and 1 on any other failure.
deploy_import_vdi_staged() {
    local vdi="$1" url="$2"
    # $$ is this workstation's shell PID, not the pool master's, so the path is
    # not unique on the host it actually lives on: two runs from the same shell
    # -- or from different machines whose PIDs happen to coincide -- land on the
    # same file. That matters because the download resumes with `curl -C -`,
    # which treats a leftover file as progress: a stale complete one is
    # "finished" instantly and a stale truncated one is topped up to the wrong
    # length. Naming the file after the VDI it is destined for makes it unique
    # per import and self-cleaning across retries of the same build.
    local tmp="/var/tmp/xo-image-${vdi}.raw"

    # An image that is not raw is downloaded next to that path and converted
    # into it, so both files exist at once and both have to fit.
    local convert="false" dl="$tmp"
    if deploy_needs_conversion "$url"; then
        convert="true"
        dl="/var/tmp/xo-image-${vdi}.src"
        if ! deploy_ensure_qemu_img; then
            return 1
        fi
    fi

    # Size the check on the image actually being staged, not on the stock
    # Debian one: XO_DEPLOY_IMAGE_URL and the release overrides can point at
    # something much larger (which would fill /var/tmp mid-download) or much
    # smaller (which a flat 4 GiB floor would reject for no reason). Only when
    # the origin refuses to report a length do we fall back to that floor.
    local need_mb=4096 size=""
    size=$(dom0_exec "curl -fsSLI '${url}' 2>/dev/null | tr -d '\r' | grep -i '^content-length:' | tail -1 | awk '{print \$2}'" 2>/dev/null | tr -d '\r' || true)
    if [[ "$size" =~ ^[0-9]+$ ]] && ((size > 0)); then
        # A little headroom over the image itself for filesystem overhead.
        need_mb=$((size / 1048576 + 256))
        # Content-Length measures the compressed download, which for a qcow2 is
        # a fraction of what it expands to -- Ubuntu 24.04 is 596 MiB on the
        # wire and 3.5 GiB once converted. Budgeting only for the download
        # would pass the space check and then fill /var/tmp mid-conversion, so
        # the expanded size is added too. It is not known before the download,
        # so it is estimated at four times the compressed size; the conversion
        # itself checks the real figure once qemu-img can be asked.
        if [[ "$convert" == "true" ]]; then
            # shellcheck disable=SC2017 # whole MB first is close enough, and can't overflow
            need_mb=$((size / 1048576 * 5 + 256))
        fi
    fi

    # Returns 2, not 1, when there is no room: this is the one failure the
    # caller can do something about, by falling back to a streaming import that
    # needs no scratch space. Every other failure here is terminal.
    #
    # The `=~ ^[0-9]+$` is load-bearing, not tidiness, and matches the guards on
    # `size` above and `got` below. `(( ))` evaluates an array subscript as an
    # arithmetic expression, and expands it first -- so a non-numeric answer from
    # the host, `PATH[$(...)]`, is *executed here*, on the workstation, rather
    # than rejected. That turns a hostile or impersonated pool master into local
    # code execution, so the value is checked before it reaches `(( ))` at all.
    #
    # `set -u` is not the guard it looks like: it stops the payload naming an
    # *unset* variable (`x[$(...)]` aborts), but any bound name -- PATH, HOME, or
    # anything this script declares -- sails straight through it.
    local free_mb
    free_mb=$(dom0_exec "df -BM --output=avail /var/tmp 2>/dev/null | tail -1 | tr -d ' M'" | tr -d '\r')
    if [[ "$free_mb" =~ ^[0-9]+$ ]] && ((free_mb < need_mb)); then
        log_info "  /var/tmp on the pool master has ${free_mb} MiB free; staging needs ${need_mb} MiB."
        return 2
    fi

    # Unlike the streaming path, this one lands in a file, so a broken transfer
    # can be resumed rather than restarted: -C - picks up from the bytes
    # already on disk and --retry handles the transient TLS and connection
    # failures that a multi-gigabyte download over one connection will
    # eventually hit ("decryption failed or bad record mac" being the classic).
    # The stall guard is here too, so a connection that goes quiet is retried
    # in a minute instead of hanging until --max-time.
    #
    # A progress bar at all -- see the call below -- because this is several
    # minutes of silence otherwise, and silence on the longest step of the
    # deploy reads as a hang worth killing.
    #
    # Sweep leftovers from the previous naming scheme, which used the calling
    # shell's PID and so could never be matched again. They are gigabyte-sized
    # and nothing else will reclaim them.
    dom0_exec "rm -f /var/tmp/xo-deploy-image-*.raw" >/dev/null 2>&1 || true

    # A .src from a previous run of *this* import must not be resumed onto.
    # Unlike the .raw path, whose staleness is caught by the size check further
    # down, a stale .src would be topped up by `curl -C -` to a plausible
    # length and then fail the checksum -- which reads as a bad mirror rather
    # than as the leftover it is. Cheaper to start clean: this file is only
    # ever an intermediate, so there is nothing worth resuming in it.
    if [[ "$convert" == "true" ]]; then
        dom0_exec "rm -f '${dl}'" >/dev/null 2>&1 || true
    fi

    log_info "  downloading the image to the pool master (resumable)..."
    # Our bar rather than curl's --progress-bar, for the same reason the
    # template paths use ours: curl repaints the entire line on every update,
    # and over SSH that is a cursor visibly scribbling back and forth. The
    # transfer runs on dom0 and the bar is drawn on *this* terminal, from the
    # size of the file as it lands on the host -- see
    # deploy_dom0_curl_with_progress. No COLUMNS is exported any more: the
    # width is the local terminal's and is applied where the drawing happens.
    #
    # -C - resumes, so the file can already be part-sized when this starts;
    # the bar picks up from whatever is on disk rather than restarting at zero,
    # which is the honest figure for a resumed transfer.
    if ! deploy_dom0_curl_with_progress "$dl" "$size" \
        "curl -fL --no-progress-meter -o '${dl}' -C - \
            --retry 5 --retry-delay 3 --retry-all-errors \
            --speed-limit 1024 --speed-time 60 --max-time 3600 '${url}'"; then
        log_error "Failed to download the image on the pool master."
        log_error "Check outbound access from the host:"
        log_error "  ssh ${HOST_USERNAME}@${POOL_MASTER_IP} curl -I '${url}'"
        dom0_exec "rm -f '${dl}'" >/dev/null 2>&1 || true
        return 1
    fi

    # A truncated download that curl reported as fine still has to be caught:
    # importing it would produce a VM that boots to a corrupt filesystem.
    if [[ "$size" =~ ^[0-9]+$ ]] && ((size > 0)); then
        local got
        got=$(dom0_exec "stat -c %s '${dl}' 2>/dev/null" | tr -d '\r')
        if [[ "$got" =~ ^[0-9]+$ ]] && ((got != size)); then
            log_error "The staged image is ${got} bytes; the server said ${size}."
            log_error "Refusing to import a truncated image."
            dom0_exec "rm -f '${dl}'" >/dev/null 2>&1 || true
            return 1
        fi
    fi

    # After the size check and before anything reaches the VDI: a bad image is
    # cheap to delete now and expensive to discover once it is the appliance.
    #
    # Checksummed as downloaded, before any conversion. The digest the origin
    # publishes is of the file it publishes, so hashing a converted image would
    # never match -- and verifying first is also what makes the conversion
    # trustworthy, since qemu-img is then reading bytes already proven genuine.
    if ! deploy_verify_image_checksum "$url" "$dl"; then
        dom0_exec "rm -f '${dl}'" >/dev/null 2>&1 || true
        return 1
    fi

    # Convert to raw, because /import_raw_vdi takes nothing else.
    #
    # -O raw with no -f: qemu-img probes the source format itself, which is
    # what should decide it. Trusting the extension here would defeat the point
    # -- Ubuntu's qcow2 images are named .img -- and a wrong -f is not a clean
    # failure, it is a misparsed disk.
    #
    # The source is removed as soon as the conversion succeeds rather than at
    # the end: it is the larger pair of the two on a compressed image, and
    # holding both for the duration of the import doubles what /var/tmp has to
    # carry for no benefit.
    if [[ "$convert" == "true" ]]; then
        local vsize=""
        vsize=$(dom0_exec "qemu-img info --output=json '${dl}' 2>/dev/null | tr -d ' \n' | sed -n 's/.*\"virtual-size\":\([0-9]*\).*/\\1/p'" | tr -d '\r')
        if [[ "$vsize" =~ ^[0-9]+$ ]] && ((vsize > 0)); then
            # One decimal place, rounded, in integer arithmetic.
            #
            # Dividing straight to GiB truncates, so a 3.5 GiB image reported as
            # "3 GiB" understates the figure that decides whether the disk is
            # big enough -- which is exactly what someone reads back when a
            # build runs out of room. Truncating the decimal has the same fault
            # in miniature: Ubuntu 22.04 is 2.199 GiB, which truncation shows as
            # "2.1" while every other tool, qemu-img included, says 2.2.
            #
            # So round to tenths first, by adding half a tenth before dividing,
            # and split the result afterwards. Rounding before the split is what
            # makes a carry work: 2.99 GiB becomes 30 tenths, which prints as
            # "3.0" rather than the "2.10" that rounding each part separately
            # would produce.
            local tenths=$(((vsize * 10 + 536870912) / 1073741824))
            log_info "  converting the image to raw ($((tenths / 10)).$((tenths % 10)) GiB expanded)..."
        else
            log_info "  converting the image to raw..."
        fi

        if ! dom0_exec "qemu-img convert -O raw '${dl}' '${tmp}'"; then
            log_error "Failed to convert the image to raw on the pool master."
            log_error "This is usually /var/tmp running out of space: the expanded"
            log_error "disk is much larger than the file that was downloaded."
            log_error "  ssh ${HOST_USERNAME}@${POOL_MASTER_IP} df -h /var/tmp"
            dom0_exec "rm -f '${dl}' '${tmp}'" >/dev/null 2>&1 || true
            return 1
        fi
        dom0_exec "rm -f '${dl}'" >/dev/null 2>&1 || true
        log_success "  image converted to raw"
    fi

    # Prove the staged file is the whole image before sending it.
    #
    # `curl -C -` resumes onto whatever is already at this path, and the path
    # carries the *local* shell's PID -- which repeats across runs. A leftover
    # file from an earlier attempt therefore looks complete: curl resumes at its
    # end, downloads nothing, reports 100% instantly, and the checksum passes
    # because the bytes that are there are genuine. What gets imported is
    # whatever that file actually holds, which may be almost nothing.
    # The `=~ ^[0-9]+$` gate before any arithmetic is the same guard the
    # free-space probe above carries, and for the same reason: `(( ))` expands
    # an array subscript before evaluating it, so a reply of `PATH[$(...)]`
    # from a hostile or impersonated pool master would execute here, on the
    # workstation. Checked as a string first, and only then as a number.
    local staged=""
    staged=$(dom0_exec "stat -c %s '${tmp}' 2>/dev/null" | tr -d '\r')
    local staged_ok=0
    if [[ "$staged" =~ ^[0-9]+$ ]] && ((staged >= 104857600)); then
        staged_ok=1
    fi
    if ((staged_ok == 0)); then
        log_error "  the staged image on the pool master is ${staged:-0} bytes."
        if [[ "$convert" == "true" ]]; then
            # The download was checksummed, so the bytes that arrived were
            # right; a short file here means the conversion produced one.
            log_error "  The conversion to raw did not produce a whole disk."
        else
            log_error "  A stale file at ${tmp} was resumed instead of downloaded."
        fi
        log_error "  Remove it on the pool master and run this again:"
        log_error "    ssh ${HOST_USERNAME}@${POOL_MASTER_IP} rm -f '${tmp}'"
        dom0_exec "rm -f '${tmp}'" >/dev/null 2>&1 || true
        return 1
    fi

    log_info "  importing it into the disk..."
    local rc=0 out=""
    # --show-error so a rejected import says why. Without it -s swallows the
    # message and -f reduces an HTTP error to a bare exit code, which leaves
    # the caller guessing at a cause it cannot see.
    local vdi_ref
    if ! vdi_ref=$(deploy_vdi_ref "$vdi"); then
        log_error "  could not resolve the disk ${vdi} to an XAPI reference."
        dom0_exec "rm -f '${tmp}'" >/dev/null 2>&1 || true
        return 1
    fi
    # The task is what turns a silent server-side failure into a message. See
    # deploy_task_check: curl exiting 0 says only that XAPI accepted the body.
    local task
    task=$(deploy_task_create "import ${vdi}")

    # -L is load-bearing on a pool with more than one host. XAPI's import
    # handler checks whether the host being asked can actually see the SR, and
    # answers 302 to the host that can when it cannot (import_raw_vdi.ml,
    # `check_sr_availability` / `return_302_redirect`). Without -L, curl treats
    # that 302 as a successful response -- -f only fails on 4xx and 5xx -- so it
    # exits 0 having sent the body nowhere, leaving a VDI with a few kilobytes
    # of header in it. --post301/302/303 keeps the PUT a PUT across the hop.
    # -w records the redirect count so a silently-swallowed hop cannot happen
    # again unnoticed.
    local target
    target=$(deploy_import_url "$vdi_ref" "$task")
    out=$(dom0_exec "curl -sk -f -L --post301 --post302 --post303 --show-error \
        -w '\nxo-redirects=%{num_redirects} xo-code=%{http_code}\n' \
        --speed-limit 1024 --speed-time 60 --max-time 3600 -T '${tmp}' \
        '${target}' 2>&1") || rc=$?
    local hops
    hops=$(sed -n 's/.*xo-redirects=\([0-9]*\).*/\1/p' <<<"$out" | tail -1)
    if [[ "$hops" =~ ^[0-9]+$ ]] && ((hops > 0)); then
        log_info "  the pool master redirected the import to the host holding the SR."
    fi
    out=$(grep -v 'xo-redirects=' <<<"$out")
    if ((rc != 0)) && [[ -n "$out" ]]; then
        log_error "  the pool master rejected the import:"
        printf '%s\n' "$out" | head -5 | while IFS= read -r line; do
            log_error "    ${line}"
        done
    fi
    if ((rc == 0)) && ! deploy_task_check "$task"; then
        rc=1
    fi
    deploy_task_destroy "$task"
    dom0_exec "rm -f '${tmp}'" >/dev/null 2>&1 || true
    return $rc
}

# Import a local file into a VDI. Used for the cloud-init config drive, which
# is small enough that the extra SSH hop costs nothing. It cannot go in over
# `xe vdi-import` for the same reason the image cannot.
# Arguments: VDI uuid, local file path
deploy_import_vdi_from_file() {
    local vdi="$1" path="$2"
    local remote="/tmp/xo-deploy-cidata-$$.iso"

    dom0_exec "cat > '${remote}'" <"$path" || {
        log_error "Could not copy the config drive to the pool master."
        return 1
    }

    local vdi_ref
    if ! vdi_ref=$(deploy_vdi_ref "$vdi"); then
        log_error "Could not resolve the config drive ${vdi} to an XAPI reference."
        dom0_exec "rm -f '${remote}'" >/dev/null 2>&1 || true
        return 1
    fi

    local task
    task=$(deploy_task_create "import ${vdi}")
    local target
    target=$(deploy_import_url "$vdi_ref" "$task")

    local rc=0
    # -L for the same reason as the image import above: on a multi-host pool the
    # SR may not be visible from the master, and an unfollowed 302 sends the
    # config drive nowhere while reporting success.
    dom0_exec "curl -sk -f -L --post301 --post302 --post303 --max-time 300 -T '${remote}' \
        '${target}'" || rc=$?
    if ((rc == 0)) && ! deploy_task_check "$task"; then
        rc=1
    fi
    deploy_task_destroy "$task"
    dom0_exec "rm -f '${remote}'" >/dev/null 2>&1 || true
    return $rc
}

# Name the VM left behind when a deploy dies, so it is not left to be
# rediscovered later in the pool's VM list.
#
# Deliberately does not destroy anything: the half-built VM is the operator's
# to remove, and a deploy that just failed is a bad moment for a script to
# start deleting disks on someone's pool. This only makes sure the UUID is the
# last thing on screen rather than something to scroll back for.
deploy_report_failed_vm() {
    [[ "${DEPLOY_SUCCEEDED}" == "true" ]] && return 0
    [[ -n "${DEPLOY_VM_UUID:-}" ]] || return 0

    log_warning "The VM ${DEPLOY_VM_NAME} (${DEPLOY_VM_UUID}) was left on the pool."
    log_warning "Delete it when you are done with it -- a retry with the same name"
    log_warning "will otherwise sit alongside it:"
    log_warning "  xe vm-destroy uuid=${DEPLOY_VM_UUID}"
}

# Deal with a config drive left behind by an aborted deploy.
#
# The drive carries the guest's private key and, when one was set, the admin
# account's password hash — so an abort must not simply walk away from it. What
# it must not do either is destroy a drive the guest may still be reading:
# after vm-start, cloud-init may not have run yet, and the operator is being
# told to go look at the console. So the drive is only removed outright when
# the VM was never started; otherwise the exact removal commands are printed.
deploy_cleanup_config_drive() {
    [[ -n "${DEPLOY_CIDATA_VDI:-}" ]] || return 0

    if [[ "${DEPLOY_VM_STARTED}" != "true" ]]; then
        if [[ -n "${DEPLOY_CIDATA_VBD:-}" ]]; then
            dom0_xe "vbd-destroy uuid=${DEPLOY_CIDATA_VBD}" >/dev/null 2>&1 || true
        fi
        if dom0_xe "vdi-destroy uuid=${DEPLOY_CIDATA_VDI}" >/dev/null 2>&1; then
            log_info "Removed the cloud-init config drive left by the aborted deploy."
            DEPLOY_CIDATA_VDI=""
            DEPLOY_CIDATA_VBD=""
            return 0
        fi
    fi

    log_warning "The cloud-init config drive is still on the pool. It holds the VM's"
    log_warning "SSH key and your admin password hash — remove it once you are done:"
    if [[ -n "${DEPLOY_CIDATA_VBD:-}" ]]; then
        log_warning "  xe vbd-unplug uuid=${DEPLOY_CIDATA_VBD}"
        log_warning "  xe vbd-destroy uuid=${DEPLOY_CIDATA_VBD}"
    fi
    log_warning "  xe vdi-destroy uuid=${DEPLOY_CIDATA_VDI}"
    return 0
}

# Close the shared SSH connection and remove the deploy scratch directory.
# Registered as an EXIT trap by deploy_xo_vm so an abort doesn't leave a live
# master socket, an XAPI session, or a config drive containing an SSH key.
#
# Runs before the SSH connection is torn down, since the config-drive cleanup
# needs `xe` on the pool master.
deploy_cleanup() {
    deploy_cleanup_config_drive
    deploy_report_failed_vm
    deploy_xapi_logout
    if [[ -n "$DEPLOY_SSH_CTL" && -S "$DEPLOY_SSH_CTL" ]]; then
        ssh -o ControlPath="$DEPLOY_SSH_CTL" -O exit \
            "${HOST_USERNAME}@${POOL_MASTER_IP}" 2>/dev/null || true
    fi
    if [[ -n "$DEPLOY_WORKDIR" && -d "$DEPLOY_WORKDIR" ]]; then
        # The deployment key's private half lives here and is never copied out,
        # so this is where it dies. rm alone is enough for a mode-700 directory
        # under /tmp, but shred costs nothing when it is available and closes
        # the gap on filesystems that hand the blocks straight back.
        if [[ -f "${DEPLOY_WORKDIR}/id_ed25519" ]] && command -v shred >/dev/null 2>&1; then
            shred -u "${DEPLOY_WORKDIR}/id_ed25519" 2>/dev/null || true
        fi
        rm -rf "$DEPLOY_WORKDIR"
    fi
}

# Present a numbered list and read a selection.
# Arguments: prompt text, then one "value|label" argument per option.
# Sets DEPLOY_CHOICE to the chosen value.
deploy_choose() {
    local prompt="$1"; shift
    local options=("$@")
    local count=${#options[@]}

    if [[ $count -eq 0 ]]; then
        log_error "No options available for: $prompt"
        exit 1
    fi

    # A single option needs no menu.
    if [[ $count -eq 1 ]]; then
        DEPLOY_CHOICE="${options[0]%%|*}"
        log_info "${prompt}: ${options[0]#*|} (only option)"
        return 0
    fi

    echo ""
    echo "$prompt"
    echo ""
    local i
    for ((i = 0; i < count; i++)); do
        printf "  %2d) %s\n" "$((i + 1))" "${options[$i]#*|}"
    done
    echo ""

    local reply
    while true; do
        echo -n "Pick a number [1-${count}]: "
        read -t 300 -r reply </dev/tty || {
            log_error "Input timeout"; exit 1
        }
        if [[ "$reply" =~ ^[0-9]+$ ]] && ((reply >= 1 && reply <= count)); then
            DEPLOY_CHOICE="${options[$((reply - 1))]%%|*}"
            return 0
        fi
        log_warning "Enter a number between 1 and ${count}."
    done
}

# Prompt until the answer matches a regex and, optionally, a validator.
#
# Arguments: prompt, regex, default, variable name, [validator function]
#
# The validator exists because a regex can only check shape: it is what stops
# 999.999.999.999 or port 70000 being accepted here and only rejected later,
# after the VM has been created.
deploy_read_validated() {
    local prompt="$1" regex="$2" default="$3" varname="$4" validator="${5:-}"
    local reply
    while true; do
        if [[ -n "$default" ]]; then
            echo -n "${prompt} [${default}]: "
        else
            echo -n "${prompt}: "
        fi
        read -t 300 -r reply </dev/tty || {
            log_error "Input timeout"; exit 1
        }
        reply="${reply:-$default}"
        if [[ "$reply" =~ $regex ]] && { [[ -z "$validator" ]] || "$validator" "$reply"; }; then
            printf -v "$varname" '%s' "$reply"
            return 0
        fi
        log_warning "Invalid value, please try again."
    done
}

# Convert a dotted-quad netmask to a CIDR prefix length.
# cloud-init's network-config v2 schema takes a prefix, but a netmask is what
# most people know their network by, so we ask for one and convert.
# A mask must also be contiguous — every 1 bit ahead of every 0 bit. Tracking
# that matters: without it 255.0.255.0 would quietly convert to /16 and the
# guest would come up on the wrong subnet.
netmask_to_prefix() {
    local mask="$1"
    local octet bits=0 ended=0
    local IFS='.'
    for octet in $mask; do
        local add
        case "$octet" in
            255) add=8 ;;
            254) add=7 ;;
            252) add=6 ;;
            248) add=5 ;;
            240) add=4 ;;
            224) add=3 ;;
            192) add=2 ;;
            128) add=1 ;;
            0) add=0 ;;
            *)
                echo ""; return 1
                ;;
        esac

        # Nothing but zeroes may follow the first non-full octet.
        if ((ended == 1 && add != 0)); then
            echo ""
            return 1
        fi
        ((add < 8)) && ended=1

        bits=$((bits + add))
    done
    echo "$bits"
}

# Verify the tools --deploy needs locally, installing the ones we can.
# Note this is the *workstation's* dependency list — it is deliberately short,
# because all the XAPI work happens on the pool master.
deploy_check_local_deps() {
    # An ISO9660 writer is the one thing we may genuinely have to install, for
    # the cloud-init config drive. Either tool will do and most systems already
    # have one; xorriso is packaged on both Debian and RHEL families, so that
    # is what we reach for when neither is present.
    #
    # sudo is requested here rather than up front in main(): --deploy changes
    # nothing on this machine, so asking for a password before we know we need
    # one is pure friction.
    if ! command -v genisoimage >/dev/null 2>&1 && ! command -v xorriso >/dev/null 2>&1; then
        log_info "The cloud-init config drive needs an ISO writer, which is not installed."
        detect_package_manager
        check_sudo
        log_info "Installing xorriso..."
        pkg_update_soft
        # shellcheck disable=SC2086
        if ! run_cmd $PKG_INSTALL xorriso; then
            log_error "Could not install xorriso."
            log_error "Install an ISO9660 writer yourself and rerun --deploy:"
            log_error "  Debian/Ubuntu: sudo apt-get install xorriso"
            log_error "  RHEL family:   sudo dnf install xorriso"
            exit 1
        fi
    fi

    local missing=()
    for cmd in ssh scp ssh-keygen ssh-keyscan; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required commands: ${missing[*]}"
        log_error "Install your distribution's openssh-client package and retry."
        exit 1
    fi
}

# Show the pool master's SSH host key the first time we see it.
#
# Every dom0_exec after this carries the host's root password, so the very
# first connection is the one that matters: ssh rejects a *changed* key on its
# own, but on first contact there is nothing to compare against, and anything
# answering on that address would collect the password. Once the key is in
# known_hosts, ssh enforces it and this is a no-op.
#
# Set XO_DEPLOY_POOL_FINGERPRINT to the expected SHA256 fingerprint to check it
# without a prompt -- the only form of this that works under --non-interactive.

# Pin the checked host key so every later connection is bound to it.
#
# Only the scan line(s) whose fingerprint is the one that was checked -- shown
# to the operator, or compared with XO_DEPLOY_POOL_FINGERPRINT -- are pinned.
# Pinning the whole scan trusted every other key type that came back in it
# without anyone checking it: an RSA key answering beside the real ED25519 one
# passed the check and was then accepted at connect time. With only the
# checked key pinned, ssh negotiates that key type, and a host offering any
# other key fails with "REMOTE HOST IDENTIFICATION HAS CHANGED".
#
# Arguments: the scan file, the checked fingerprint (SHA256:...). Exits if no
# line matches: continuing would fall back to accepting whatever is offered.
deploy_pin_pool_host_key() {
    local scan="$1" checked_fp="$2"
    local pinned="${DEPLOY_WORKDIR}/pool_known_hosts"
    local one="${DEPLOY_WORKDIR}/pool_hostkey_line"
    local line fp

    if ! { : >"$pinned" && chmod 600 "$pinned"; } 2>/dev/null; then
        log_error "Could not write ${pinned}; refusing to send the host password."
        exit 1
    fi
    while IFS= read -r line; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        printf '%s\n' "$line" >"$one"
        fp=$(ssh-keygen -lf "$one" 2>/dev/null | awk '{print $2}')
        if [[ -n "$fp" && "$fp" == "$checked_fp" ]]; then
            printf '%s\n' "$line" >>"$pinned"
        fi
    done <"$scan"
    rm -f "$one"

    if [[ ! -s "$pinned" ]]; then
        log_error "Could not pin the checked host key of ${POOL_MASTER_IP}; refusing to"
        log_error "send the host password."
        exit 1
    fi
    DEPLOY_POOL_KNOWN_HOSTS="$pinned"
}

deploy_verify_host_key() {
    local expected="${XO_DEPLOY_POOL_FINGERPRINT:-}"

    if ssh-keygen -F "$POOL_MASTER_IP" >/dev/null 2>&1; then
        [[ -n "$expected" ]] || return 0
    fi

    local scan="${DEPLOY_WORKDIR}/pool_hostkey"
    if ! ssh-keyscan -T 10 "$POOL_MASTER_IP" >"$scan" 2>/dev/null || [[ ! -s "$scan" ]]; then
        # A pinned fingerprint is an explicit request for enforcement, so a scan
        # that did not happen is a failure, not a warning. Returning 0 here would
        # hand the password to whatever answers on that address -- which is the
        # one outcome pinning exists to prevent, and the easiest for an on-path
        # attacker to arrange: drop the probe for ten seconds, then answer the
        # real connection.
        if [[ -n "$expected" ]]; then
            log_error "Could not read the SSH host key of ${POOL_MASTER_IP}."
            log_error "XO_DEPLOY_POOL_FINGERPRINT is set, so it cannot be checked and"
            log_error "the host password will not be sent. Confirm the host is reachable"
            log_error "on port 22 and retry."
            exit 1
        fi
        log_warning "Could not read the SSH host key of ${POOL_MASTER_IP} in advance."
        log_warning "ssh accepts an unknown key on first contact, so it will NOT be"
        log_warning "verified for you. Set XO_DEPLOY_POOL_FINGERPRINT to have it checked."
        return 0
    fi

    # Prefer the ed25519 key when the host offers several, so the fingerprint
    # shown is the same one on every run rather than whichever ssh-keyscan
    # happened to return first.
    local fp_line
    fp_line=$(ssh-keygen -lf "$scan" 2>/dev/null | grep -i 'ED25519' | head -1)
    [[ -n "$fp_line" ]] || fp_line=$(ssh-keygen -lf "$scan" 2>/dev/null | head -1)
    if [[ -z "$fp_line" ]]; then
        # Same reasoning as above: with a pin set, "could not check" is a refusal.
        if [[ -n "$expected" ]]; then
            log_error "Could not fingerprint the host key of ${POOL_MASTER_IP}, so the"
            log_error "XO_DEPLOY_POOL_FINGERPRINT check cannot be made. Refusing to send"
            log_error "the host password."
            exit 1
        fi
        log_warning "Could not fingerprint the host key of ${POOL_MASTER_IP}; continuing."
        return 0
    fi

    local fp
    fp=$(awk '{print $2}' <<<"$fp_line")

    if [[ -n "$expected" ]]; then
        if [[ "$fp" == "$expected" ]]; then
            deploy_pin_pool_host_key "$scan" "$fp"
            log_success "Pool master host key matches XO_DEPLOY_POOL_FINGERPRINT."
            return 0
        fi
        log_error "The host key of ${POOL_MASTER_IP} does not match XO_DEPLOY_POOL_FINGERPRINT."
        log_error "  expected: ${expected}"
        log_error "  offered:  ${fp}"
        log_error "Refusing to send the host password. Investigate before retrying."
        exit 1
    fi

    echo ""
    log_warning "First connection to ${POOL_MASTER_IP} — its SSH host key is not known yet."
    echo ""
    echo "  ${fp_line}"
    echo ""
    echo "  The host password you just entered is sent over this connection, so it is"
    echo "  worth one check. On the pool master's console, run:"
    echo ""
    echo "    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    echo ""
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        # Still pinned: nobody confirmed this key, but binding the run to the one
        # key we saw is strictly better than letting every later connection take
        # whatever is offered.
        deploy_pin_pool_host_key "$scan" "$fp"
        log_warning "Non-interactive: accepting this key without confirmation."
        log_warning "Set XO_DEPLOY_POOL_FINGERPRINT to have it verified instead."
        return 0
    fi
    if ! prompt_yes_no "Does that fingerprint match?"; then
        log_error "Host key not confirmed. Nothing has been sent to ${POOL_MASTER_IP}."
        exit 1
    fi

    deploy_pin_pool_host_key "$scan" "$fp"
}

# Collect pool master connection details and open the shared SSH connection.
deploy_connect_pool_master() {
    # HOST_PASSWORD is read here and used by every dom0_exec from here on, so
    # tracing stays off for the whole function rather than being flipped back
    # on immediately after the read. See the note above dom0_exec.
    local -
    set +x

    echo ""
    echo "=============================================="
    echo "  Pool Master Connection"
    echo "=============================================="
    echo ""
    echo "The VM is created on this host. You need its IP and root credentials."
    echo ""

    deploy_read_validated "IP address or hostname of the pool master" \
        '^[A-Za-z0-9._-]+$' "" POOL_MASTER_IP

    deploy_read_validated "Host username" '^[a-z_][a-z0-9_-]*$' "root" HOST_USERNAME

    echo -n "Host password: "
    read -rs HOST_PASSWORD </dev/tty
    echo ""
    if [[ -z "$HOST_PASSWORD" ]]; then
        log_error "Host password is required"
        exit 1
    fi

    DEPLOY_SSH_CTL="${DEPLOY_WORKDIR}/ssh-ctl"

    # The password is needed either way: XAPI's HTTP endpoint authenticates
    # with it, not with an SSH key. sshpass just saves ssh asking again.
    if command -v sshpass >/dev/null 2>&1; then
        DEPLOY_AUTH_MODE="sshpass"
    else
        DEPLOY_AUTH_MODE="prompt"
        echo ""
        log_info "sshpass is not installed, so ssh will ask for that password once more."
    fi

    deploy_verify_host_key

    log_info "Connecting to ${HOST_USERNAME}@${POOL_MASTER_IP}..."
    # Only stderr is kept, for explain_pool_master_ssh_failure: in prompt mode
    # this is where ssh asks for the password, and that prompt goes to the
    # terminal, not to stderr, so it is still shown.
    local ssh_err="${DEPLOY_WORKDIR}/ssh-test-err"
    if ! dom0_exec "true" 2>"$ssh_err"; then
        explain_pool_master_ssh_failure "$ssh_err"
        exit 1
    fi

    # Confirm this is actually a XenServer/XCP-ng host before going further —
    # a friendly failure here beats a confusing one three prompts later.
    if ! dom0_exec "command -v xe" >/dev/null 2>&1; then
        log_error "'xe' was not found on ${POOL_MASTER_IP}."
        log_error "--deploy must point at a XenServer/XCP-ng host, not the machine XO will run on."
        exit 1
    fi

    local host_desc
    host_desc=$(dom0_xe "host-list params=name-label --minimal" 2>/dev/null || echo "")
    log_success "Connected to pool master${host_desc:+ (${host_desc})}"

    # Disk imports go through XAPI's HTTP endpoint, which needs a session.
    # Do it now so a bad password fails here rather than after the VM exists.
    deploy_xapi_login
    log_success "Authenticated to XAPI"
}

# Choose the storage repository for the VM's disks.
deploy_pick_sr() {
    local raw
    # One round trip: enumerate user SRs and print "uuid|label (free space)".
    raw=$(dom0_exec 'for u in $(xe sr-list content-type=user params=uuid --minimal | tr "," " "); do
            name=$(xe sr-param-get uuid=$u param-name=name-label 2>/dev/null)
            size=$(xe sr-param-get uuid=$u param-name=physical-size 2>/dev/null)
            used=$(xe sr-param-get uuid=$u param-name=physical-utilisation 2>/dev/null)
            free=$(( (size - used) / 1073741824 ))
            echo "$u|$name (${free} GiB free)"
        done' | tr -d '\r')

    local options=()
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done <<<"$raw"

    if [[ ${#options[@]} -eq 0 ]]; then
        log_error "No usable storage repositories found on this pool."
        log_error "Create an SR first: https://xcp-ng.org/docs/storage.html"
        exit 1
    fi

    deploy_choose "Which storage repository should hold the VM's disks?" "${options[@]}"
    DEPLOY_SR_UUID="$DEPLOY_CHOICE"
}

# Choose the network the VM's interface attaches to.
deploy_pick_network() {
    local raw
    raw=$(dom0_exec 'for u in $(xe network-list params=uuid --minimal | tr "," " "); do
            name=$(xe network-param-get uuid=$u param-name=name-label 2>/dev/null)
            desc=$(xe network-param-get uuid=$u param-name=name-description 2>/dev/null)
            echo "$u|$name${desc:+ — $desc}"
        done' | tr -d '\r')

    local options=()
    while IFS= read -r line; do
        [[ -n "$line" ]] && options+=("$line")
    done <<<"$raw"

    if [[ ${#options[@]} -eq 0 ]]; then
        log_error "No networks found on this pool."
        exit 1
    fi

    deploy_choose "Which network should the VM use?" "${options[@]}"
    DEPLOY_NETWORK_UUID="$DEPLOY_CHOICE"
}

# Ask how big the VM should be, offering the three sizes Vates publishes for
# the XOA appliance (https://docs.xen-orchestra.com/getting-started/requirements
# #xoa-vm-specifications) with the reason each exists. Sets DEPLOY_VCPUS and
# DEPLOY_RAM_GB. Small is the default, so pressing Enter keeps the install the
# size it has always been; Custom falls back to asking for each number.
#
# Disk size is not part of this: Vates gives one disk figure for every size.
deploy_prompt_vm_size() {
    echo "How big should the Xen Orchestra VM be?"
    echo ""
    echo "  1) Small   2 vCPU /  4 GB RAM"
    echo "             A few pools, no backup jobs, no V2V (default)"
    echo "  2) Medium  4 vCPU /  8 GB RAM"
    echo "             Backup jobs, V2V, more pools"
    echo "  3) Large   8 vCPU / 16 GB RAM"
    echo "             Large infrastructures with backup jobs"
    echo "  4) Custom  Type your own numbers"
    echo ""
    echo "These are Vates' own sizes for the XOA appliance. Xen Orchestra builds from"
    echo "source, and Vates requires at least ${XO_BUILD_MIN_RAM_GB} GB of RAM for that."
    echo "You can resize the VM later: shut it down, change the vCPUs and RAM, and"
    echo "start it again."
    echo ""

    local size
    deploy_read_validated "Size" '^[1-4]$' "1" size
    case "$size" in
        1)
            DEPLOY_VCPUS=2
            DEPLOY_RAM_GB=4
            ;;
        2)
            DEPLOY_VCPUS=4
            DEPLOY_RAM_GB=8
            ;;
        3)
            DEPLOY_VCPUS=8
            DEPLOY_RAM_GB=16
            ;;
        4)
            deploy_read_validated "vCPUs" '^[1-9][0-9]*$' "2" DEPLOY_VCPUS
            while true; do
                deploy_read_validated "Memory in GB (at least ${XO_BUILD_MIN_RAM_GB})" '^[1-9][0-9]*$' \
                    "$XO_BUILD_MIN_RAM_GB" DEPLOY_RAM_GB
                if ((DEPLOY_RAM_GB >= XO_BUILD_MIN_RAM_GB)); then
                    break
                fi
                log_warning "Vates: \"${XO_BUILD_RAM_REQUIREMENT_TEXT}\""
                log_warning "  Required: ${XO_BUILD_MIN_RAM_GB} GB RAM   You entered: ${DEPLOY_RAM_GB} GB"
            done
            ;;
    esac
}

# Collect VM sizing and guest OS settings.
deploy_prompt_vm_specs() {
    echo ""
    echo "=============================================="
    echo "  VM Configuration"
    echo "=============================================="
    echo ""

    deploy_read_validated "VM name" '^[A-Za-z0-9][A-Za-z0-9._-]*$' "xen-orchestra" DEPLOY_VM_NAME
    deploy_read_validated "Hostname for the guest" '^[a-z0-9][a-z0-9-]*$' "xen-orchestra" DEPLOY_HOSTNAME
    deploy_prompt_vm_size

    while true; do
        deploy_read_validated "Disk size in GB" '^[1-9][0-9]*$' "20" DEPLOY_DISK_GB
        if ((DEPLOY_DISK_GB >= XO_DEPLOY_MIN_DISK_GB)); then
            break
        fi
        log_warning "Disk must be at least ${XO_DEPLOY_MIN_DISK_GB} GB (the cloud image alone is 3 GB)."
    done

    deploy_read_validated "Admin username for the VM (used for SSH)" \
        '^[a-z_][a-z0-9_-]*$' "xo" DEPLOY_ADMIN_USER

    deploy_prompt_admin_password
    deploy_prompt_admin_ssh_key
    deploy_prompt_repo_dir
}

# Read and validate an SSH public key, echoing the single line to install.
#
# Takes a file path or the key text itself. Two checks, because either alone
# lets something through that matters here:
#
#   - the first field must be a known public key type, which is what stops a
#     *private* key being accepted. `ssh-keygen -l` happily fingerprints a
#     private key file, and the key ends up in cloud-init's user-data, which is
#     world-readable inside the guest -- the exact leak this whole change is
#     about;
#   - ssh-keygen must then agree it parses, which catches truncation and the
#     line-wrapping that copying a key through a chat window introduces.
#
# Returns 1 and echoes nothing when the input is not a usable public key.
deploy_load_pubkey() {
    local src="$1" line=""

    if [[ -f "$src" ]]; then
        line=$(head -1 "$src" 2>/dev/null) || return 1
    else
        line="$src"
    fi

    # Strip a trailing CR from a key that has been through a Windows editor,
    # plus surrounding whitespace.
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"

    [[ -n "$line" ]] || return 1

    # ssh-dss is deliberately absent. DSA is capped at 1024 bits, OpenSSH has
    # refused it since 7.0 and dropped the code entirely in 9.8, so accepting
    # one here would not grant access -- it would install a key that silently
    # never works and send the operator hunting for the reason.
    case "${line%% *}" in
        ssh-ed25519 | ssh-rsa | \
            ecdsa-sha2-nistp256 | ecdsa-sha2-nistp384 | ecdsa-sha2-nistp521 | \
            sk-ssh-ed25519@openssh.com | sk-ecdsa-sha2-nistp256@openssh.com) ;;
        *) return 1 ;;
    esac

    local check="${DEPLOY_WORKDIR}/pubkey.check"
    printf '%s\n' "$line" >"$check"
    if ! ssh-keygen -l -f "$check" >/dev/null 2>&1; then
        rm -f "$check"
        return 1
    fi
    rm -f "$check"

    printf '%s' "$line"
}

# Print VALUE as a YAML single-quoted string: wrapped in ' with any ' inside
# doubled, YAML's only escape in that style. Safe for any single-line value.
yaml_single_quote() {
    local value="$1" sq="'"
    printf "'%s'" "${value//$sq/$sq$sq}"
}

# Describe a public key for a prompt or the summary: "ed25519 SHA256:... (comment)".
deploy_pubkey_label() {
    local line="$1" check="${DEPLOY_WORKDIR}/pubkey.label" out=""
    printf '%s\n' "$line" >"$check"
    out=$(ssh-keygen -l -f "$check" 2>/dev/null || true)
    rm -f "$check"
    if [[ -n "$out" ]]; then
        # ssh-keygen prints "<bits> <fingerprint> <comment> (<TYPE>)".
        printf '%s' "$out"
    else
        printf '%s' "${line%% *}"
    fi
}

# Hash a password for cloud-init's hashed_passwd, printing the crypt string.
# SHA-512 ($6$) is what both tools below produce and what Debian expects.
# The password is fed over stdin so it never appears in the process list.
deploy_hash_password() {
    local -
    set +x

    local pw="$1" hash=""

    if command -v openssl >/dev/null 2>&1; then
        # -6 needs OpenSSL 1.1.1 or newer; older builds fail and fall through.
        hash=$(printf '%s' "$pw" | openssl passwd -6 -stdin 2>/dev/null) || hash=""
    fi
    if [[ -z "$hash" ]] && command -v mkpasswd >/dev/null 2>&1; then
        hash=$(printf '%s\n' "$pw" | mkpasswd -m sha-512 --stdin 2>/dev/null) || hash=""
    fi

    [[ -n "$hash" ]] || return 1
    printf '%s' "$hash"
}

# Optionally set a password on the guest's admin account.
#
# The password is required, not optional. The keypair this script generates is
# a deployment credential that deploy_revoke_deploy_key destroys when the
# install finishes, so the password is what remains: it is the console login on
# the XCP-ng/XenServer console where no key can be offered, what `su` asks for,
# and what sudo asks for once deploy_harden_guest_sudo has run. An account
# without one would be unreachable the moment the deploy key goes away.
deploy_prompt_admin_password() {
    # The console password is compared and hashed in here, both of which xtrace
    # would print. See the note above dom0_exec for why `local -` is enough.
    local -
    set +x

    DEPLOY_ADMIN_PASSWORD_HASH=""
    DEPLOY_ADMIN_SSH_PWAUTH="false"

    # Hashing is mandatory now, so a missing tool is a hard failure rather than
    # the quiet downgrade to a key-only account this used to be.
    if ! command -v openssl >/dev/null 2>&1 && ! command -v mkpasswd >/dev/null 2>&1; then
        log_error "The admin account needs a password, and hashing one needs openssl"
        log_error "or mkpasswd. Neither is installed."
        log_error "  Debian/Ubuntu: sudo apt-get install openssl"
        log_error "  RHEL family:   sudo dnf install openssl"
        exit 1
    fi

    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        if [[ -z "${XO_DEPLOY_ADMIN_PASSWORD:-}" ]]; then
            log_error "A password for ${DEPLOY_ADMIN_USER} is required, and there is no terminal"
            log_error "to ask for one. Set XO_DEPLOY_ADMIN_PASSWORD and retry."
            exit 1
        fi
        if ((${#XO_DEPLOY_ADMIN_PASSWORD} < XO_DEPLOY_MIN_PASSWORD_LEN)); then
            log_error "XO_DEPLOY_ADMIN_PASSWORD is shorter than ${XO_DEPLOY_MIN_PASSWORD_LEN} characters."
            exit 1
        fi
        if ! DEPLOY_ADMIN_PASSWORD_HASH=$(deploy_hash_password "$XO_DEPLOY_ADMIN_PASSWORD"); then
            log_error "Could not hash XO_DEPLOY_ADMIN_PASSWORD with openssl or mkpasswd."
            exit 1
        fi
        if [[ "${XO_DEPLOY_ADMIN_SSH_PWAUTH:-false}" == "true" ]]; then
            DEPLOY_ADMIN_SSH_PWAUTH="true"
        fi
        log_info "Non-interactive: admin password taken from XO_DEPLOY_ADMIN_PASSWORD."
        return 0
    fi

    echo ""
    echo "The ${DEPLOY_ADMIN_USER} account needs a password. This is not optional:"
    echo ""
    echo "  - it is the only way in on the VM's console, where no SSH key can be offered;"
    echo "  - sudo asks for it once the install finishes and the passwordless rule the"
    echo "    unattended install needed is revoked;"
    echo "  - the SSH key this script generates is a deployment credential and is"
    echo "    destroyed when the deploy finishes, so it will not be there for you."
    echo ""
    echo "Minimum ${XO_DEPLOY_MIN_PASSWORD_LEN} characters. Use a password manager."
    echo ""

    local pw1 pw2
    while true; do
        read -t 300 -rsp "Password for ${DEPLOY_ADMIN_USER}: " pw1 </dev/tty \
            || {
                log_error "Input timeout"; exit 1
            }
        echo ""

        if ((${#pw1} < XO_DEPLOY_MIN_PASSWORD_LEN)); then
            log_warning "Use at least ${XO_DEPLOY_MIN_PASSWORD_LEN} characters."
            continue
        fi

        read -t 300 -rsp "Confirm password: " pw2 </dev/tty \
            || {
                log_error "Input timeout"; exit 1
            }
        echo ""
        if [[ "$pw1" != "$pw2" ]]; then
            log_warning "Passwords do not match, please try again."
            continue
        fi
        break
    done

    if ! DEPLOY_ADMIN_PASSWORD_HASH=$(deploy_hash_password "$pw1"); then
        log_error "Could not hash the password with openssl or mkpasswd."
        exit 1
    fi
    pw1=""
    pw2=""

    if prompt_yes_no "Also allow SSH logins with this password?"; then
        DEPLOY_ADMIN_SSH_PWAUTH="true"
    else
        log_info "SSH stays key-only; the password is for the console, su and sudo."
    fi
}

# Ask for a public key to install on the admin account.
#
# The keypair this script generates exists so the unattended install can run,
# and deploy_revoke_deploy_key removes it from the VM when that is done -- it
# is never saved to disk for you to look after, because an unencrypted private
# key granting root-equivalent access is exactly the credential an audit picks
# up on. Anything you want to keep using has to be your own key, so this asks
# for one instead of handing you ours.
#
# Declining is fine: the account still has its password for the console, and
# for SSH too if you enabled password logins.
deploy_prompt_admin_ssh_key() {
    DEPLOY_USER_PUBKEY=""

    local candidate=""

    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        candidate="${XO_DEPLOY_ADMIN_SSH_KEY:-}"
        if [[ -z "$candidate" ]]; then
            log_info "Non-interactive: no XO_DEPLOY_ADMIN_SSH_KEY set."
            log_warning "The VM will have no SSH key. Console access uses the admin password."
            return 0
        fi
        if ! DEPLOY_USER_PUBKEY=$(deploy_load_pubkey "$candidate"); then
            log_error "XO_DEPLOY_ADMIN_SSH_KEY is not a usable SSH public key: ${candidate}"
            exit 1
        fi
        log_info "Installing the public key from XO_DEPLOY_ADMIN_SSH_KEY."
        return 0
    fi

    # Offer the operator's own key rather than making them type a path.
    local default="" f
    for f in "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_ecdsa.pub" "$HOME/.ssh/id_rsa.pub"; do
        if [[ -r "$f" ]]; then
            default="$f"; break
        fi
    done

    echo ""
    echo "SSH access to the finished VM uses a key you own."
    echo ""
    echo "The key this script generates for the install is destroyed at the end of the"
    echo "deploy, so it will not be left on your disk and cannot be used afterwards."
    echo "Give a public key here to keep SSH access; leave it empty for console-only."
    echo ""

    local reply
    while true; do
        if [[ -n "$default" ]]; then
            echo -n "Public key file to install [${default}] (empty for none): "
        else
            echo -n "Public key file to install (empty for none): "
        fi
        read -t 300 -r reply </dev/tty || {
            log_error "Input timeout"; exit 1
        }

        # A bare Enter takes the offered default when there is one; "-" is the
        # escape hatch for wanting no key at all despite having one on disk.
        if [[ -z "$reply" && -n "$default" ]]; then
            reply="$default"
        elif [[ "$reply" == "-" ]]; then
            reply=""
        fi

        if [[ -z "$reply" ]]; then
            log_warning "No SSH key will be installed. Console access uses the admin password."
            if [[ "$DEPLOY_ADMIN_SSH_PWAUTH" != "true" ]]; then
                log_warning "SSH password logins are off, so the console is the only way in."
            fi
            prompt_yes_no "Continue without an SSH key?" && return 0
            continue
        fi

        # `read` does not do tilde expansion, so a path typed as ~/.ssh/id.pub
        # arrives with a literal tilde and would not be found. The quoted "~/"
        # below is deliberately literal -- it is the text being matched, not a
        # path being expanded.
        # shellcheck disable=SC2088
        if [[ "$reply" == "~/"* ]]; then
            reply="${HOME}/${reply#\~/}"
        fi

        if DEPLOY_USER_PUBKEY=$(deploy_load_pubkey "$reply"); then
            log_success "Will install: $(deploy_pubkey_label "$DEPLOY_USER_PUBKEY")"
            return 0
        fi
        log_warning "That is not a usable SSH public key file. Try again, or empty for none."
    done
}

# Ask where the repo should be cloned inside the VM.
#
# /opt keeps it out of the admin's home directory (and survives that user being
# removed); the home directory keeps everything under one owner and needs no
# root privileges to edit afterwards.
deploy_prompt_repo_dir() {
    local home_dir="/home/${DEPLOY_ADMIN_USER}/install_xen_orchestra"

    deploy_choose "Where should this repo be cloned inside the VM?" \
        "/opt/install_xen_orchestra|/opt/install_xen_orchestra (system-wide)" \
        "${home_dir}|${home_dir} (${DEPLOY_ADMIN_USER}'s home directory)"
    DEPLOY_REPO_DIR="$DEPLOY_CHOICE"
}

# Collect the guest's static network settings.
#
# A static address is required rather than merely offered: a stock Debian cloud
# image has no xe-guest-utilities, so the host cannot report a DHCP-assigned
# address back to us and we would have no way to reach the VM afterwards.
deploy_prompt_network_settings() {
    local ipregex="$IPV4_SHAPE_REGEX"

    echo ""
    echo "=============================================="
    echo "  Guest Network Settings"
    echo "=============================================="
    echo ""
    echo "A static address is required. The Debian cloud image ships without"
    echo "xen-guest-utilities, so the host cannot report a DHCP lease back and"
    echo "this script would have no address to install over."
    echo ""

    deploy_read_validated "IP address for the VM" "$ipregex" "" DEPLOY_IP is_ipv4
    deploy_read_validated "Netmask" "$ipregex" "255.255.255.0" DEPLOY_NETMASK is_ipv4
    deploy_read_validated "Gateway" "$ipregex" "" DEPLOY_GATEWAY is_ipv4
    deploy_read_validated "DNS server" "$ipregex" "1.1.1.1" DEPLOY_DNS is_ipv4

    DEPLOY_PREFIX=$(netmask_to_prefix "$DEPLOY_NETMASK")
    if [[ -z "$DEPLOY_PREFIX" ]]; then
        log_error "Netmask ${DEPLOY_NETMASK} is not a valid contiguous subnet mask."
        exit 1
    fi
}

# Read one KEY=value out of a config file without sourcing it, so a base
# config can be inspected before we commit to using it.
deploy_config_value() {
    local file="$1" key="$2" value
    [[ -f "$file" ]] || return 0
    value=$(grep -E "^${key}=" "$file" 2>/dev/null | tail -1 | cut -d= -f2-) || return 0
    # Strip surrounding quotes and any trailing inline comment.
    value="${value%%#*}"
    value="${value%"${value##*[![:space:]]}"}"
    value="${value#[\"\']}"
    value="${value%[\"\']}"
    printf '%s' "$value"
}

# Collect the Xen Orchestra settings that go into the VM's xo-config.cfg.
#
# Only the handful worth asking about at deploy time are prompted for; the rest
# come from the base config chosen here. That base is the repo's sample unless
# you already keep a tuned xo-config.cfg beside the script, in which case you
# are asked which one the VM should start from.
deploy_prompt_xo_settings() {
    DEPLOY_CONFIG_BASE="$SAMPLE_CONFIG"
    DEPLOY_CONFIG_BASE_LABEL="sample-xo-config.cfg (defaults)"

    # Ports and branch are settings, and settings live in the config file. They
    # used to be prompted for here as well, which meant answering questions the
    # chosen file had already answered. They are read from it now instead --
    # override them by editing the config, same as every other setting.
    if [[ -f "$CONFIG_FILE" && "$NON_INTERACTIVE" != "true" ]]; then
        echo ""
        echo "=============================================="
        echo "  Xen Orchestra Settings"
        echo "=============================================="
        echo ""
        echo "You have an xo-config.cfg on this machine. The VM can start from it"
        echo "instead of the sample — check that its paths and users suit a fresh"
        echo "Debian VM, since they were written for wherever it came from."
        echo ""
        if prompt_yes_no "Build the VM from your xo-config.cfg?"; then
            DEPLOY_CONFIG_BASE="$CONFIG_FILE"
            DEPLOY_CONFIG_BASE_LABEL="xo-config.cfg (this machine's settings)"
        fi
    fi

    local http https branch
    http=$(deploy_config_value "$DEPLOY_CONFIG_BASE" HTTP_PORT)
    https=$(deploy_config_value "$DEPLOY_CONFIG_BASE" HTTPS_PORT)
    branch=$(deploy_config_value "$DEPLOY_CONFIG_BASE" GIT_BRANCH)

    # A key the file does not carry falls back to the same default the sample
    # ships, so a trimmed-down config still deploys.
    DEPLOY_HTTP_PORT="${http:-80}"
    DEPLOY_HTTPS_PORT="${https:-443}"
    DEPLOY_GIT_BRANCH="${branch:-master}"

    # Nothing prompts for these any more, so a bad value in the file would
    # otherwise surface as a failed install inside the VM.
    local bad=()
    is_port "$DEPLOY_HTTP_PORT" || bad+=("HTTP_PORT=${DEPLOY_HTTP_PORT} (must be 1-65535)")
    is_port "$DEPLOY_HTTPS_PORT" || bad+=("HTTPS_PORT=${DEPLOY_HTTPS_PORT} (must be 1-65535)")
    [[ "$DEPLOY_GIT_BRANCH" =~ ^[A-Za-z0-9._/-]+$ ]] || bad+=("GIT_BRANCH=${DEPLOY_GIT_BRANCH}")

    if [[ ${#bad[@]} -gt 0 ]]; then
        log_error "${DEPLOY_CONFIG_BASE_LABEL} has values the install would choke on:"
        local b
        for b in "${bad[@]}"; do
            log_error "  ${b}"
        done
        log_error "Fix them in $(basename "$DEPLOY_CONFIG_BASE") and run --deploy again."
        exit 1
    fi
}

# Write the cloud-init config drive.
#
# NoCloud looks for a filesystem labelled `cidata` holding user-data and
# meta-data (plus optional network-config), which is why the volume ID below
# matters more than the filename. The drive only has to bring the machine to
# the point where we can SSH in — the actual XO install runs afterwards over
# SSH so its output and error handling reach your terminal instead of
# disappearing into the guest's cloud-init log.
deploy_build_config_drive() {
    # Builds the password_lines block from DEPLOY_ADMIN_PASSWORD_HASH, and the
    # assignment -- unlike the heredoc it feeds -- is expanded by xtrace. Off for
    # the whole function rather than the one line, since everything here is
    # assembling the credential material the guest boots with. See dom0_exec.
    local -
    set +x

    local dir="${DEPLOY_WORKDIR}/cidata"
    mkdir -p "$dir"

    # A throwaway credential for the install itself. It never leaves
    # DEPLOY_WORKDIR (removed by the EXIT trap), and deploy_revoke_deploy_key
    # takes its public half back out of the guest when the install finishes,
    # so it is dead by the time the deploy is over.
    log_info "Generating a temporary SSH keypair for the install..."
    ssh-keygen -t ed25519 -N "" -C "install-xen-orchestra deploy (temporary)" \
        -f "${DEPLOY_WORKDIR}/id_ed25519" >/dev/null
    DEPLOY_SSH_KEY="${DEPLOY_WORKDIR}/id_ed25519"

    DEPLOY_PUBKEY=$(<"${DEPLOY_SSH_KEY}.pub")
    DEPLOY_PUBKEY="${DEPLOY_PUBKEY%$'\n'}"

    # The operator's own key, when they gave one, goes in alongside it and is
    # what remains after the deploy key is revoked.
    #
    # Each key is a single-quoted YAML string. deploy_load_pubkey accepts any
    # comment, and a plain (unquoted) one turns into something else when the
    # comment holds YAML syntax: "me: work laptop" made the list item a
    # mapping instead of a key, and " #" starts a YAML comment that cuts the
    # key short.
    local pubkey_lines
    pubkey_lines="      - $(yaml_single_quote "$DEPLOY_PUBKEY")"
    if [[ -n "${DEPLOY_USER_PUBKEY:-}" ]]; then
        pubkey_lines="${pubkey_lines}
      - $(yaml_single_quote "$DEPLOY_USER_PUBKEY")"
    fi

    cat >"${dir}/meta-data" <<EOF
instance-id: ${DEPLOY_VM_NAME}-$(date +%s)
local-hostname: ${DEPLOY_HOSTNAME}
EOF

    # Match on any interface whose name starts with "e" rather than naming one:
    # the guest may see eth0 or enX0 depending on kernel and udev version.
    cat >"${dir}/network-config" <<EOF
version: 2
ethernets:
  primary:
    match:
      name: "e*"
    dhcp4: false
    addresses:
      - ${DEPLOY_IP}/${DEPLOY_PREFIX}
    routes:
      - to: default
        via: ${DEPLOY_GATEWAY}
    nameservers:
      addresses:
        - ${DEPLOY_DNS}
EOF

    # The account's password lines, built here because an unset password and a
    # set one need different keys. chpasswd/expire keeps the guest from
    # demanding a password change on the first console login.
    local password_lines="    lock_passwd: true" expire_lines=""
    if [[ -n "${DEPLOY_ADMIN_PASSWORD_HASH:-}" ]]; then
        password_lines="    lock_passwd: false
    hashed_passwd: '${DEPLOY_ADMIN_PASSWORD_HASH}'"
        expire_lines="chpasswd:
  expire: false
"
    fi

    # Passwordless sudo is a requirement of the install, not a convenience:
    # check_sudo and --non-interactive both need it for the unattended run
    # below, which happens over SSH with no TTY to answer a password prompt.
    #
    # It is also temporary. deploy_harden_guest_sudo tightens this rule to
    # "ALL=(ALL:ALL) ALL" once the install returns, so the finished VM asks for
    # a password like any other machine. That step needs a password to ask for,
    # so it only runs when the admin account has one -- see the note there.
    #
    # package_upgrade brings the image up to its distribution's current
    # security patches before anything is exposed; the stock cloud image is
    # only patched to its build date. unattended-upgrades keeps it that way,
    # configured explicitly below rather than left to debconf defaults.
    cat >"${dir}/user-data" <<EOF
#cloud-config
hostname: ${DEPLOY_HOSTNAME}
manage_etc_hosts: true
preserve_hostname: false

users:
  - name: ${DEPLOY_ADMIN_USER}
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
${password_lines}
    ssh_authorized_keys:
${pubkey_lines}

${expire_lines}ssh_pwauth: ${DEPLOY_ADMIN_SSH_PWAUTH:-false}
disable_root: true

package_update: true
package_upgrade: true
packages:
  - git
  - curl
  - sudo
  - ca-certificates
  - unattended-upgrades

write_files:
  - path: /etc/apt/apt.conf.d/20auto-upgrades
    permissions: '0644'
    content: |
      APT::Periodic::Update-Package-Lists "1";
      APT::Periodic::Unattended-Upgrade "1";

  # Installs the XCP-ng guest agent from the ISO attached at device 3, so XO
  # reports this VM's IP, memory and disk usage and can shut it down cleanly.
  #
  # From the ISO rather than apt because Debian 13 -- the deploy default --
  # ships no xe-guest-utilities package. The apt path fails there with "unable
  # to locate", and does so silently, since a failed package install does not
  # stop cloud-init.
  #
  # Every step is tolerant of the disc being absent: the config drive is built
  # before the VM exists, so it cannot know whether the pool had the ISO to
  # attach. A guest with no agent still runs XO perfectly well, so nothing here
  # is allowed to fail the boot.
  - path: /usr/local/sbin/xo-install-guest-tools.sh
    permissions: '0755'
    content: |
      #!/bin/bash
      exec >> /var/log/xo-guest-tools.log 2>&1
      set -x

      mnt=/mnt/xo-guest-tools
      mkdir -p "\$mnt"

      # The drive may not be ready the instant cloud-init reaches this, so
      # give it a few seconds before concluding there is no disc.
      dev=""
      for _ in 1 2 3 4 5 6 7 8 9 10; do
          for candidate in /dev/cdrom /dev/sr0 /dev/sr1; do
              if [ -b "\$candidate" ] && mount -o ro "\$candidate" "\$mnt" 2>/dev/null; then
                  dev="\$candidate"
                  break
              fi
          done
          [ -n "\$dev" ] && break
          sleep 3
      done

      if [ -n "\$dev" ] && [ -f "\$mnt/Linux/install.sh" ]; then
          bash "\$mnt/Linux/install.sh" -n
          rc=\$?
          umount "\$mnt" 2>/dev/null || true
          exit \$rc
      fi

      [ -n "\$dev" ] && umount "\$mnt" 2>/dev/null || true

      # Fallback for releases that do package the agent. Harmless where the
      # package does not exist -- the "|| true" is what keeps a missing
      # package from being reported as a failed boot.
      apt-get install -y xe-guest-utilities || true

runcmd:
  - [bash, /usr/local/sbin/xo-install-guest-tools.sh]
  - [git, clone, "${DEPLOY_REPO_URL}", "${DEPLOY_REPO_DIR}"]
  - [chown, -R, "${DEPLOY_ADMIN_USER}:${DEPLOY_ADMIN_USER}", "${DEPLOY_REPO_DIR}"]
EOF

    log_info "Building the cloud-init config drive..."
    local iso="${DEPLOY_WORKDIR}/cidata.iso"
    if command -v genisoimage >/dev/null 2>&1; then
        genisoimage -quiet -output "$iso" -volid cidata -joliet -rock \
            "${dir}/user-data" "${dir}/meta-data" "${dir}/network-config"
    else
        xorriso -as mkisofs -quiet -o "$iso" -V cidata -J -r \
            "${dir}/user-data" "${dir}/meta-data" "${dir}/network-config"
    fi

    DEPLOY_CIDATA_ISO="$iso"
    log_success "Config drive built"
}

# Set KEY=value in a config file, appending the line when the key is absent.
#
# A plain `sed s|^KEY=.*|` silently does nothing for a key the base config never
# had — and a missing key is perfectly legal, because load_config supplies a
# default for every one of them. The prompted answer would then vanish and the
# guest would install with that default while the review screen showed the
# value you typed.
deploy_set_config_key() {
    local file="$1" key="$2" value="$3"

    if grep -qE "^${key}=" "$file"; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$file"
    else
        printf '%s=%s\n' "$key" "$value" >>"$file"
    fi
}

# Generate the xo-config.cfg the VM will be installed with, starting from the
# sample so every default and explanatory comment carries over, then applying
# the answers collected above.
deploy_build_xo_config() {
    local out="${DEPLOY_WORKDIR}/xo-config.cfg"
    local base="${DEPLOY_CONFIG_BASE:-$SAMPLE_CONFIG}"

    if [[ ! -f "$base" ]]; then
        log_error "Base config not found at ${base}"
        exit 1
    fi

    # A straight copy. No key is rewritten on the way through: singling out
    # three of them was arbitrary, and left every other setting in the file --
    # SERVICE_USER, INSTALL_DIR, NODE_VERSION, BIND_ADDRESS and the rest --
    # being carried across untouched anyway. The VM gets the config as written.
    cp "$base" "$out"

    DEPLOY_XO_CONFIG="$out"
}

# Offer to open the generated config before anything is created on the pool.
#
# This is the only chance to set the options --deploy does not prompt for --
# INSTALL_DIR, SERVICE_USER, NODE_VERSION, backup and SSL paths -- without
# editing the repo's tracked sample. Editing happens on a throwaway copy in
# the work dir, so neither the sample nor your own xo-config.cfg is touched.
deploy_edit_xo_config() {
    [[ "$NON_INTERACTIVE" == "true" ]] && return 0

    echo ""
    echo "The VM's xo-config.cfg is built from ${DEPLOY_CONFIG_BASE_LABEL}."
    echo ""

    prompt_yes_no "Review it in an editor before the VM is created?" || return 0

    # Prefer whatever the user actually uses; PREFERRED_EDITOR is the config's
    # own answer to the same question. Nothing is installed for this -- deploy
    # changes as little as possible on the workstation.
    local editor="${VISUAL:-${EDITOR:-}}"
    if [[ -z "$editor" ]]; then
        editor=$(deploy_config_value "$DEPLOY_CONFIG_BASE" PREFERRED_EDITOR)
    fi

    # $EDITOR routinely carries arguments ("code --wait", "emacsclient -nw").
    # Split it into argv so the flags are passed as flags — treating the whole
    # string as one executable path would fail with "No such file" on exactly
    # the values that pass a `command -v ${editor%% *}` check.
    local -a editor_cmd=()
    [[ -n "$editor" ]] && read -r -a editor_cmd <<<"$editor"

    if [[ ${#editor_cmd[@]} -eq 0 ]] || ! command -v "${editor_cmd[0]}" >/dev/null 2>&1; then
        local candidate
        editor_cmd=()
        for candidate in nano vim vi; do
            if command -v "$candidate" >/dev/null 2>&1; then
                editor_cmd=("$candidate")
                break
            fi
        done
    fi

    if [[ ${#editor_cmd[@]} -eq 0 ]]; then
        log_warning "No editor found (tried \$EDITOR, nano, vim, vi)."
        log_warning "Edit ${DEPLOY_XO_CONFIG} from another terminal, or set \$EDITOR and re-run."
        return 0
    fi

    # The edited file is what the VM installs from, and the three prompted
    # values also drive the review screen, the post-install check and the
    # summary. Reading them back is therefore not optional bookkeeping: a value
    # that cannot be read or is out of range would install differently from
    # what the summary claims, or fail an hour into the build. Nothing has been
    # created on the pool yet, so an unusable edit can still be sent back.
    local http https branch invalid=() bad
    while true; do
        "${editor_cmd[@]}" "$DEPLOY_XO_CONFIG" </dev/tty || {
            log_warning "The editor exited with an error; keeping the config as generated."
            return 0
        }

        invalid=()
        http=$(deploy_config_value "$DEPLOY_XO_CONFIG" HTTP_PORT)
        https=$(deploy_config_value "$DEPLOY_XO_CONFIG" HTTPS_PORT)
        branch=$(deploy_config_value "$DEPLOY_XO_CONFIG" GIT_BRANCH)

        is_port "$http" || invalid+=("HTTP_PORT=${http:-<missing>} (must be 1-65535)")
        is_port "$https" || invalid+=("HTTPS_PORT=${https:-<missing>} (must be 1-65535)")
        [[ "$branch" =~ ^[A-Za-z0-9._/-]+$ ]] || invalid+=("GIT_BRANCH=${branch:-<missing>}")

        if [[ ${#invalid[@]} -eq 0 ]]; then
            DEPLOY_HTTP_PORT="$http"
            DEPLOY_HTTPS_PORT="$https"
            DEPLOY_GIT_BRANCH="$branch"
            break
        fi

        log_warning "The edited config has values the install would choke on:"
        for bad in "${invalid[@]}"; do
            log_warning "  ${bad}"
        done
        prompt_yes_no "Open it again to fix them?" || {
            log_error "Deploy cancelled — nothing was created on the pool."
            exit 1
        }
    done

    log_success "Config saved for the new VM"
}

# Create the VM, import the disks, and start it.
deploy_create_vm() {
    echo ""
    log_info "Creating the VM on the pool master..."

    # "Other install media" is the generic HVM template every XenServer and
    # XCP-ng release ships. It provisions no disks of its own, which is what we
    # want — we attach an imported cloud image instead.
    local template
    template=$(dom0_xe "template-list name-label='Other install media' params=uuid --minimal")
    if [[ -z "$template" ]]; then
        log_error "Could not find the 'Other install media' template on this host."
        exit 1
    fi

    DEPLOY_VM_UUID=$(dom0_xe "vm-install template=${template} new-name-label='${DEPLOY_VM_NAME}' sr-uuid=${DEPLOY_SR_UUID}")
    if [[ -z "$DEPLOY_VM_UUID" ]]; then
        log_error "VM creation failed."
        exit 1
    fi
    log_success "VM created: ${DEPLOY_VM_UUID}"

    # Some templates provision a blank disk. Remove anything that came with the
    # template so device 0 is free for the imported cloud image.
    local existing_vbds
    existing_vbds=$(dom0_xe "vbd-list vm-uuid=${DEPLOY_VM_UUID} type=Disk params=uuid --minimal" | tr ',' ' ')
    local vbd
    for vbd in $existing_vbds; do
        [[ -n "$vbd" ]] || continue
        local vdi
        vdi=$(dom0_xe "vbd-param-get uuid=${vbd} param-name=vdi-uuid" 2>/dev/null || echo "")
        dom0_xe "vbd-destroy uuid=${vbd}" >/dev/null 2>&1 || true
        if [[ -n "$vdi" && "$vdi" != "<not in database>" ]]; then
            dom0_xe "vdi-destroy uuid=${vdi}" >/dev/null 2>&1 || true
        fi
    done

    # CPU and memory. All four memory limits must be set together, and XAPI
    # requires static-max >= dynamic-max >= dynamic-min >= static-min.
    local mem="${DEPLOY_RAM_GB}GiB"
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} VCPUs-max=${DEPLOY_VCPUS}" >/dev/null
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} VCPUs-at-startup=${DEPLOY_VCPUS}" >/dev/null
    dom0_xe "vm-memory-limits-set uuid=${DEPLOY_VM_UUID} static-min=${mem} dynamic-min=${mem} dynamic-max=${mem} static-max=${mem}" >/dev/null

    # Settings the "Other install media" template supplies for an unknown guest,
    # corrected for the Debian appliance this actually builds. The same three
    # apply to the template builder; see tpl_create_build_vm.
    #
    # viridian is Hyper-V enlightenment and belongs to Windows guests only. The
    # base template turns it on, so without this the XO appliance runs its whole
    # life advertising itself to Linux as a Hyper-V machine.
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} platform:viridian=false" >/dev/null 2>&1 || true

    # cores-per-socket defaults to 1, which presents an n-vCPU VM as n sockets.
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} platform:cores-per-socket=${DEPLOY_VCPUS}" >/dev/null 2>&1 || true

    # A standard VGA adapter with 8 MiB behind it, rather than the stock 4 MiB
    # cirrus one that leaves XO's console at 640x480. See tpl_create_build_vm:
    # vga=std alone leaves videoram at the base template's 4, which produces an
    # unreadable console under UEFI, and 16 is worse.
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} platform:vga=std" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} platform:videoram=8" >/dev/null 2>&1 || true

    # Boot straight from disk — there is no installer to boot from.
    #
    # "BIOS order" is XAPI's boot *policy* string and is required for every HVM
    # guest, UEFI ones included; it is not the firmware selector. The firmware
    # is HVM-boot-params:firmware, set further down once the image has been
    # imported and its disk can be read — see the note there.
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} HVM-boot-policy='BIOS order'" >/dev/null
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} HVM-boot-params:order=c" >/dev/null

    # Identify this VM as ours. Without a stamp there is nothing on a deployed
    # appliance that says where it came from: XAPI writes its own generic
    # name-description for vm-install, and the platform corrections above are
    # only circumstantial — anyone setting the same values by hand produces an
    # identical record. The template builder already stamps its output (see
    # tpl_publish_template); this is the deploy path's equivalent, and the key
    # is deliberately distinct so the two are never confused.
    local deploy_stamp_version=""
    if [[ -d "${SCRIPT_DIR}/.git" ]] && command -v git &>/dev/null; then
        deploy_stamp_version=$(git -C "$SCRIPT_DIR" describe --tags --always --dirty 2>/dev/null) || deploy_stamp_version=""
    fi
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} other-config:xo_deployed_by='install-xen-orchestra.sh'" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} other-config:xo_deploy_version='${deploy_stamp_version:-unknown}'" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} other-config:xo_deploy_date='$(date -u +%Y-%m-%dT%H:%M:%SZ)'" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} name-description='Xen Orchestra appliance deployed by install-xen-orchestra.sh'" >/dev/null 2>&1 || true

    # A tag as well, because it is the only one of these XO surfaces in its own
    # interface: tags render as chips on the VM and are filterable in the VM
    # list, whereas other-config is readable through the API and `xe` but has no
    # screen anywhere in XO that displays it. tags is a set, so it takes
    # param-add rather than param-set — param-set would replace any tags the
    # operator had already applied.
    dom0_xe "vm-param-add uuid=${DEPLOY_VM_UUID} param-name=tags param-key='xo-deployed'" >/dev/null 2>&1 || true

    # Root disk.
    log_info "Creating a ${DEPLOY_DISK_GB} GB root disk..."
    DEPLOY_ROOT_VDI=$(dom0_xe "vdi-create sr-uuid=${DEPLOY_SR_UUID} name-label='${DEPLOY_VM_NAME}-root' virtual-size=${DEPLOY_DISK_GB}GiB type=user")
    dom0_xe "vbd-create vm-uuid=${DEPLOY_VM_UUID} vdi-uuid=${DEPLOY_ROOT_VDI} device=0 bootable=true type=Disk mode=RW" >/dev/null

    # Stream the cloud image from the internet straight into the VDI, entirely
    # on the pool master — see the import helpers above for why it goes through
    # XAPI's HTTP endpoint rather than `xe vdi-import`.
    log_info "Streaming the Debian ${XO_DEPLOY_IMAGE_VERSION} cloud image into the root disk..."
    log_info "  ${XO_DEPLOY_IMAGE_URL}"
    log_info "  (this is usually the longest step)"
    if ! deploy_import_vdi_from_url "$DEPLOY_ROOT_VDI" "$XO_DEPLOY_IMAGE_URL"; then
        log_error "Failed to import the cloud image."
        log_error "Check that the pool master has outbound internet access:"
        log_error "  ssh ${HOST_USERNAME}@${POOL_MASTER_IP} curl -I ${XO_DEPLOY_IMAGE_URL}"
        log_error "Then re-run tests/probe-xapi-deploy.sh to see which import paths work."
        exit 1
    fi
    log_success "Root disk imported"

    # Boot firmware, decided from the disk that was actually imported.
    #
    # UEFI is the default wherever the image supports it: it is what XO's own
    # Hub templates present, and it is the prerequisite for Secure Boot and a
    # vTPM should the appliance ever want either. The deploy path defaulted to
    # BIOS purely because nothing here ever set the parameter — unset reads as
    # BIOS — while the template builder had been probing the disk since it was
    # written. This is the same decision, made the same way, so a VM deployed
    # here and a VM cloned from a template built here come out alike.
    #
    # Probed rather than assumed for the reason given at tpl_disk_supports_uefi:
    # UEFI-bootability belongs to the image, not the distribution, and UEFI
    # firmware with no bootloader to load does not fall back to BIOS — it fails
    # to boot. XO_DEPLOY_IMAGE_URL can point this at any raw image, so a
    # hardcoded uefi would strand anyone aiming it at a BIOS-only one.
    #
    # Ordering is load-bearing twice over: after the import, because an empty
    # VDI has no partition table to read, and before vm-start, because firmware
    # cannot change under a running domain.
    if tpl_disk_supports_uefi "$DEPLOY_ROOT_VDI"; then
        dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} HVM-boot-params:firmware=uefi" >/dev/null 2>&1 || true
        log_success "Boot firmware: UEFI (the image carries an EFI system partition)"
    else
        dom0_xe "vm-param-set uuid=${DEPLOY_VM_UUID} HVM-boot-params:firmware=bios" >/dev/null 2>&1 || true
        log_info "Boot firmware: BIOS (the image has no EFI system partition)"
    fi

    # Config drive. 16 MiB is comfortably above the ~400 KB ISO and above the
    # allocation granularity of every SR type.
    log_info "Attaching the cloud-init config drive..."
    DEPLOY_CIDATA_VDI=$(dom0_xe "vdi-create sr-uuid=${DEPLOY_SR_UUID} name-label='${DEPLOY_VM_NAME}-cidata' virtual-size=16MiB type=user")
    if ! deploy_import_vdi_from_file "$DEPLOY_CIDATA_VDI" "$DEPLOY_CIDATA_ISO"; then
        log_error "Failed to import the cloud-init config drive."
        exit 1
    fi
    DEPLOY_CIDATA_VBD=$(dom0_xe "vbd-create vm-uuid=${DEPLOY_VM_UUID} vdi-uuid=${DEPLOY_CIDATA_VDI} device=1 type=Disk mode=RO")

    # The guest tools ISO, for cloud-init to install the guest agent from.
    #
    # Without the agent XO shows the appliance with no IP address, no memory or
    # disk figures, and no clean shutdown -- the VM runs perfectly but the
    # management interface it is itself hosting cannot see into it.
    #
    # From the ISO rather than apt for the same reason the template builder
    # does it: Debian 13 ships no xe-guest-utilities package, and the deploy
    # image defaults to Debian 13.
    #
    # A warning rather than fatal, which is where this parts company with the
    # template builder. A template with no agent is a defect stamped into every
    # VM ever cloned from it, so that build stops; here the appliance still
    # installs and serves XO, and the operator can add the agent afterwards.
    # Aborting a deploy this late -- after the image download -- would cost far
    # more than the missing telemetry does.
    local deploy_tools_vdi
    deploy_tools_vdi=$(tpl_find_tools_iso)
    if [[ -z "$deploy_tools_vdi" ]]; then
        log_warning "${TPL_TOOLS_ISO_NAME} was not found on this pool; skipping the guest agent."
        log_warning "  It normally lives in the 'XCP-ng Tools' storage repository."
        log_warning "  The VM will work, but XO will not report its IP or memory usage."
        DEPLOY_TOOLS_ATTACHED="false"
    elif tpl_attach_tools_iso "$DEPLOY_VM_UUID" "$deploy_tools_vdi"; then
        DEPLOY_TOOLS_ATTACHED="true"
        log_success "Guest tools ISO attached"
    else
        log_warning "Could not attach ${TPL_TOOLS_ISO_NAME}; skipping the guest agent."
        log_warning "  The VM will work, but XO will not report its IP or memory usage."
        DEPLOY_TOOLS_ATTACHED="false"
    fi

    # Network interface.
    dom0_xe "vif-create vm-uuid=${DEPLOY_VM_UUID} network-uuid=${DEPLOY_NETWORK_UUID} device=0" >/dev/null

    log_info "Starting the VM..."
    dom0_xe "vm-start uuid=${DEPLOY_VM_UUID}" >/dev/null
    # From here on the guest may be reading the config drive, so an aborted run
    # warns about it rather than destroying it (see deploy_cleanup_config_drive).
    DEPLOY_VM_STARTED="true"
    log_success "VM started"
}

# Wait until the guest finishes cloud-init and accepts our key over SSH.
deploy_wait_for_guest() {
    # Trust on first use, then pin. The guest's host key is generated on its
    # first boot, so there is nothing to verify against beforehand — but
    # accepting a *different* key on every subsequent connection would let
    # anything sitting on that address swap itself in partway through, after
    # the wait loop and before xo-config.cfg is uploaded. Recording the first
    # key in a run-scoped known_hosts file closes that window; the remaining
    # exposure is an attacker already at the address when we first connect,
    # which shows up as an IP conflict the operator can see.
    local known_hosts="${DEPLOY_WORKDIR}/guest_known_hosts"
    : >"$known_hosts"
    chmod 600 "$known_hosts"

    local ssh_opts=(
        -i "$DEPLOY_SSH_KEY"
        -o IdentitiesOnly=yes
        -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$known_hosts"
        -o LogLevel=ERROR
        -o ConnectTimeout=5
    )

    echo ""
    log_info "Waiting for the VM to boot and finish cloud-init..."
    log_info "(first boot installs packages and clones this repo; allow a few minutes)"

    local waited=0
    local limit=600
    while ((waited < limit)); do
        if ssh "${ssh_opts[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" true 2>/dev/null; then
            log_success "SSH is up on ${DEPLOY_IP}"
            break
        fi
        sleep 10
        waited=$((waited + 10))
        if ((waited % 60 == 0)); then
            log_info "  still waiting... (${waited}s)"
        fi
    done

    if ((waited >= limit)); then
        log_error "The VM did not become reachable at ${DEPLOY_IP} within ${limit}s."
        log_error "Check its console in XO Lite or XCP-ng Center and verify the network settings."
        exit 1
    fi

    # cloud-init may still be installing packages and cloning the repo.
    log_info "Waiting for cloud-init to finish..."
    if ! ssh "${ssh_opts[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "sudo cloud-init status --wait >/dev/null 2>&1"; then
        log_warning "cloud-init reported a non-zero status; continuing anyway."
        log_warning "If the install fails, check /var/log/cloud-init-output.log in the VM."
    fi

    if ! ssh "${ssh_opts[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "test -x ${DEPLOY_REPO_DIR}/install-xen-orchestra.sh"; then
        log_error "The repository was not cloned into the VM as expected."
        log_error "Check /var/log/cloud-init-output.log in the VM for the reason."
        exit 1
    fi

    DEPLOY_SSH_OPTS=("${ssh_opts[@]}")
    log_success "Guest is ready"
}

# How the operator reaches the VM once this run is over.
#
# Never the deployment key: by the time any of these messages are read it has
# either been revoked or gone with DEPLOY_WORKDIR on the EXIT trap. What is
# left is whatever the operator brought -- their own key, a password login if
# they enabled one, or the console.
deploy_access_hint() {
    if [[ -n "${DEPLOY_USER_PUBKEY:-}" ]]; then
        echo "  ssh ${DEPLOY_ADMIN_USER}@${DEPLOY_IP}   (using the key you supplied)"
    elif [[ "${DEPLOY_ADMIN_SSH_PWAUTH:-false}" == "true" ]]; then
        echo "  ssh ${DEPLOY_ADMIN_USER}@${DEPLOY_IP}   (password login, as you enabled)"
    else
        echo "  the VM's console in XO Lite or XCP-ng Center, as ${DEPLOY_ADMIN_USER}"
    fi
}

# Copy the generated config into the VM and run the installer over SSH.
deploy_install_xo_in_vm() {
    echo ""
    echo "=============================================="
    echo "  Installing Xen Orchestra in the VM"
    echo "=============================================="
    echo ""

    scp "${DEPLOY_SSH_OPTS[@]}" "$DEPLOY_XO_CONFIG" \
        "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}:${DEPLOY_REPO_DIR}/xo-config.cfg" >/dev/null

    log_info "Running the installer in the VM — output follows."
    echo ""

    # -t gives the remote script a TTY so its progress output renders normally.
    # XO_NO_SELF_UPDATE stops the remote copy from re-execing mid-install; the
    # clone is already at the tip of whatever branch it was cloned from.
    if ! ssh -t "${DEPLOY_SSH_OPTS[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "cd ${DEPLOY_REPO_DIR} && XO_NO_SELF_UPDATE=1 ./install-xen-orchestra.sh --install --non-interactive"; then
        log_error "The Xen Orchestra install failed inside the VM."
        log_error "The VM is still running. Reach it through:"
        # Not the deployment key: it lives in DEPLOY_WORKDIR, which the EXIT
        # trap deletes on the way out of this very failure.
        log_error "$(deploy_access_hint)"
        log_error "Then look at ${DEPLOY_REPO_DIR} and /var/log/cloud-init-output.log."
        exit 1
    fi
}

# Confirm XO actually answers before declaring success.
deploy_verify_xo() {
    echo ""
    log_info "Verifying that Xen Orchestra is responding..."

    local code
    code=$(ssh "${DEPLOY_SSH_OPTS[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "curl -s -k -o /dev/null -w '%{http_code}' https://127.0.0.1:${DEPLOY_HTTPS_PORT}/signin" 2>/dev/null || echo "000")

    if [[ "$code" == "200" ]]; then
        log_success "Xen Orchestra is serving its sign-in page"
        return 0
    fi

    log_warning "Xen Orchestra returned HTTP ${code} instead of 200."
    log_warning "The service may still be starting. Check it from:"
    log_warning "$(deploy_access_hint)"
    log_warning "with: sudo systemctl status xo-server"
    return 0
}

# Redact the copies of the cloud-init user-data that survive the config drive.
#
# Destroying the VDI removes the drive, but cloud-init has already cached the
# user-data it read from it inside the guest -- /var/lib/cloud/instance and
# /var/lib/cloud/instances/<id>, plus the DEBUG-level cloud-init log Debian
# ships enabled. Those copies hold the admin account's password hash, so the
# drive being gone is only half the cleanup.
#
# Both paths are best-effort: a VM that is otherwise fine should not fail the
# deploy because a log could not be rewritten, but the operator is told.
deploy_scrub_guest_cloudinit_cache() {
    # The hash is fed to the guest over stdin below; xtrace would print it.
    local -
    set +x

    [[ ${#DEPLOY_SSH_OPTS[@]} -gt 0 ]] || return 0

    log_info "Redacting the cached cloud-init user-data in the VM..."

    # A valid, empty cloud-config replaces the cached user-data rather than the
    # files being deleted: cloud-init reads them on a later boot and an empty
    # document is understood, where a missing or malformed one logs errors.
    #
    # cloud-config.txt is the *rendered* config, and it carries hashed_passwd
    # just as the raw user-data does. Current cloud-init writes it 0600 under a
    # 0700 directory, so it is not an exposure on its own -- but leaving the
    # credential in a second copy while carefully scrubbing the first is not a
    # cleanup, so it goes with the rest.
    local scrub_files='
set -e
for f in /var/lib/cloud/instance/user-data.txt \
         /var/lib/cloud/instance/user-data.txt.i \
         /var/lib/cloud/instance/cloud-config.txt \
         /var/lib/cloud/instances/*/user-data.txt \
         /var/lib/cloud/instances/*/user-data.txt.i \
         /var/lib/cloud/instances/*/cloud-config.txt; do
    [ -f "$f" ] || continue
    printf "#cloud-config\n# Redacted by install-xen-orchestra --deploy.\n" > "$f"
    chmod 0600 "$f"
    chown root:root "$f"
done
'
    if ! ssh "${DEPLOY_SSH_OPTS[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "sudo sh -c '${scrub_files}'" >/dev/null 2>&1; then
        log_warning "Could not redact the cached cloud-init user-data in the VM."
        log_warning "It holds the admin password hash. Remove it by hand with:"
        log_warning "  sudo truncate -s 0 /var/lib/cloud/instance/user-data.txt"
    fi

    # Nothing to strip from the logs when no password was set: the only other
    # thing user-data carries is the public key and the repository URL.
    [[ -n "${DEPLOY_ADMIN_PASSWORD_HASH:-}" ]] || return 0

    # The hash goes over stdin, never onto the guest's command line, where it
    # would sit in the process list for anyone running ps during the rewrite.
    # That rules out a heredoc for the program itself -- it would take the same
    # stdin -- so the program travels base64-encoded in the command instead,
    # which also spares it a round of shell quoting. cloud-init requires
    # python3, so the guest is guaranteed to have it.
    local py_prog py_b64
    py_prog='
import glob, os, sys
secret = sys.stdin.readline().strip()
if secret:
    paths = glob.glob("/var/log/cloud-init.log*")
    paths += glob.glob("/var/log/cloud-init-output.log*")
    for path in paths:
        try:
            with open(path, "r", errors="replace") as fh:
                data = fh.read()
            if secret in data:
                with open(path, "w") as fh:
                    fh.write(data.replace(secret, "<redacted>"))
                os.chmod(path, 0o600)
        except OSError:
            pass
'
    py_b64=$(printf '%s' "$py_prog" | base64 | tr -d '\n')

    if ! printf '%s\n' "$DEPLOY_ADMIN_PASSWORD_HASH" | ssh "${DEPLOY_SSH_OPTS[@]}" \
        "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "sudo python3 -c \"import base64;exec(base64.b64decode('${py_b64}'))\"" >/dev/null 2>&1; then
        log_warning "Could not scan the VM's cloud-init logs for the password hash."
        log_warning "Check /var/log/cloud-init.log in the VM if that matters to you."
    else
        log_success "Cached cloud-init user-data redacted"
    fi
}

# Revoke the passwordless sudo the unattended install needed.
#
# cloud-init grants "ALL=(ALL) NOPASSWD:ALL" because the install runs over SSH
# with no TTY to answer a password prompt. That grant has no reason to outlive
# the install, and leaving it turns the deploy key into unauthenticated root on
# the appliance -- the finding every baseline (CIS Debian 5.3.4 among them)
# raises. So it is rewritten to the ordinary "ALL=(ALL:ALL) ALL" here.
#
# It only runs when the admin account actually has a password. Requiring one
# from an account created with lock_passwd would not harden the VM, it would
# lock the operator out of root entirely, recoverable only from the console in
# single-user mode. deploy_prompt_admin_password now insists on a password, so
# this guard should never fire on a normal deploy -- it stays because the cost
# of being wrong about that is an unrecoverable VM.
#
# The rewrite is validated before and after it lands, and rolled back if the
# resulting sudoers tree does not parse: a broken /etc/sudoers.d file is the
# same lockout by a different route.
deploy_harden_guest_sudo() {
    # Reads DEPLOY_ADMIN_PASSWORD_HASH below, which xtrace would print verbatim
    # -- including in the `[[ -z ... ]]` test. See the note above dom0_exec.
    local -
    set +x

    [[ ${#DEPLOY_SSH_OPTS[@]} -gt 0 ]] || return 0

    DEPLOY_SUDO_HARDENED="false"

    if [[ -z "${DEPLOY_ADMIN_PASSWORD_HASH:-}" ]]; then
        log_warning "Leaving passwordless sudo in place for ${DEPLOY_ADMIN_USER}."
        log_warning "The account has no password, so requiring one for sudo would lock"
        log_warning "you out of root. Set a password in the VM, then tighten it with:"
        log_warning "  sudo passwd ${DEPLOY_ADMIN_USER}"
        log_warning "  echo '${DEPLOY_ADMIN_USER} ALL=(ALL:ALL) ALL' | sudo tee /etc/sudoers.d/90-cloud-init-users"
        return 0
    fi

    log_info "Revoking the passwordless sudo used for the install..."

    # DEPLOY_ADMIN_USER is validated against ^[a-z_][a-z0-9_-]*$ when it is
    # read, so it is safe to interpolate into the remote script.
    local harden='
set -e
f=/etc/sudoers.d/90-cloud-init-users
b=$(mktemp) || exit 1
t=$(mktemp) || exit 1
if [ -f "$f" ]; then cp -a "$f" "$b"; fi
{
    echo "# Rewritten by install-xen-orchestra --deploy once the install finished."
    echo "# cloud-init granted NOPASSWD for the unattended install; that is over."
    echo "'"${DEPLOY_ADMIN_USER}"' ALL=(ALL:ALL) ALL"
} > "$t"
chmod 0440 "$t"
visudo -cf "$t" >/dev/null 2>&1 || { rm -f "$b" "$t"; exit 2; }
install -o root -g root -m 0440 "$t" "$f"
if ! visudo -c >/dev/null 2>&1; then
    # Remove before restoring: the file we just wrote is 0440, and cp onto a
    # read-only destination fails. Unlinking it only needs write permission on
    # /etc/sudoers.d, which we have. cp -a puts back the original mode and owner.
    rm -f "$f"
    if [ -s "$b" ]; then cp -a "$b" "$f" || true; fi
    rm -f "$b" "$t"
    exit 3
fi
rm -f "$b" "$t"
'
    if ssh "${DEPLOY_SSH_OPTS[@]}" "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "sudo sh -c '${harden}'" >/dev/null 2>&1; then
        DEPLOY_SUDO_HARDENED="true"
        log_success "sudo now requires ${DEPLOY_ADMIN_USER}'s password (ALL=(ALL:ALL) ALL)"
    else
        log_warning "Could not tighten sudo in the VM; the passwordless rule is still there."
        log_warning "The VM is otherwise fine. Change it by hand with:"
        log_warning "  sudo visudo -f /etc/sudoers.d/90-cloud-init-users"
        log_warning "  # replace the NOPASSWD line with:"
        log_warning "  ${DEPLOY_ADMIN_USER} ALL=(ALL:ALL) ALL"
    fi
}

# Detach and destroy the cloud-init config drive once the guest no longer
# needs it.
#
# It has done its job by this point: cloud-init has run and cached its result
# in /var/lib/cloud, and netplan's config is written to the root disk, so the
# static address survives without it. Leaving it attached would leave the
# admin account's password hash sitting on a 16 MiB disk that anyone able to
# attach a VDI could read and crack offline, and would re-seed cloud-init on
# any clone of this VM — giving the clone the same static IP as the original.
#
# Best-effort: the install has already succeeded, so a hot-unplug that the
# guest refuses is a warning with the manual commands, never a failed deploy.
deploy_remove_config_drive() {
    [[ -n "${DEPLOY_CIDATA_VDI:-}" ]] || return 0

    log_info "Removing the cloud-init config drive from the VM..."

    if [[ -n "${DEPLOY_CIDATA_VBD:-}" ]]; then
        if ! dom0_xe "vbd-unplug uuid=${DEPLOY_CIDATA_VBD}" >/dev/null 2>&1; then
            log_warning "The guest did not release the config drive; leaving it attached."
            log_warning "Remove it later (it holds your admin password hash) with:"
            log_warning "  xe vbd-unplug uuid=${DEPLOY_CIDATA_VBD}"
            log_warning "  xe vbd-destroy uuid=${DEPLOY_CIDATA_VBD}"
            log_warning "  xe vdi-destroy uuid=${DEPLOY_CIDATA_VDI}"
            # The operator has the commands; don't have the EXIT trap repeat
            # them a second time on the way out.
            DEPLOY_CIDATA_VDI=""
            DEPLOY_CIDATA_VBD=""
            return 0
        fi
        dom0_xe "vbd-destroy uuid=${DEPLOY_CIDATA_VBD}" >/dev/null 2>&1 || true
    fi

    if dom0_xe "vdi-destroy uuid=${DEPLOY_CIDATA_VDI}" >/dev/null 2>&1; then
        log_success "Config drive detached and destroyed"
    else
        log_warning "Could not destroy the config drive VDI ${DEPLOY_CIDATA_VDI}."
        log_warning "Remove it by hand with: xe vdi-destroy uuid=${DEPLOY_CIDATA_VDI}"
    fi
    DEPLOY_CIDATA_VDI=""
    DEPLOY_CIDATA_VBD=""
}

# Eject the guest tools ISO once the agent is installed.
#
# The agent is installed to the root disk on the first boot, so the disc is
# only needed for that boot. Leaving it in place would leave every clone of
# this appliance booting with a tools disc mounted, and would pin the pool's
# shared guest-tools VDI as in-use by a VM that has finished with it.
#
# The VDI is ejected, never destroyed: it belongs to the pool's tools SR and is
# shared by every VM that installs the agent. Destroying it would break guest
# tools installs pool-wide.
#
# Best-effort throughout -- the install has already succeeded by this point, so
# a drive the guest will not release is a warning, not a failed deploy.
deploy_eject_tools_iso() {
    [[ "${DEPLOY_TOOLS_ATTACHED:-false}" == "true" ]] || return 0

    local cd_vbd
    cd_vbd=$(dom0_xe "vbd-list vm-uuid=${DEPLOY_VM_UUID} type=CD params=uuid --minimal" 2>/dev/null | tr -d '\r' | cut -d',' -f1)
    [[ -n "$cd_vbd" ]] || return 0

    if dom0_xe "vbd-eject uuid=${cd_vbd}" >/dev/null 2>&1; then
        log_success "Guest tools ISO ejected"
    else
        log_warning "Could not eject the guest tools ISO; it is still attached to the VM."
        log_warning "Eject it later with: xe vbd-eject uuid=${cd_vbd}"
    fi
    DEPLOY_TOOLS_ATTACHED="false"
}

# The program deploy_revoke_deploy_key runs on the guest, kept in its own
# function so the tests can exercise it directly -- it edits authorized_keys,
# and a bug here locks the operator out of a VM they just paid to build.
#
# The key to remove arrives as the first positional argument. stdin carries
# this script itself -- it is piped into `sh -s` rather than embedded in a
# quoted `sh -c` string, because the comments below contain apostrophes and
# those closed the single-quoting early, sending the guest a truncated program
# that could not parse and left the key in place.
#
# An empty pattern aborts instead of matching every line, which is the
# difference between revoking one key and wiping the file.
deploy_revoke_script() {
    cat <<'REVOKE_EOF'
p=$1
[ -n "$p" ] || exit 1
f="$HOME/.ssh/authorized_keys"
[ -f "$f" ] || exit 0
t=$(mktemp) || exit 1
grep -vxF "$p" "$f" > "$t" 2>/dev/null
rc=$?
# grep's three outcomes are not interchangeable here:
#   0  lines were kept  -> write them back
#   1  nothing was kept  -> the deploy key was the only line; an empty file is
#      the correct result, so this is success, not failure
#  >1  grep itself failed (no space for $t, unreadable $f) -> $t is empty or
#      truncated and writing it back would erase the operator's own key. Bail
#      out and leave authorized_keys exactly as it was; the caller's
#      verification step then reports the key as still live, which is true.
if [ "$rc" -gt 1 ]; then
    rm -f "$t"
    exit 1
fi
cat "$t" > "$f"
rm -f "$t"
chmod 600 "$f"
REVOKE_EOF
}

# Take the deployment key back out of the VM.
#
# This is the last remote step of a deploy, and it is what makes the generated
# keypair a deployment credential rather than a login. Until now the key was
# needed: it is how the installer, the config upload, the cache scrub and the
# sudo rewrite all reached the guest. Once those are done it has no further
# purpose, and leaving it would mean an unencrypted, passphraseless private key
# granting root-equivalent access -- which is precisely the finding this
# replaces. The private half never leaves DEPLOY_WORKDIR and goes with it when
# the EXIT trap fires; this removes the public half from the guest so that even
# a copy that leaked in the meantime opens nothing.
#
# Only our own line is removed, matched in full and literally, so a key the
# operator asked for stays exactly where cloud-init put it.
deploy_revoke_deploy_key() {
    [[ ${#DEPLOY_SSH_OPTS[@]} -gt 0 ]] || return 0
    [[ -n "${DEPLOY_PUBKEY:-}" ]] || return 0

    log_info "Removing the temporary deployment key from the VM..."

    # The script goes to the remote `sh` on stdin, not inside a quoted -c
    # argument. Wrapping it in single quotes was silently broken: the body
    # carries apostrophes in its comments, and the first one closed the quoting
    # early, so the guest received a truncated program, failed to parse it, and
    # left the key in place. Feeding it on stdin means nothing in the script is
    # re-parsed by the local shell or the login shell on the far side.
    #
    # That frees stdin, so the key to match now arrives as a positional
    # argument instead. It is base64 plus a comment, quoted here and read back
    # with "$1" on the guest, so it is not word-split or globbed either.
    # ssh hands its command to a login shell on the guest, so the key has to
    # survive one round of shell parsing there. Each embedded ' is closed,
    # escaped and reopened ('\''), which is the only form safe inside single
    # quotes. An OpenSSH public key never contains one, but the escaping costs
    # nothing and the alternative is a quoting bug that silently skips the
    # revocation -- which is exactly the failure this function just had.
    local quoted_pubkey
    quoted_pubkey=$(printf "%s" "$DEPLOY_PUBKEY" | sed "s/'/'\\\\''/g")

    if ! ssh "${DEPLOY_SSH_OPTS[@]}" \
        "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" \
        "sh -s -- '${quoted_pubkey}'" < <(deploy_revoke_script) >/dev/null 2>&1; then
        log_warning "Could not remove the deployment key from the VM."
        log_warning "It is still in ~${DEPLOY_ADMIN_USER}/.ssh/authorized_keys, commented"
        log_warning "'install-xen-orchestra deploy (temporary)'. Delete that line by hand."
        return 0
    fi

    # Verify rather than assume: a revocation that silently did nothing is
    # worse than no revocation, because the summary would report it as done.
    # BatchMode stops ssh falling back to a password prompt and hanging here.
    if ssh -o BatchMode=yes "${DEPLOY_SSH_OPTS[@]}" \
        "${DEPLOY_ADMIN_USER}@${DEPLOY_IP}" true >/dev/null 2>&1; then
        log_warning "The deployment key still opens a session on the VM."
        log_warning "Check ~${DEPLOY_ADMIN_USER}/.ssh/authorized_keys and remove the line"
        log_warning "commented 'install-xen-orchestra deploy (temporary)'."
        return 0
    fi

    DEPLOY_KEY_REVOKED="true"
    DEPLOY_SSH_OPTS=()
    log_success "Deployment key revoked; it no longer opens the VM"
}

deploy_print_summary() {
    local url_host="$DEPLOY_IP"
    local url="https://${url_host}"
    [[ "$DEPLOY_HTTPS_PORT" != "443" ]] && url="https://${url_host}:${DEPLOY_HTTPS_PORT}"

    echo ""
    echo "=============================================="
    log_success "Xen Orchestra deployed"
    echo "=============================================="
    echo ""
    echo "  Web UI:      ${url}"
    echo "  Login:       admin@admin.net / admin  (default — change it, see below)"
    echo ""
    echo "  VM name:     ${DEPLOY_VM_NAME}"
    echo "  VM UUID:     ${DEPLOY_VM_UUID}"
    echo "  Address:     ${DEPLOY_IP}/${DEPLOY_PREFIX}"
    echo ""
    if [[ -n "${DEPLOY_USER_PUBKEY:-}" ]]; then
        echo "  SSH:         ssh ${DEPLOY_ADMIN_USER}@${DEPLOY_IP}"
        echo "               (your key: $(deploy_pubkey_label "$DEPLOY_USER_PUBKEY"))"
    elif [[ "$DEPLOY_ADMIN_SSH_PWAUTH" == "true" ]]; then
        echo "  SSH:         ssh ${DEPLOY_ADMIN_USER}@${DEPLOY_IP}  (password login)"
    else
        echo "  SSH:         none — no key was installed and password logins are off"
    fi
    if [[ "$DEPLOY_ADMIN_SSH_PWAUTH" == "true" ]]; then
        echo "  Console/SSH: user ${DEPLOY_ADMIN_USER} with the password you chose"
    else
        echo "  Console:     user ${DEPLOY_ADMIN_USER} with the password you chose"
    fi
    if [[ "$DEPLOY_KEY_REVOKED" == "true" ]]; then
        echo "  Deploy key:  revoked — the temporary install key no longer opens the VM"
    else
        echo "  Deploy key:  NOT revoked — see the warning below"
    fi
    if [[ "$DEPLOY_SUDO_HARDENED" == "true" ]]; then
        echo "  sudo:        asks for ${DEPLOY_ADMIN_USER}'s password (ALL=(ALL:ALL) ALL)"
    else
        echo "  sudo:        passwordless for ${DEPLOY_ADMIN_USER} — see the warning below"
    fi
    echo ""
    echo "  This repo lives at ${DEPLOY_REPO_DIR} inside the VM."
    echo "  To update Xen Orchestra later, run there:"
    echo ""
    echo "    cd ${DEPLOY_REPO_DIR} && ./install-xen-orchestra.sh --update"
    echo ""
    echo "=============================================="
    echo "  Before you put this VM to use"
    echo "=============================================="
    echo ""
    log_warning "1. HIGHLY RECOMMENDED: change the Xen Orchestra web login."
    echo "     admin@admin.net / admin are Xen Orchestra's published defaults, so"
    echo "     anyone who can reach ${url} is an administrator until you"
    echo "     change them — and this appliance holds your pool's root credentials."
    echo "     Sign in, open Settings -> Users (or the account menu -> Profile),"
    echo "     set a strong unique password, and enable OTP while you are there."
    echo ""
    local n=2
    if [[ "$DEPLOY_KEY_REVOKED" != "true" ]]; then
        # Boxed, unlike its neighbours. Every other item here is something to
        # tighten at leisure; this one is a live passphraseless credential that
        # opens a root-capable session on an appliance holding the pool's root
        # password, and it is the only item the operator must act on before the
        # VM is safe to leave. It was being missed in the run of warnings.
        echo -e "${RED}  ┌────────────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${RED}  │  ${YELLOW}!!  ACTION REQUIRED — DEPLOYMENT KEY STILL LIVE  !!${RED}                │${NC}"
        echo -e "${RED}  └────────────────────────────────────────────────────────────────────┘${NC}"
        log_warning "${n}. The temporary deployment key was NOT removed from the VM."
        echo "     It is an unencrypted key with no passphrase and it still opens a"
        echo "     root-capable session. Delete its line from"
        echo "     ~${DEPLOY_ADMIN_USER}/.ssh/authorized_keys — the one commented"
        echo "     'install-xen-orchestra deploy (temporary)':"
        echo ""
        echo -e "       ${YELLOW}sed -i '/install-xen-orchestra deploy (temporary)/d' ~/.ssh/authorized_keys${NC}"
        echo ""
        echo -e "${RED}  ────────────────────────────────────────────────────────────────────${NC}"
        echo ""
        n=$((n + 1))
    fi
    if [[ -z "${DEPLOY_USER_PUBKEY:-}" && "$DEPLOY_ADMIN_SSH_PWAUTH" != "true" ]]; then
        log_warning "${n}. This VM has no SSH access at all."
        echo "     No key was installed and password logins are off, which is the most"
        echo "     locked-down outcome but also means the console is the only way in."
        echo "     To add your key later, from the console:"
        echo "       mkdir -p ~/.ssh && chmod 700 ~/.ssh"
        echo "       echo '<your public key>' >> ~/.ssh/authorized_keys"
        echo "       chmod 600 ~/.ssh/authorized_keys"
        echo ""
        n=$((n + 1))
    fi
    if [[ "$DEPLOY_SUDO_HARDENED" != "true" ]]; then
        log_warning "${n}. ${DEPLOY_ADMIN_USER} still has passwordless sudo."
        echo "     The rewrite could not be applied, so the rule cloud-init used for the"
        echo "     unattended install is still in place. Tighten it with:"
        echo "       sudo visudo -f /etc/sudoers.d/90-cloud-init-users"
        echo "       # replace the NOPASSWD line with:"
        echo "       ${DEPLOY_ADMIN_USER} ALL=(ALL:ALL) ALL"
        echo ""
        n=$((n + 1))
    fi
    echo "  The web UI uses a self-signed certificate, so the browser warning on"
    echo "  first visit is expected. Replace it with your own certificate in"
    echo "  /etc/ssl/xo inside the VM if you have one."
    echo ""
}

# Turn this checkout's origin into a URL the new VM can actually clone from.
#
# Two things make a local origin unusable in the guest:
#
#   - an SSH remote (git@host:owner/repo.git, ssh://git@host/owner/repo.git)
#     authenticates with the operator's key, which the VM does not have and is
#     not given — the clone would fail on first boot with a permission error
#     buried in the cloud-init log;
#   - an HTTPS remote carrying userinfo (https://user:token@host/...) would
#     copy that credential into the guest's user-data, where it is readable by
#     anyone on the VM and echoed into cloud-init's logs.
#
# Both are rewritten to a plain, credential-free HTTPS URL. Echoes the result;
# the caller compares it against the original to decide what to report.
deploy_guest_clone_url() {
    local url="$1" rest host path scheme

    if [[ "$url" != *"://"* && "$url" == *@*:* ]]; then
        # scp-style SSH remote: user@host:path
        host="${url#*@}"
        host="${host%%:*}"
        path="${url#*:}"
        url="https://${host}/${path}"
    elif [[ "$url" == ssh://* || "$url" == git+ssh://* || "$url" == git://* ]]; then
        rest="${url#*://}"
        rest="${rest#*@}"
        host="${rest%%/*}"
        path="${rest#*/}"
        host="${host%%:*}" # drop any port; the HTTPS one differs anyway
        url="https://${host}/${path}"
    fi

    # Strip userinfo from an http(s) URL, whether it was there all along or
    # arrived via one of the rewrites above.
    if [[ "$url" == http://* || "$url" == https://* ]]; then
        scheme="${url%%://*}"
        rest="${url#*://}"
        if [[ "${rest%%/*}" == *@* ]]; then
            rest="${rest#*@}"
        fi
        url="${scheme}://${rest}"
    fi

    printf '%s' "$url"
}

# Orchestrator for --deploy.
deploy_xo_vm() {
    echo ""
    echo "=============================================="
    echo "  Deploy Xen Orchestra to a new VM"
    echo "=============================================="
    echo ""
    echo "This creates a Debian ${XO_DEPLOY_IMAGE_VERSION} VM on a XenServer/XCP-ng pool and"
    echo "installs Xen Orchestra from source into it. Nothing is installed on"
    echo "this machine."
    echo ""
    echo "You will need:"
    echo "  - the pool master's IP and root password"
    echo "  - a free static IP on the network the VM will use"
    echo "  - a pool master with outbound internet access"
    echo ""

    if [[ "$DRY_RUN" == "true" ]]; then
        log_warning "[DRY-RUN] --deploy creates a VM on a remote host and cannot be"
        log_warning "[DRY-RUN] meaningfully simulated. No changes were made."
        return 0
    fi

    # The image URL is interpolated into a single-quoted argument in a shell on
    # the pool master, so it is checked before anything else happens — an
    # override that cannot be sent safely is a mistake to report now, not after
    # the operator has answered a dozen prompts.
    if ! is_safe_url "$XO_DEPLOY_IMAGE_URL"; then
        log_error "XO_DEPLOY_IMAGE_URL is not a usable http(s) URL:"
        log_error "  ${XO_DEPLOY_IMAGE_URL}"
        exit 1
    fi

    prompt_yes_no "Continue?" || {
        log_info "Deploy cancelled."; return 0
    }

    DEPLOY_WORKDIR=$(mktemp -d --tmpdir xo-deploy-XXXXXX)
    chmod 700 "$DEPLOY_WORKDIR"
    add_exit_cleanup deploy_cleanup

    # Deploy whatever fork this checkout came from, so the VM ends up tracking
    # the same repository the user is running.
    local origin_url upstream_url="https://github.com/acebmxer/install_xen_orchestra.git"
    origin_url=$(git -C "$SCRIPT_DIR" remote get-url origin 2>/dev/null || echo "$upstream_url")
    DEPLOY_REPO_URL=$(deploy_guest_clone_url "$origin_url")

    if [[ "$DEPLOY_REPO_URL" != http://* && "$DEPLOY_REPO_URL" != https://* ]]; then
        log_warning "This checkout's origin is not a URL the VM could clone from."
        log_warning "Falling back to ${upstream_url}"
        DEPLOY_REPO_URL="$upstream_url"
    elif [[ "$DEPLOY_REPO_URL" != "$origin_url" ]]; then
        # Deliberately prints only the rewritten URL — the original may hold a
        # token, and this line goes to the terminal and to any log capturing it.
        log_info "Origin rewritten for the guest (no key or credentials of yours"
        log_info "are copied into the VM): ${DEPLOY_REPO_URL}"
    fi

    deploy_check_local_deps
    deploy_connect_pool_master
    deploy_pick_sr
    deploy_pick_network
    deploy_prompt_vm_specs
    deploy_prompt_network_settings
    deploy_prompt_xo_settings

    # Built before the review, not after it, so the config can be inspected and
    # edited while nothing has been created on the pool yet.
    deploy_build_xo_config
    deploy_edit_xo_config

    echo ""
    echo "=============================================="
    echo "  Review"
    echo "=============================================="
    echo ""
    echo "  Pool master:  ${HOST_USERNAME}@${POOL_MASTER_IP}"
    echo "  VM name:      ${DEPLOY_VM_NAME}"
    echo "  Resources:    ${DEPLOY_VCPUS} vCPU / ${DEPLOY_RAM_GB} GB RAM / ${DEPLOY_DISK_GB} GB disk"
    echo "  Address:      ${DEPLOY_IP}/${DEPLOY_PREFIX} via ${DEPLOY_GATEWAY} (DNS ${DEPLOY_DNS})"
    local admin_auth="console password"
    if [[ "$DEPLOY_ADMIN_SSH_PWAUTH" == "true" ]]; then
        admin_auth="password (console and SSH)"
    fi
    echo "  Admin user:   ${DEPLOY_ADMIN_USER}  (${admin_auth})"
    if [[ -n "${DEPLOY_USER_PUBKEY:-}" ]]; then
        echo "  SSH key:      $(deploy_pubkey_label "$DEPLOY_USER_PUBKEY")"
    else
        echo "  SSH key:      none (the install key is destroyed when the deploy ends)"
    fi
    echo "  Repository:   ${DEPLOY_REPO_URL}"
    echo "  Clone into:   ${DEPLOY_REPO_DIR}"
    echo "  XO config:    from ${DEPLOY_CONFIG_BASE_LABEL}"
    echo ""
    prompt_yes_no "Create this VM?" || {
        log_info "Deploy cancelled."; return 0
    }

    deploy_build_config_drive
    deploy_create_vm
    deploy_wait_for_guest
    deploy_install_xo_in_vm
    deploy_verify_xo
    deploy_remove_config_drive
    deploy_eject_tools_iso
    deploy_scrub_guest_cloudinit_cache
    # Last of the steps that need passwordless sudo in the guest.
    deploy_harden_guest_sudo
    # Last step that needs the deployment key, and the one that destroys it.
    # Nothing below reaches the VM.
    deploy_revoke_deploy_key

    # Everything that could fail has now succeeded, so the EXIT trap must stop
    # treating this VM as wreckage to clear up.
    DEPLOY_SUCCEEDED="true"
    deploy_print_summary
}

# Uninstall Xen Orchestra: stop/disable the service, remove the install
# directory, systemd unit, sudoers file, SSL certs, and optionally the
# service user and Redis data.
cleanup_xo() {
    log_info "Starting Xen Orchestra uninstall..."

    check_required_commands
    check_not_root
    check_sudo
    check_systemctl
    load_config

    echo ""
    echo "=============================================="
    echo "  Xen Orchestra Uninstall"
    echo "=============================================="
    echo ""
    echo "The following will be removed:"
    echo "  - systemd service:  xo-server"
    echo "  - install dir:      ${INSTALL_DIR}"
    echo "  - data dir:         /var/lib/xo-server"
    echo "  - SSL cert dir:     ${SSL_CERT_DIR}"
    if [[ -n "${SERVICE_USER:-}" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        echo "  - sudoers file:     /etc/sudoers.d/xo-server-${SERVICE_USER}"
    fi
    echo ""

    # Removing the data dir destroys this host's half of the credential
    # encryption key. Redis itself is left alone by the uninstall, so the
    # encrypted records survive as unreadable ciphertext unless the operator
    # exported the config first. Say so before asking to proceed.
    if [[ -f /var/lib/xo-server/data/xo-encryption-key ]]; then
        log_warning "Credential encryption is in use on this host."
        log_warning "  Removing the data dir deletes this host's half of the encryption"
        log_warning "  key. Any encrypted records left in Redis become permanently"
        log_warning "  undecryptable. If you still need that data, cancel now and export"
        log_warning "  the XO config (Settings -> Config, passphrase-protected) first."
        echo ""
    fi

    if ! prompt_yes_no "Proceed with uninstall? This cannot be undone."; then
        log_info "Uninstall cancelled."
        return 0
    fi

    # 1. Stop and disable the systemd service. `systemctl cat` succeeds only
    # when the unit exists (same test setup_redis uses).
    if systemctl cat xo-server.service >/dev/null 2>&1; then
        log_info "Stopping xo-server service..."
        run_cmd sudo systemctl stop xo-server 2>/dev/null || true
        run_cmd sudo systemctl disable xo-server 2>/dev/null || true
    fi

    # 2. Remove the systemd unit file
    if [[ -f /etc/systemd/system/xo-server.service ]]; then
        log_info "Removing systemd unit file..."
        run_cmd sudo rm -f /etc/systemd/system/xo-server.service
        run_cmd sudo systemctl daemon-reload
    fi

    # 3. Remove the sudoers file
    if [[ -n "${SERVICE_USER:-}" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        local SUDOERS_FILE="/etc/sudoers.d/xo-server-${SERVICE_USER}"
        if [[ -f "$SUDOERS_FILE" ]]; then
            log_info "Removing sudoers file..."
            run_cmd sudo rm -f "$SUDOERS_FILE"
        fi
    fi

    # 3b. Remove the XenStore-access udev rule (added for non-root encryption)
    if [[ -f /etc/udev/rules.d/40-xen-xenbus-xo.rules ]]; then
        log_info "Removing XenStore access udev rule..."
        run_cmd sudo rm -f /etc/udev/rules.d/40-xen-xenbus-xo.rules
        run_cmd sudo udevadm control --reload
    fi

    # 4. Remove the install directory
    if [[ -d "$INSTALL_DIR" ]]; then
        log_info "Removing install directory: ${INSTALL_DIR}..."
        run_cmd sudo rm -rf "$INSTALL_DIR"
    fi

    # 5. Remove the data directory
    if [[ -d /var/lib/xo-server ]]; then
        log_info "Removing data directory: /var/lib/xo-server..."
        run_cmd sudo rm -rf /var/lib/xo-server
    fi

    # 6. Remove SSL certificates
    if [[ -d "$SSL_CERT_DIR" ]]; then
        log_info "Removing SSL cert directory: ${SSL_CERT_DIR}..."
        run_cmd sudo rm -rf "$SSL_CERT_DIR"
    fi

    # 7. Optionally remove the service user
    if [[ -n "${SERVICE_USER:-}" ]] && [[ "$SERVICE_USER" != "root" ]]; then
        if id "$SERVICE_USER" &>/dev/null; then
            echo ""
            if prompt_yes_no "Also delete system user '${SERVICE_USER}'?"; then
                log_info "Removing service user: ${SERVICE_USER}..."
                run_cmd sudo userdel -r "$SERVICE_USER" 2>/dev/null \
                    || run_cmd sudo userdel "$SERVICE_USER" 2>/dev/null || true
            fi
        fi
    fi

    # 8. Optionally remove Redis data
    echo ""
    if prompt_yes_no "Also purge Redis data? (WARNING: removes all Redis databases on this host)"; then
        log_info "Purging Redis data..."
        purge_redis_data /var/lib/redis /var/lib/valkey
    fi

    log_success "Xen Orchestra has been uninstalled."
    echo ""
    echo "Note: backups in ${BACKUP_DIR} were NOT removed."
    echo "      Remove them manually if no longer needed."
    echo ""
}

# Adjust the memory allocated to the xo-server Node.js process.
# When xo-server runs out of heap it logs "JavaScript heap out of memory"
# and aborts. Raising the VM RAM alone is not enough — the systemd service
# must pass --max-old-space-size to node so V8 can use the extra memory.
adjust_xo_memory() {
    local service_file="/etc/systemd/system/xo-server.service"

    log_info "Starting Xen Orchestra memory allocation adjustment..."
    echo ""

    if [[ ! -f "$service_file" ]]; then
        log_error "$service_file not found. Is Xen Orchestra installed?"
        return 1
    fi

    # Determine total system RAM in MB
    local total_ram_mb=0
    if [[ -r /proc/meminfo ]]; then
        local total_kb
        total_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null) || total_kb=0
        [[ -n "$total_kb" ]] && total_ram_mb=$((total_kb / 1024))
    fi

    # Detect the current --max-old-space-size value from the service file (if any)
    local current_limit
    current_limit=$(xo_service_heap_limit "$service_file")

    # Resolve the node binary path (needed below to query node's default heap)
    local node_path
    node_path=$(command -v node 2>/dev/null) || node_path=""
    if [[ -z "$node_path" ]]; then
        node_path="/usr/local/bin/node"
        log_warning "node not found on PATH; assuming ${node_path}"
    fi

    # When no --max-old-space-size flag is set, node picks a default heap limit
    # based on physical RAM (~50% on modern node). Query it so the user sees the
    # real value the service is running with today, not just "default".
    local node_default_mb=""
    if [[ -x "$node_path" ]]; then
        node_default_mb=$("$node_path" -e \
            'process.stdout.write(String(Math.round(require("v8").getHeapStatistics().heap_size_limit/1048576)))' \
            2>/dev/null) || node_default_mb=""
        [[ "$node_default_mb" =~ ^[0-9]+$ ]] || node_default_mb=""
    fi

    # Suggest a heap size: total RAM minus ~512MB reserved for the Debian OS.
    # Clamp to a sane floor so we never suggest a value smaller than the default.
    local suggested=2048
    if [[ "$total_ram_mb" -gt 0 ]]; then
        suggested=$((total_ram_mb - 512))
        [[ "$suggested" -lt 1024 ]] && suggested=1024
    fi

    echo "=============================================="
    echo "  Xen Orchestra Memory Allocation"
    echo "=============================================="
    echo ""
    # Build a human-readable label for the current heap limit
    local current_label
    if [[ -n "$current_limit" ]]; then
        current_label="${current_limit} MB"
    elif [[ -n "$node_default_mb" ]]; then
        current_label="~${node_default_mb} MB (node default, no --max-old-space-size set)"
    else
        current_label="node default (no --max-old-space-size set)"
    fi

    echo "  Setting                       Value"
    echo "  ----------------------------- -----------------------------------"
    if [[ "$total_ram_mb" -gt 0 ]]; then
        printf '  %-29s %s\n' "Total system RAM" "${total_ram_mb} MB"
    else
        printf '  %-29s %s\n' "Total system RAM" "could not be detected"
    fi
    printf '  %-29s %s\n' "Current xo-server heap limit" "$current_label"
    printf '  %-29s %s\n' "Recommended heap limit" "${suggested} MB"
    echo ""
    if [[ "$total_ram_mb" -le 0 ]]; then
        log_warning "Could not detect total system RAM."
    fi
    echo "If xo-server runs out of memory it stops, and its log says it ran out"
    echo "of heap memory (journalctl -u xo-server.service)."
    echo ""
    echo "Raising the VM's RAM alone does not fix that — the xo-server service"
    echo "must also tell node how much heap it may use."
    echo ""
    echo "The recommended heap leaves ~512 MB for the Debian OS itself."
    echo ""

    # If the service is already configured at the recommended heap size, no
    # change is needed. Show the info above, then let the user opt in anyway.
    if [[ -n "$current_limit" ]] && [[ "$current_limit" -eq "$suggested" ]]; then
        log_info "xo-server is already configured for the recommended ${suggested} MB heap."
        log_info "No changes are needed."
        echo ""
        if ! prompt_yes_no "Do you still want to make changes?"; then
            echo ""
            if prompt_yes_no "Reload the script?"; then
                log_info "Reloading ${SCRIPT_PATH}..."
                exec bash "$SCRIPT_PATH" "${ORIGINAL_ARGS[@]}"
            fi
            log_info "No changes made. Exiting memory allocation adjustment."
            return 0
        fi
        echo ""
    fi

    # Prompt for the desired heap size
    local heap_mb=""
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        heap_mb="$suggested"
        log_info "Non-interactive: using suggested heap size ${heap_mb} MB"
    else
        local input
        read -rp "Heap size in MB [${suggested}]: " input </dev/tty
        heap_mb="${input:-$suggested}"
    fi

    # Validate: must be a positive integer
    if ! [[ "$heap_mb" =~ ^[0-9]+$ ]] || [[ "$heap_mb" -le 0 ]]; then
        log_error "Invalid heap size: '${heap_mb}'. Must be a positive integer (MB)."
        return 1
    fi

    # Sanity warnings (non-fatal)
    if [[ "$heap_mb" -lt 1024 ]]; then
        log_warning "A heap below 1024 MB may be too small for Xen Orchestra."
    fi
    if [[ "$total_ram_mb" -gt 0 ]] && [[ "$heap_mb" -ge "$total_ram_mb" ]]; then
        log_warning "Heap size (${heap_mb} MB) meets or exceeds total RAM (${total_ram_mb} MB)."
        log_warning "Leave headroom for the OS or the VM may start swapping or be OOM-killed."
    fi

    if [[ -n "$current_limit" ]] && [[ "$current_limit" -eq "$heap_mb" ]]; then
        log_info "xo-server is already configured for a ${heap_mb} MB heap. Nothing to do."
        return 0
    fi

    echo ""
    log_info "ExecStart will be updated to:"
    echo "    ExecStart=${node_path} --max-old-space-size=${heap_mb} <xo-server>"
    echo ""
    if ! prompt_yes_no "Apply this change to ${service_file}?"; then
        log_info "Skipping memory allocation adjustment."
        return 0
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        echo "[DRY-RUN] Would back up and rewrite ExecStart in ${service_file}"
        echo "[DRY-RUN] Would run: systemctl daemon-reload && systemctl restart xo-server"
        return 0
    fi

    # Back up the service file before editing
    run_cmd sudo cp "$service_file" "${service_file}.backup-$(date +%Y%m%d-%H%M%S)"

    # Rewrite the ExecStart line. Two cases:
    #   1. Already has --max-old-space-size=N -> replace N
    #   2. No flag yet -> insert "node --max-old-space-size=N" before the script path
    if [[ -n "$current_limit" ]]; then
        run_cmd sudo sed -i -E \
            "s|(--max-old-space-size=)[0-9]+|\1${heap_mb}|" "$service_file"
    else
        # ExecStart=<node> <xo-server-path>  ->  ExecStart=<node> --max-old-space-size=N <xo-server-path>
        run_cmd sudo sed -i -E \
            "s|^(ExecStart=)([^[:space:]]+)([[:space:]]+)|\1\2 --max-old-space-size=${heap_mb}\3|" \
            "$service_file"
    fi

    # Verify the edit landed
    if ! grep -qE "^ExecStart=.*--max-old-space-size=${heap_mb}" "$service_file"; then
        log_error "Failed to update ExecStart in ${service_file}. Service file left unchanged."
        log_error "A backup was saved alongside the original — inspect it manually."
        return 1
    fi
    log_success "ExecStart updated to use a ${heap_mb} MB heap."

    # Refresh systemd and restart the service
    log_info "Reloading systemd and restarting xo-server..."
    run_cmd sudo systemctl daemon-reload
    run_cmd sudo systemctl restart xo-server

    log_success "xo-server restarted with a ${heap_mb} MB heap limit."
    echo ""
    log_info "Reminder: also ensure the VM itself has enough RAM"
    echo "         (heap ${heap_mb} MB + ~512 MB for the OS)."
    echo ""
}

# Show help
# Print the installed script's git revision so users can identify exactly which
# version they are running (useful in bug reports). Falls back gracefully when
# the script is run outside a git checkout.
show_version() {
    echo "Xen Orchestra Installation Script"
    if [[ -d "${SCRIPT_DIR}/.git" ]] && command -v git &>/dev/null; then
        # describe yields the nearest tag (e.g. v0.1.3), or v0.1.3-N-gHASH when
        # ahead of it, or the short hash if no tags are reachable.
        local version branch
        version=$(git -C "$SCRIPT_DIR" describe --tags --always --dirty 2>/dev/null) || version=""
        branch=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null) || branch=""
        echo "  Version: ${version:-unknown}"
        if [[ -n "$branch" ]]; then
            echo "  Branch:  ${branch}"
        fi
    else
        echo "  Version: unknown (not a git checkout)"
    fi
    echo "  Based on: https://docs.xen-orchestra.com/install-from-sources"
}

# A read-only health report: is XO reachable and up to date, is the service
# running, is the TLS cert about to expire, is there enough disk/swap, is the
# script/XO git state clean. Makes no changes -- every check here either
# already exists (menu_gather_info, check_cert_expiry) or reads state the
# same way those do, just printed on demand instead of only as a side effect
# of another command.
show_status() {
    echo "=============================================="
    echo "  Xen Orchestra Status"
    echo "=============================================="
    echo ""

    # Reuses the exact same commit/version gathering the interactive menu
    # header uses, so this and the menu can never disagree with each other.
    menu_gather_info

    echo "Script:"
    echo "  Commit:  ${MENU_SCRIPT_COMMIT} (branch: ${MENU_SCRIPT_BRANCH:-unknown})"
    echo "  Master:  ${MENU_SCRIPT_MASTER} (branch: ${MENU_SCRIPT_MASTER_BRANCH:-unknown})"
    echo ""

    echo "Xen Orchestra:"
    if [[ "$MENU_XO_COMMIT" == "N/A" ]]; then
        echo "  Not installed at ${INSTALL_DIR:-/opt/xen-orchestra}."
    else
        echo "  Commit:  ${MENU_XO_COMMIT} (branch: ${MENU_XO_BRANCH:-unknown})"
        if [[ -n "$MENU_XO_BEHIND" ]]; then
            echo "  Master:  ${MENU_XO_MASTER} -- ${MENU_XO_BEHIND}"
        else
            echo "  Master:  ${MENU_XO_MASTER} (up to date)"
        fi
    fi
    echo "  Node:    ${MENU_NODE_VERSION}"

    if command -v systemctl &>/dev/null; then
        if systemctl is-active --quiet xo-server 2>/dev/null; then
            echo "  Service: running"
        elif systemctl is-enabled --quiet xo-server 2>/dev/null; then
            echo "  Service: not running (enabled)"
        else
            echo "  Service: not installed"
        fi
    fi
    echo ""

    # Same cert file and threshold check_cert_expiry uses, just reported
    # unconditionally here instead of only as a warning when it's close.
    echo "TLS certificate:"
    local cert_file="${SSL_CERT_DIR:-/etc/ssl/xo}/${SSL_CERT_FILE:-xo-cert.pem}"
    if [[ ! -f "$cert_file" ]]; then
        echo "  Not generated yet (${cert_file})."
    elif ! command -v openssl &>/dev/null; then
        echo "  Present (${cert_file}), but openssl is unavailable to check its expiry."
    else
        local end_date end_epoch now_epoch days_left
        end_date=$(openssl x509 -enddate -noout -in "$cert_file" 2>/dev/null | cut -d= -f2)
        if [[ -z "$end_date" ]]; then
            echo "  Present (${cert_file}), but its expiry could not be read."
        else
            end_epoch=$(date -d "$end_date" +%s 2>/dev/null) || end_epoch=""
            if [[ -z "$end_epoch" ]]; then
                echo "  Present (${cert_file}), but its expiry date could not be parsed."
            else
                now_epoch=$(date +%s)
                days_left=$(((end_epoch - now_epoch) / 86400))
                if ((days_left < 0)); then
                    echo "  EXPIRED $((-days_left)) day(s) ago (${cert_file})."
                elif ((days_left < 30)); then
                    echo "  Expires in ${days_left} day(s) (${cert_file}) -- run --reconfigure soon."
                else
                    echo "  Valid for ${days_left} more day(s)."
                fi
            fi
        fi
    fi
    echo ""

    echo "Disk and swap:"
    local backup_dir="${BACKUP_DIR:-/opt/xo-backups}"
    # df fails outright on a path that doesn't exist yet (e.g. before the
    # first --update/--rebuild has ever run) -- fall back to its nearest
    # existing parent so a fresh install still gets a real number instead of
    # a blank "could not be read".
    local df_target="$backup_dir"
    while [[ ! -e "$df_target" && "$df_target" != "/" ]]; do
        df_target=$(dirname "$df_target")
    done
    local avail_mb
    avail_mb=$(df -BM --output=avail "$df_target" 2>/dev/null | tail -1 | tr -d ' M') || avail_mb=""
    if [[ "$avail_mb" =~ ^[0-9]+$ ]]; then
        if [[ "$df_target" == "$backup_dir" ]]; then
            echo "  Free space at ${backup_dir}: ${avail_mb}MB"
        else
            echo "  Free space at ${df_target} (${backup_dir} doesn't exist yet): ${avail_mb}MB"
        fi
    else
        echo "  Free space at ${backup_dir}: df failed to report it"
    fi
    if command -v free &>/dev/null; then
        local swap_mb
        swap_mb=$(free -m 2>/dev/null | awk '/^Swap:/ {print $2}') || swap_mb=""
        if [[ "$swap_mb" =~ ^[0-9]+$ ]]; then
            echo "  Swap: ${swap_mb}MB"
        else
            echo "  Swap: could not be read"
        fi
    else
        echo "  Swap: unknown (the 'free' command is not installed)"
    fi
    echo ""

    echo "Backups and snapshots:"
    local backup_count=0
    if [[ -d "$backup_dir" ]]; then
        backup_count=$(find "$backup_dir" -maxdepth 1 -name "xo-backup-*" -type d 2>/dev/null | wc -l)
    fi
    echo "  File backups in ${backup_dir}: ${backup_count} (keeping ${BACKUP_KEEP:-5})"
    echo "  VM snapshot pruning: keep ${SNAPSHOT_KEEP:-3}, max ${SNAPSHOT_RETENTION_DAYS:-14} day(s)"
    echo ""

    echo "Git working tree:"
    if [[ -d "${SCRIPT_DIR}/.git" ]] && command -v git &>/dev/null; then
        if [[ -n "$(git -C "$SCRIPT_DIR" status --porcelain 2>/dev/null)" ]]; then
            echo "  This script's checkout has uncommitted changes."
        else
            echo "  This script's checkout is clean."
        fi
    fi
}

show_help() {
    echo "Xen Orchestra Installation Script"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Running without options launches an interactive menu."
    echo ""
    echo "Options:"
    echo "  --install              Install Xen Orchestra directly (skip menu)"
    echo "  --update               Update existing installation"
    echo "  --restore              Restore a previous backup interactively"
    echo "  --rebuild              Fresh clone + clean build on the current branch (backup taken first)"
    echo "  --reconfigure          Regenerate config, systemd service, sudoers, and file ownership"
    echo "  --proxy                Install XO Proxy on a Xen pool master"
    echo "  --deploy               Create a Debian VM on a XenServer/XCP-ng pool and install XO into it"
    echo "  --build-templates      Build cloud-init VM templates on a XenServer/XCP-ng pool"
    echo "  --twinstor             Deploy and manage TwinStor (Vates tech preview, 2-host shared storage)"
    echo "  --twinstor-upgrade     Update TwinStor on both hosts, one at a time (skips the TwinStor menu)"
    echo "  --adjust-memory        Adjust the heap memory allocated to the xo-server process"
    echo "  --flush-tokens         Clear stale Redis auth tokens (e.g. after restoring an XO config)"
    echo "  --uninstall            Remove XO service, install dir, certs, and sudoers (guided)"
    echo "  --status               Read-only health report: version, service, TLS cert,"
    echo "                         disk/swap, backups/snapshots, git state. Makes no changes."
    echo "  --custom-plugins       Install or remove optional xo-server plugins shipped in"
    echo "                         plugins/ (NanoKVM power control, host power manager, ...)"
    echo "  --version              Show this script's version and branch, then exit"
    echo "  --help                 Show this help message"
    echo ""
    echo "Automation Flags (can be combined with any operation; --deploy and"
    echo "--build-templates, --twinstor refuse --non-interactive and stop at once under --dry-run):"
    echo "  --non-interactive      Bypass all interactive prompts; use config defaults"
    echo "  --yes                  Alias for --non-interactive"
    echo "  --backup-file NAME     With --restore: select specific backup by directory name"
    echo "  --list-backups         With --restore: list available backups (with an integrity"
    echo "                         check on each) and exit, without prompting to restore"
    echo "  --dry-run, --check     Show what would be done without making any changes"
    echo "  --log-file PATH        Append log output to PATH (plain-text by default)"
    echo "  --json-logs            Write structured JSON lines to --log-file instead of plain text"
    echo "  --allow-eol-distro     Continue on an end-of-life distribution (Debian 11), unsupported"
    echo ""
    echo "Environment Variables:"
    echo "  XO_DEBUG=1              Enable debug mode (prints all commands with 'set -x')"
    echo "  XO_NO_SELF_UPDATE=1     Skip automatic script self-update check"
    echo ""
    echo "Deploy Environment Variables (--deploy only):"
    echo "  XO_DEPLOY_IMAGE_VERSION  Debian major version for the guest (default: 13)"
    echo "  XO_DEPLOY_IMAGE_RELEASE  Debian codename for the guest (default: trixie)"
    echo "  XO_DEPLOY_IMAGE_URL      Full URL of a raw cloud image, overriding the two above"
    echo ""
    echo "Configuration:"
    echo "  Copy sample-xo-config.cfg to xo-config.cfg and edit as needed."
    echo "  If xo-config.cfg is not found, it will be created automatically."
    echo "  To switch branches, edit GIT_BRANCH in xo-config.cfg and run --update."
    echo ""
}

# ============================================================================
# TwinStor (Vates tech preview): replicated shared storage for a two-host pool
#
# Deploys and manages TwinStor from the menu and with --twinstor, following
# Vates' own pages:
#   https://cdn.vates.tech/twinstor/deploy/
#   https://docs.vates.tech/tech-preview/twinstor/
#
# Everything here runs on the pool's hosts over SSH, as root, using the same
# connection code as --deploy (pool master address, password, host key
# pinned before the password is sent). Nothing is installed on this machine.
#
# TwinStor is a Vates tech preview for lab pools. Setup erases a disk or
# partition on each host, so the install needs a typed confirmation, and the
# whole feature refuses --non-interactive.
#
# The bundle version and its SHA-256 come from TWINSTOR_VERSION and
# TWINSTOR_SHA256 (xo-config.cfg), so a new Vates build is a config change.
# The download URL is built from the version; the hash is checked on each host
# before anything is extracted, and a mismatch stops the run.
# ============================================================================

# Filled in by ts_discover_hosts: parallel arrays, one entry per pool host.
TS_HOST_UUIDS=()
TS_HOST_NAMES=()
TS_HOST_IPS=()
TS_MASTER_IDX=0
# Chosen by the deploy: "fate-shared" or "arbitrated".
TS_TOPOLOGY="fate-shared"
# Arbitrated only: the direct-link address for each host, same order as TS_HOST_IPS.
TS_DIRECT_IPS=()
# The data device chosen for each host, same order as TS_HOST_IPS.
TS_DEVICES=()
# True when the wizard has to be driven by hand because the flags needed to
# script it are not there (see ts_choose_setup_mode).
TS_ATTENDED="false"
# Results of ts_pick_host and ts_pick_device.
TS_PICK=""
TS_PICKED_DEVICE=""
# The CHAP password this run gives both hosts, kept only so it can be hidden
# from anything printed (see ts_redact).
TS_CHAP=""
# Extra tie-breaker addresses, space separated.
TS_PING_TARGETS=""

# --- Pure helpers (no I/O; unit-tested) --------------------------------------

ts_valid_version() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
ts_valid_sha256() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }
# A block device path as it can be typed: /dev/..., including /dev/disk/by-id/
# names and /dev/zvol/<pool>/<dataset>. No quotes, spaces or shell characters,
# because the value ends up in a command run on the host.
ts_valid_device() { [[ "$1" =~ ^/dev/[A-Za-z0-9._/:+-]+$ ]] && [[ "$1" != *..* ]]; }

ts_bundle_name() { printf 'twinstor-test-%s.tar.gz' "$TWINSTOR_VERSION"; }
ts_bundle_url() {
    printf 'https://github.com/vatesfr/twinstor/releases/download/v%s/%s' \
        "$TWINSTOR_VERSION" "$(ts_bundle_name)"
}

# The bundle pin must be well formed before it is used in a command on a host.
ts_check_pin() {
    if ! ts_valid_version "${TWINSTOR_VERSION:-}"; then
        log_error "TWINSTOR_VERSION must look like 0.7.4, got: ${TWINSTOR_VERSION:-}"
        return 1
    fi
    if ! ts_valid_sha256 "${TWINSTOR_SHA256:-}"; then
        log_error "TWINSTOR_SHA256 must be 64 lowercase hex characters, got: ${TWINSTOR_SHA256:-}"
        return 1
    fi
}

# dom0 memory (MiB) Vates recommends for a pool with this many VMs:
# 1 GiB + 16 MiB per VM, plus a 30% margin. Counts every VM, because after a
# failover one host has to run the VMs of both.
ts_dom0_required_mib() {
    local vms="$1"
    echo $(((1024 + 16 * vms) * 130 / 100))
}

# True when `twinstor status` output says the pair is healthy and this host is
# ready to serve. Accepts `status --plain` ("health<TAB>healthy",
# "readiness<TAB>ready") and the two human layouts Vates' pages show
# ("health: healthy", "● healthy:"). "unhealthy" matches none of them.
ts_status_ok() {
    local text="$1"
    grep -qiE '(^|[^[:alnum:]_])health:?[[:space:]]+healthy([[:space:]]|$)|●[[:space:]]*healthy' <<<"$text" || return 1
    grep -qiE '(^|[^[:alnum:]_])readiness:?[[:space:]]+ready([[:space:]]|$)' <<<"$text"
}

# Hide the CHAP password from anything printed: the one this run generated,
# and any "--chap-password X" or "CHAP password: X" in output from the hosts.
ts_redact() {
    local extra=()
    if [[ -n "${TS_CHAP:-}" ]]; then
        extra=(-e "s/${TS_CHAP}/<hidden>/g")
    fi
    sed -E \
        -e "s/(--chap-password[ =]+)['\"]?[^'\" ]+['\"]?/\1<hidden>/g" \
        -e "s/((chap[^:]*(password|secret)[^:]*:)[[:space:]]*).*/\1<hidden>/I" \
        ${extra[@]+"${extra[@]}"}
}

# A CHAP password for the pair: 16 hex characters, so nothing in it needs
# quoting and it fits the 12-16 character range iSCSI CHAP targets accept.
ts_new_chap_password() {
    local raw
    raw=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    printf '%s' "${raw:0:16}"
}

# True when `twinstor setup --help` text mentions this flag.
ts_help_has_flag() {
    local help="$1" flag="$2"
    grep -qE -- "(^|[^[:alnum:]_-])${flag}([^[:alnum:]_-]|$)" <<<"$help"
}

# The flags scripted setup needs, all documented by Vates for
# `twinstor setup --peer-ip <IP> --backing-device <dev> --yes`.
ts_setup_flags_present() {
    local help="$1" f
    for f in --peer-ip --backing-device --yes; do
        ts_help_has_flag "$help" "$f" || return 1
    done
}

# Notes printed before upgrading, from the installed version to the pinned one
# (Vates' Updates page and deploy guide). Arguments: installed, target.
ts_upgrade_notes() {
    local from="$1" to="$2"
    local fmaj="${from%%.*}" frest="${from#*.}"
    local fmin="${frest%%.*}"
    local tmin
    tmin=$(cut -d. -f2 <<<"$to")
    if [[ "$fmaj" == "0" && "$fmin" -le 6 && "$tmin" -ge 7 ]]; then
        echo "From 0.6.x to 0.7.x: upgrade the two hosts back to back, with no network work in between."
        echo "  Fate-shared freeze mode starts once both hosts run 0.7.0 or later, and it turns the pool's"
        echo "  ha-reboot-vm-on-internal-shutdown off: a protected VM shut down from inside the guest is no"
        echo "  longer restarted by HA."
    fi
    if [[ "$fmaj" == "0" && "$fmin" -eq 7 ]]; then
        local fpatch="${frest#*.}"
        if [[ "$fpatch" -le 1 ]]; then
            echo "From 0.7.0/0.7.1: upgrade the two hosts back to back; the fixes only apply once both run the new build."
        fi
        if [[ "$fpatch" -le 2 ]]; then
            echo "From 0.7.2 or older: scripts that run 'twinstor setup' with flags now need --yes."
        fi
    fi
}

# --- SSH to the pool's hosts ---------------------------------------------------

# Run a command on a pool host other than the master. dom0_exec only reaches
# the master, so this is the same call with its own control socket and the
# host's own pinned key (see ts_pin_host_key). The password is the one for the
# master: a host joins a pool with the master's root password.
ts_ssh() {
    # sshpass reads the password from the environment, which xtrace would print.
    local -
    set +x

    local ip="$1"; shift
    local rc=0
    local common=(
        -o ControlMaster=auto
        -o ControlPath="${DEPLOY_WORKDIR}/ssh-ctl-${ip}"
        -o ControlPersist=600
        -o ConnectTimeout=15
        -o UserKnownHostsFile="${DEPLOY_WORKDIR}/known_hosts_${ip}"
        -o StrictHostKeyChecking=yes
    )
    if [[ "$DEPLOY_AUTH_MODE" == "sshpass" ]]; then
        SSHPASS="$HOST_PASSWORD" sshpass -e ssh "${common[@]}" \
            "${HOST_USERNAME}@${ip}" "$@" || rc=$?
    else
        ssh "${common[@]}" "${HOST_USERNAME}@${ip}" "$@" || rc=$?
    fi
    return $rc
}

# Run a command on any pool host by address.
ts_exec() {
    local ip="$1"; shift
    if [[ "$ip" == "$POOL_MASTER_IP" ]]; then
        dom0_exec "$@"
    else
        ts_ssh "$ip" "$@"
    fi
}

# Run a script on a host: the script goes in on stdin and the arguments are
# quoted, so nothing in them is read as shell.
# Usage: ts_exec_script <ip> '<script text>' [arg ...]
ts_exec_script() {
    local ip="$1" script="$2"; shift 2
    local qargs="" a
    for a in "$@"; do
        qargs+=" $(printf '%q' "$a")"
    done
    printf '%s\n' "$script" | ts_exec "$ip" "bash -s --${qargs}"
}

# Like ts_exec but with a terminal, for the wizard. Foreground only.
ts_exec_tty() {
    local -
    set +x

    local ip="$1"; shift
    local rc=0
    local common=(-tt -o ConnectTimeout=15)
    if [[ "$ip" == "$POOL_MASTER_IP" ]]; then
        pool_master_hostkey_opts
        common+=("${POOL_HOSTKEY_OPTS[@]}")
    else
        common+=(-o UserKnownHostsFile="${DEPLOY_WORKDIR}/known_hosts_${ip}" -o StrictHostKeyChecking=yes)
    fi
    if [[ "$DEPLOY_AUTH_MODE" == "sshpass" ]]; then
        SSHPASS="$HOST_PASSWORD" sshpass -e ssh "${common[@]}" "${HOST_USERNAME}@${ip}" "$@" || rc=$?
    else
        ssh "${common[@]}" "${HOST_USERNAME}@${ip}" "$@" || rc=$?
    fi
    return $rc
}

# Show a pool member's SSH host key and pin it for this run. The master's key
# is checked by deploy_verify_host_key; the other host has the same need,
# because the same password goes to it.
ts_pin_host_key() {
    local ip="$1"
    local scan="${DEPLOY_WORKDIR}/hostkey_${ip}"
    local pinned="${DEPLOY_WORKDIR}/known_hosts_${ip}"
    local one="${DEPLOY_WORKDIR}/hostkey_line_${ip}"

    if ! ssh-keyscan -T 10 "$ip" >"$scan" 2>/dev/null || [[ ! -s "$scan" ]]; then
        log_error "Could not read the SSH host key of ${ip}. Check that it is reachable on port 22."
        return 1
    fi
    local fp_line fp
    fp_line=$(ssh-keygen -lf "$scan" 2>/dev/null | grep -i 'ED25519' | head -1) || true
    [[ -n "$fp_line" ]] || fp_line=$(ssh-keygen -lf "$scan" 2>/dev/null | head -1)
    fp=$(awk '{print $2}' <<<"$fp_line")
    if [[ -z "$fp" ]]; then
        log_error "Could not fingerprint the host key of ${ip}."
        return 1
    fi

    echo ""
    log_warning "First connection to ${ip}: its SSH host key is not known yet."
    echo ""
    echo "  ${fp_line}"
    echo ""
    echo "  The host password is sent to this address. To check, run on that host:"
    echo "    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    echo ""
    if ! prompt_yes_no "Does that fingerprint match?"; then
        log_error "Host key not confirmed. Nothing has been sent to ${ip}."
        return 1
    fi

    : >"$pinned" && chmod 600 "$pinned"
    local line lfp
    while IFS= read -r line; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        printf '%s\n' "$line" >"$one"
        lfp=$(ssh-keygen -lf "$one" 2>/dev/null | awk '{print $2}')
        [[ "$lfp" == "$fp" ]] && printf '%s\n' "$line" >>"$pinned"
    done <"$scan"
    rm -f "$one"
    if [[ ! -s "$pinned" ]]; then
        log_error "Could not pin the checked host key of ${ip}."
        return 1
    fi
}

# --- Session -----------------------------------------------------------------

ts_cleanup() {
    deploy_xapi_logout
    local ctl
    for ctl in "${DEPLOY_WORKDIR:-/nonexistent}"/ssh-ctl-*; do
        [[ -S "$ctl" ]] || continue
        ssh -o ControlPath="$ctl" -O exit "${HOST_USERNAME:-root}@${ctl##*/ssh-ctl-}" 2>/dev/null || true
    done
    if [[ -n "${DEPLOY_SSH_CTL:-}" && -S "${DEPLOY_SSH_CTL}" ]]; then
        ssh -o ControlPath="$DEPLOY_SSH_CTL" -O exit \
            "${HOST_USERNAME:-root}@${POOL_MASTER_IP:-}" 2>/dev/null || true
    fi
    if [[ -n "${DEPLOY_WORKDIR:-}" && -d "$DEPLOY_WORKDIR" ]]; then
        rm -rf "$DEPLOY_WORKDIR"
    fi
}

# Read the pool's hosts: uuid, name and management address, and which is master.
# Pins and tests the SSH key of every host that is not the master.
ts_discover_hosts() {
    local raw master_uuid line
    raw=$(dom0_exec 'for u in $(xe host-list params=uuid --minimal | tr "," " "); do
            n=$(xe host-param-get uuid=$u param-name=name-label 2>/dev/null)
            a=$(xe host-param-get uuid=$u param-name=address 2>/dev/null)
            echo "$u|$n|$a"
        done' | tr -d '\r')
    master_uuid=$(dom0_xe "pool-list params=master --minimal")

    TS_HOST_UUIDS=()
    TS_HOST_NAMES=()
    TS_HOST_IPS=()
    TS_MASTER_IDX=0
    local u n a i=0
    while IFS='|' read -r u n a; do
        [[ -n "$u" ]] || continue
        TS_HOST_UUIDS+=("$u")
        TS_HOST_NAMES+=("$n")
        TS_HOST_IPS+=("$a")
        [[ "$u" == "$master_uuid" ]] && TS_MASTER_IDX=$i
        i=$((i + 1))
    done <<<"$raw"

    if [[ ${#TS_HOST_UUIDS[@]} -eq 0 ]]; then
        log_error "Could not read the pool's hosts."
        return 1
    fi
    # Reach the master by the address that was typed, whatever the pool calls it.
    TS_HOST_IPS[TS_MASTER_IDX]="$POOL_MASTER_IP"

    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        [[ $i -eq $TS_MASTER_IDX ]] && continue
        if [[ ! -s "${DEPLOY_WORKDIR}/known_hosts_${TS_HOST_IPS[$i]}" ]]; then
            ts_pin_host_key "${TS_HOST_IPS[$i]}" || return 1
        fi
        if ! ts_ssh "${TS_HOST_IPS[$i]}" true; then
            log_error "Could not connect to ${TS_HOST_NAMES[$i]} (${TS_HOST_IPS[$i]}) with the pool master's password."
            return 1
        fi
    done
}

# What must hold before TwinStor asks anything: a terminal, a usable bundle pin,
# and not --dry-run. Returns 1 under --dry-run (nothing to simulate); exits on
# the others.
ts_precheck() {
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        log_error "TwinStor operations cannot be combined with --non-interactive."
        log_error "They erase disks and need answers that only exist at the prompts."
        exit 1
    fi
    ts_check_pin || exit 1

    echo ""
    echo "=============================================="
    echo "  TwinStor (Vates tech preview)"
    echo "=============================================="
    echo ""
    echo "  TwinStor is a pre-release build for LAB pools. Vates says not to run it"
    echo "  in production, and to keep backing up your VMs."
    echo ""

    if [[ "$DRY_RUN" == "true" ]]; then
        log_warning "[DRY-RUN] TwinStor operations run on remote hosts and cannot be"
        log_warning "[DRY-RUN] meaningfully simulated. No changes were made."
        return 1
    fi
}

# Common start of every TwinStor operation: the checks above, then connect to
# the pool and list its hosts.
ts_session_start() {
    ts_precheck || return 1
    ts_connect_pool
}

# The connection half of ts_session_start, shared with the XOSTOR sub-menu,
# which has its own banner and checks: SSH tools, a work directory, the pool
# master (host key checked before the password is sent), then the host list.
ts_connect_pool() {
    local missing=() cmd
    for cmd in ssh ssh-keygen ssh-keyscan; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required commands: ${missing[*]}"
        log_error "Install your distribution's openssh-client package and retry."
        exit 1
    fi

    DEPLOY_WORKDIR=$(mktemp -d --tmpdir xo-twinstor-XXXXXX)
    chmod 700 "$DEPLOY_WORKDIR"
    DEPLOY_POOL_KNOWN_HOSTS=""
    add_exit_cleanup ts_cleanup

    deploy_connect_pool_master
    ts_discover_hosts || exit 1
}

# Prompt for a typed word. Anything else cancels. Used before every step that
# erases a disk or removes TwinStor.
ts_typed_confirm() {
    local prompt="$1" expected="$2" reply
    echo -n "${prompt} "
    read -t 300 -r reply </dev/tty || {
        log_error "Input timeout"; exit 1
    }
    [[ "$reply" == "$expected" ]]
}

# Print "name (address)" for a host index.
ts_host_label() { echo "${TS_HOST_NAMES[$1]} (${TS_HOST_IPS[$1]})"; }

# Run a command on every host and show each one's output under its name.
ts_each_host() {
    local cmd="$1" i
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        echo ""
        echo "---- $(ts_host_label "$i") ----"
        ts_exec "${TS_HOST_IPS[$i]}" "$cmd" 2>&1 | tr -d '\r' | ts_redact || true
    done
}

# Pick one host. Sets TS_PICK to its index. One host needs no question.
ts_pick_host() {
    local prompt="$1" i opts=()
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        opts+=("${i}|$(ts_host_label "$i")")
    done
    deploy_choose "$prompt" "${opts[@]}"
    TS_PICK="$DEPLOY_CHOICE"
}

# Every host must have the twinstor command before a management step runs.
ts_require_installed() {
    local i
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        if ! ts_exec "${TS_HOST_IPS[$i]}" "command -v twinstor" >/dev/null 2>&1; then
            log_error "TwinStor is not installed on $(ts_host_label "$i")."
            log_error "Use Deploy first."
            return 1
        fi
    done
}

# Poll `twinstor status` on a host until it reports healthy and ready.
# Arguments: ip, timeout in seconds. Returns 1 on timeout.
ts_wait_healthy() {
    local ip="$1" limit="${2:-1200}" waited=0 out
    while ((waited < limit)); do
        out=$(ts_exec "$ip" "twinstor status --plain" 2>&1 | tr -d '\r') || true
        if ts_status_ok "$out"; then
            return 0
        fi
        sleep 15
        waited=$((waited + 15))
    done
    return 1
}

# --- Preflight (read only) ---------------------------------------------------

# Install-time facts about a host, one "key=value" per line.
ts_host_facts_script() {
    cat <<'TS_FACTS_EOF'
echo "mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
echo "twinstor=$(twinstor --version 2>/dev/null | head -1)"
echo "release=$(rpm -q xcp-ng-release 2>/dev/null | head -1)"
echo "xapi=$(rpm -q xapi-core 2>/dev/null | head -1)"
echo "xen=$(rpm -q xen-hypervisor 2>/dev/null | head -1)"
TS_FACTS_EOF
}

# Print a fact from ts_host_facts_script output.
ts_fact() {
    local facts="$1" key="$2"
    sed -n "s/^${key}=//p" <<<"$facts" | head -1
}

# Shell function, for a host: print the most stable /dev/disk/by-id name for a
# device, or the device itself when there is none. Vates asks for the by-id path
# because /dev/sdX can name a different disk after a reboot. Names that end in a
# vendor-and-serial are preferred over wwn-/nvme-eui-/scsi-3 ones.
ts_byid_fn() {
    cat <<'TS_BYID_EOF'
byid() {
    d=$(readlink -f "$1"); best=""; any=""
    for l in ${TS_BYID_DIR:-/dev/disk/by-id}/*; do
        [ -L "$l" ] || continue
        [ "$(readlink -f "$l")" = "$d" ] || continue
        case "$l" in */dm-*|*/lvm-*) continue ;; esac
        case "$l" in
            */wwn-*|*/nvme-eui.*|*/scsi-3*) [ -n "$any" ] || any=$l ;;
            *) [ -n "$best" ] || best=$l ;;
        esac
    done
    echo "${best:-${any:-$1}}"
}
TS_BYID_EOF
}

# Free disks and partitions on a host, one "device|bytes|stable name|model|
# serial|kind" per line, kind being disk or partition. Follows the reasons
# `twinstor setup` gives for not offering a device, read from the 0.7.4 binary:
#   - a disk that has partitions is not offered; its partitions are
#   - nothing may be mounted, used as swap, an LVM physical volume, or have
#     anything stacked on it (md RAID, LVM, multipath, DRBD)
#   - nothing on the system disk, except a partition labelled twinstor-data
# setup refuses anything it will not use, so this only keeps the list short.
ts_disk_candidates_script() {
    ts_byid_fn
    cat <<'TS_DISKS_EOF'
pvs_list=$(pvs --noheadings -o pv_name 2>/dev/null | tr -d ' ')
swaps=$(awk 'NR>1{print $1}' /proc/swaps)
sysdisks=$(lsblk -snr -o NAME,TYPE "$(findmnt -no SOURCE / 2>/dev/null)" 2>/dev/null | awk '$2=="disk"{print $1}')
busy() {
    lsblk -nr -o MOUNTPOINT "$1" | grep -q . && return 0
    echo "$swaps" | grep -qx "$1" && return 0
    echo "$pvs_list" | grep -qx "$1" && return 0
    [ -n "$(lsblk -pnr -o NAME "$1" | tail -n +2)" ] && return 0
    return 1
}
emit() {
    size=$(blockdev --getsize64 "$1" 2>/dev/null)
    echo "$1|${size:-0}|$(byid "$1")|${model:-?}|${serial:-?}|$2"
}
for dev in $(lsblk -dpnr -o NAME,TYPE | awk '$2=="disk"{print $1}'); do
    base=${dev##*/}
    [ "$(cat ${TS_SYS_BLOCK:-/sys/block}/$base/ro 2>/dev/null)" = "0" ] || continue
    model=$(lsblk -dnr -o MODEL "$dev" 2>/dev/null | sed 's/\\x20/ /g')
    serial=$(lsblk -dnr -o SERIAL "$dev" 2>/dev/null)
    parts=$(lsblk -pnr -o NAME,TYPE "$dev" | awk 'NR>1 && $2=="part"{print $1}')
    others=$(lsblk -pnr -o NAME,TYPE "$dev" | awk 'NR>1 && $2!="part"{print $1}')
    [ -n "$others" ] && continue
    if [ -n "$parts" ]; then
        for p in $parts; do
            busy "$p" && continue
            if echo "$sysdisks" | grep -qx "$base"; then
                [ "$(lsblk -dnr -o PARTLABEL "$p" 2>/dev/null)" = "twinstor-data" ] || continue
            fi
            emit "$p" partition
        done
    else
        echo "$sysdisks" | grep -qx "$base" && continue
        busy "$dev" && continue
        emit "$dev" disk
    fi
done
TS_DISKS_EOF
}

# Let the operator pick the data device for one host. Sets TS_PICKED_DEVICE to
# its stable /dev/disk/by-id path where there is one. Offers the free disks and
# partitions found on the host, and a way to type a path (a partition, an
# md-RAID array, or a ZFS zvol).
ts_pick_device() {
    local idx="$1" ip="${TS_HOST_IPS[$1]}" raw
    raw=$(ts_exec_script "$ip" "$(ts_disk_candidates_script)" 2>/dev/null | tr -d '\r') || raw=""

    local opts=() dev size byid model serial kind gib
    while IFS='|' read -r dev size byid model serial kind; do
        [[ -n "$dev" ]] || continue
        gib=$((size / 1073741824))
        opts+=("${byid}|${kind}  ${dev}  ${gib} GiB  ${model}  serial ${serial}  (${byid})")
    done <<<"$raw"
    opts+=("__manual__|Type a device path (partition, md-RAID array, or ZFS zvol)")

    deploy_choose "Which disk or partition should hold the data on $(ts_host_label "$idx")?" "${opts[@]}"
    TS_PICKED_DEVICE="$DEPLOY_CHOICE"
    if [[ "$TS_PICKED_DEVICE" == "__manual__" ]]; then
        deploy_read_validated "Device path on $(ts_host_label "$idx")" '^/dev/.+$' "" TS_PICKED_DEVICE ts_valid_device
    fi

    if ! ts_valid_device "$TS_PICKED_DEVICE"; then
        log_error "Not a usable device path: $TS_PICKED_DEVICE"
        return 1
    fi
    if ! ts_exec "$ip" "test -b '$TS_PICKED_DEVICE'" >/dev/null 2>&1; then
        log_error "$TS_PICKED_DEVICE is not a block device on $(ts_host_label "$idx")."
        return 1
    fi

    # A ZFS zvol must keep sync=standard (Vates' installation page).
    if [[ "$TS_PICKED_DEVICE" == /dev/zvol/* ]]; then
        local ds="${TS_PICKED_DEVICE#/dev/zvol/}" sync
        sync=$(ts_exec "$ip" "zfs get -H -o value sync '$ds'" 2>/dev/null | tr -d '\r') || sync=""
        if [[ "$sync" != "standard" ]]; then
            log_error "The zvol ${ds} has sync=${sync:-unknown}. TwinStor needs sync=standard."
            return 1
        fi
        log_info "ZFS zvol ${ds}: sync=standard. ZFS is community-supported by Vates."
        return 0
    fi

    # twinstor setup asks for the stable by-id path. Turn a typed /dev/sdb2 or
    # /dev/md0 into one, so the name still points at this disk after a reboot.
    if [[ "$TS_PICKED_DEVICE" != /dev/disk/by-id/* ]]; then
        local stable
        stable=$(ts_exec_script "$ip" "$(ts_byid_fn)
byid \"\$1\"" "$TS_PICKED_DEVICE" 2>/dev/null | tr -d '\r' | head -1) || stable=""
        if [[ "$stable" == /dev/disk/by-id/* ]]; then
            log_info "Using the stable name ${stable} for ${TS_PICKED_DEVICE}."
            TS_PICKED_DEVICE="$stable"
        else
            log_warning "${TS_PICKED_DEVICE} has no /dev/disk/by-id name. Vates asks for one, because a"
            log_warning "/dev/sdX or /dev/mdN name can point at a different disk after a reboot."
            if ! prompt_yes_no "Use ${TS_PICKED_DEVICE} anyway?"; then
                return 1
            fi
        fi
    fi
}

# Count the VMs that would have to run on one host after a failover.
ts_count_vms() {
    local n
    n=$(dom0_xe "vm-list is-control-domain=false is-a-template=false is-a-snapshot=false params=uuid --minimal" 2>/dev/null) || n=""
    if [[ -z "$n" ]]; then echo 0; else tr ',' '\n' <<<"$n" | grep -c .; fi
}

# Read-only checks before anything is installed. Stops with a clear message on
# anything TwinStor cannot work with; warns on what it can.
ts_preflight() {
    echo ""
    log_info "Checking the pool (nothing is changed)..."
    local i n=${#TS_HOST_IPS[@]}

    if ((n > 2)); then
        log_error "This pool has ${n} hosts. TwinStor is for exactly two."
        return 1
    fi
    if ((n < 2)); then
        ts_offer_pool_join || return 1
        n=${#TS_HOST_IPS[@]}
    fi

    local versions=() facts
    local -a FACTS=()
    for ((i = 0; i < n; i++)); do
        local v
        v=$(dom0_xe "host-param-get uuid=${TS_HOST_UUIDS[$i]} param-name=software-version param-key=product_version" 2>/dev/null) || v=""
        versions+=("$v")
        facts=$(ts_exec_script "${TS_HOST_IPS[$i]}" "$(ts_host_facts_script)" 2>/dev/null | tr -d '\r') || facts=""
        FACTS+=("$facts")
        if [[ "$v" != 8.3* ]]; then
            log_error "$(ts_host_label "$i") runs XCP-ng '${v:-unknown}'. TwinStor needs XCP-ng 8.3."
            return 1
        fi
    done

    # Same patch level on both: a mixed pool blocks HA configuration changes.
    local key
    for key in release xapi xen; do
        if [[ "$(ts_fact "${FACTS[0]}" "$key")" != "$(ts_fact "${FACTS[1]}" "$key")" ]]; then
            log_error "The two hosts are not at the same patch level (${key}):"
            log_error "  $(ts_host_label 0): $(ts_fact "${FACTS[0]}" "$key")"
            log_error "  $(ts_host_label 1): $(ts_fact "${FACTS[1]}" "$key")"
            log_error "Update both hosts (yum update, then reboot) and try again."
            return 1
        fi
    done
    log_success "Both hosts run XCP-ng ${versions[0]} at the same patch level."

    # A host whose SR fails to plug stays disabled after a reboot, and HA
    # cannot restart VMs on a disabled host.
    local unplugged
    unplugged=$(dom0_xe "pbd-list currently-attached=false params=sr-uuid --minimal" 2>/dev/null) || unplugged=""
    if [[ -n "$unplugged" ]]; then
        log_error "Some storage repositories are not plugged on every host:"
        log_error "  SR uuid(s): ${unplugged}"
        log_error "Fix or forget them first. A host whose SR fails to plug stays disabled after a reboot."
        return 1
    fi
    log_success "Every SR is plugged on every host."

    local tolerate_updates=""
    for ((i = 0; i < n; i++)); do
        if [[ -n "$(ts_fact "${FACTS[$i]}" twinstor)" ]]; then
            log_warning "$(ts_host_label "$i") already has TwinStor: $(ts_fact "${FACTS[$i]}" twinstor)"
            tolerate_updates="yes"
        fi
    done
    if [[ -n "$tolerate_updates" ]]; then
        log_warning "Deploy would run on top of an existing install. Use Status, or Uninstall first."
        if ! prompt_yes_no "Continue anyway (the install and setup can resume an unfinished setup)?"; then
            return 1
        fi
    fi

    # dom0 memory against Vates' rule of thumb.
    local vms need have
    vms=$(ts_count_vms)
    need=$(ts_dom0_required_mib "$vms")
    for ((i = 0; i < n; i++)); do
        have=$(($(ts_fact "${FACTS[$i]}" mem_kb) / 1024))
        if ((have < need)); then
            log_warning "$(ts_host_label "$i"): dom0 has ${have} MiB; Vates' rule of thumb for ${vms} VM(s) is ${need} MiB"
            log_warning "  (1 GiB + 16 MiB per VM + 30%, counting the VMs of both hosts)."
            ts_offer_dom0_memory "$i" "$need" || true
        else
            log_success "$(ts_host_label "$i"): dom0 memory ${have} MiB is enough for ${vms} VM(s) (needs ${need} MiB)."
        fi
    done

    echo ""
    echo "  Not checkable from here, but required by Vates:"
    echo "    - 'Restore on AC power loss' set to 'Power On' in the BIOS of both hosts."
    echo "    - A network of at least 1 Gbit/s between the hosts (10 Gbit/s for write-heavy loads)."
    echo "    - Both hosts fully updated (yum update, then reboot)."
    echo ""
}

# Offer to raise dom0 memory. Needs a reboot, so it only sets it and says so.
ts_offer_dom0_memory() {
    local idx="$1" need="$2"
    echo ""
    if prompt_yes_no "Set dom0 memory to ${need} MiB on $(ts_host_label "$idx") now? (takes effect after a reboot you do yourself)"; then
        ts_exec "${TS_HOST_IPS[$idx]}" "/opt/xensource/libexec/xen-cmdline --set-xen dom0_mem=${need}M,max:${need}M" 2>&1 | tr -d '\r' || {
            log_error "Setting dom0 memory failed."
            return 1
        }
        log_warning "dom0 memory is set for the next boot on $(ts_host_label "$idx"). Reboot it when convenient."
    fi
}

# The pool has one host. Join a second one, after a confirmation, because a
# pool join replaces the joining host's root password with the master's and
# discards its VMs and configuration.
ts_offer_pool_join() {
    log_warning "This pool has only one host. TwinStor needs two."
    echo ""
    echo "  The second host can join this pool now. A pool join:"
    echo "    - replaces that host's root password with this pool master's,"
    echo "    - requires it to have no running VMs and no shared storage, and"
    echo "    - discards its local VM and network configuration."
    echo ""
    if ! command -v sshpass >/dev/null 2>&1; then
        log_error "Joining a host needs sshpass on this machine to log in to it."
        log_error "Join the second host to the pool yourself (xe pool-join on that host) and run this again."
        return 1
    fi
    if ! prompt_yes_no "Join a second host to this pool now?"; then
        log_error "Add the second host to the pool and run this again."
        return 1
    fi

    local ip
    deploy_read_validated "IP address of the host to join" "$IPV4_SHAPE_REGEX" "" ip is_ipv4
    ts_pin_host_key "$ip" || return 1
    echo ""
    echo "  This asks for the host's CURRENT root password; the pool master's password replaces it."
    echo -n "Current root password of ${ip}: "
    local cur
    read -rs cur </dev/tty
    echo ""
    if ! ts_typed_confirm "Type JOIN to join ${ip} to this pool:" "JOIN"; then
        log_info "Cancelled."
        return 1
    fi

    local rc=0
    SSHPASS="$cur" sshpass -e ssh -o ConnectTimeout=15 \
        -o UserKnownHostsFile="${DEPLOY_WORKDIR}/known_hosts_${ip}" -o StrictHostKeyChecking=yes \
        "${HOST_USERNAME}@${ip}" "bash -s" <<JOIN_EOF || rc=$?
xe pool-join master-address=$(printf '%q' "$POOL_MASTER_IP") master-username=$(printf '%q' "$HOST_USERNAME") master-password=$(printf '%q' "$HOST_PASSWORD")
JOIN_EOF
    cur=""
    if ((rc != 0)); then
        log_error "The pool join failed (exit ${rc})."
        return 1
    fi
    log_info "Waiting for the pool to list the new host..."
    local tries=0
    while ((tries < 30)); do
        ts_discover_hosts 2>/dev/null && ((${#TS_HOST_IPS[@]} == 2)) && break
        sleep 10
        tries=$((tries + 1))
    done
    if ((${#TS_HOST_IPS[@]} != 2)); then
        log_error "The pool did not show a second host in time."
        return 1
    fi
    log_success "The pool now has two hosts."
}

# --- Install the bundle ------------------------------------------------------

ts_install_script() {
    cat <<'TS_INSTALL_EOF'
set -eu
ver=$1; url=$2; sha=$3
name="twinstor-test-${ver}.tar.gz"
dir=${TS_INSTALL_DIR:-/root/twinstor-install}
mkdir -p "$dir"
cd "$dir"
free=$(df -Pm "$dir" | awk 'NR==2{print $4}')
if [ "${free:-0}" -lt 500 ]; then
    echo "ts-error: only ${free} MiB free in $dir; the bundle needs about 500 MiB to unpack" >&2
    exit 20
fi
command -v wget >/dev/null 2>&1 || { echo "ts-error: wget is not installed on this host" >&2; exit 21; }
wget -q -O "$name" "$url" || { echo "ts-error: could not download $url" >&2; rm -f "$name"; exit 22; }
if ! echo "${sha}  ${name}" | sha256sum -c - >/dev/null 2>&1; then
    got=$(sha256sum "$name" | cut -d' ' -f1)
    echo "ts-error: SHA-256 mismatch for $name: expected ${sha}, got ${got}" >&2
    rm -f "$name"
    exit 23
fi
echo "sha256 ok: $name"
rm -rf "twinstor-test-${ver}"
tar xzf "$name"
cd "twinstor-test-${ver}"
./install.sh
TS_INSTALL_EOF
}

# Download, verify and run install.sh on one host. Stops on a hash mismatch.
ts_install_bundle() {
    local idx="$1" rc=0
    log_info "Installing TwinStor ${TWINSTOR_VERSION} on $(ts_host_label "$idx")..."
    ts_exec_script "${TS_HOST_IPS[$idx]}" "$(ts_install_script)" \
        "$TWINSTOR_VERSION" "$(ts_bundle_url)" "$TWINSTOR_SHA256" 2>&1 | tr -d '\r' || rc=${PIPESTATUS[0]}
    if ((rc != 0)); then
        case "$rc" in
            23) log_error "The bundle did not match the published SHA-256 and was deleted. Nothing was installed." ;;
            *) log_error "The install on $(ts_host_label "$idx") failed (exit ${rc})." ;;
        esac
        return 1
    fi
    local ver
    ver=$(ts_exec "${TS_HOST_IPS[$idx]}" "twinstor --version" 2>/dev/null | tr -d '\r' | head -1) || ver=""
    if [[ "$ver" != *"$TWINSTOR_VERSION"* ]]; then
        log_error "twinstor --version on $(ts_host_label "$idx") says '${ver}', expected ${TWINSTOR_VERSION}."
        return 1
    fi
    log_success "$(ts_host_label "$idx"): ${ver}"
}

# --- Deploy ------------------------------------------------------------------

# Ask for the network mode, which cannot be changed later without a
# maintenance window, and for the direct-link addresses when it is arbitrated.
ts_choose_topology() {
    deploy_choose "Which network mode? (cannot be changed later without a maintenance window)" \
        "fate-shared|Fate-shared (default): hosts and gateway on the same network or switch pair" \
        "arbitrated|Arbitrated: dedicated storage network, plus a direct cable between the two hosts"
    TS_TOPOLOGY="$DEPLOY_CHOICE"
    TS_DIRECT_IPS=()
    if [[ "$TS_TOPOLOGY" == "arbitrated" ]]; then
        echo ""
        echo "  Arbitrated mode needs a back-to-back cable (DAC or crossover) between the"
        echo "  two hosts, with an address on each end that is on neither host's other networks."
        local i ip
        for ((i = 0; i < 2; i++)); do
            deploy_read_validated "Direct-link IP address for $(ts_host_label "$i")" "$IPV4_SHAPE_REGEX" "" ip is_ipv4
            TS_DIRECT_IPS+=("$ip")
        done
    fi
}

# Optional extra tie-breaker addresses (a second router, a switch management
# address). Never the direct-link address. Returns the list, space separated.
ts_ask_ping_targets() {
    local reply targets="" t
    echo "" >&2
    echo -n "Extra tie-breaker IP addresses, separated by spaces (blank for none): " >&2
    read -t 300 -r reply </dev/tty || {
        log_error "Input timeout"; exit 1
    }
    for t in $reply; do
        if ! is_ipv4 "$t"; then
            log_warning "Skipping '${t}': not an IPv4 address." >&2
            continue
        fi
        local d
        for d in "${TS_DIRECT_IPS[@]}"; do
            if [[ "$t" == "$d" ]]; then
                log_warning "Skipping ${t}: the direct-link address must never be a tie-breaker." >&2
                continue 2
            fi
        done
        targets+="${targets:+ }${t}"
    done
    printf '%s' "$targets"
}

# True when this address is configured on the host (the arbitrated direct link
# must already have its static address before setup is given --direct-ip).
ts_ip_configured_on() {
    local idx="$1" ip="$2"
    ts_exec "${TS_HOST_IPS[$idx]}" "ip -o -4 addr show | awk '{print \$4}' | cut -d/ -f1 | grep -qx '$ip'" >/dev/null 2>&1
}

# Decide how to run the setup wizard. It is scripted with the flags Vates
# documents (`twinstor setup --peer-ip ... --backing-device ... --chap-password
# ... --yes`, plus --direct-ip and --ping-target) when the first host's
# `twinstor setup --help` lists them. Otherwise the wizard runs by hand, with
# this script doing every other step. Arbitrated mode is scripted only when the
# direct link already has its static address on both hosts, which setup
# requires with --direct-ip.
ts_choose_setup_mode() {
    TS_ATTENDED="false"
    local help need f
    help=$(ts_exec "${TS_HOST_IPS[0]}" "twinstor setup --help" 2>&1 | tr -d '\r') || help=""

    need="--peer-ip --backing-device --chap-password --yes"
    [[ "$TS_TOPOLOGY" == "arbitrated" ]] && need+=" --direct-ip"
    [[ -n "$TS_PING_TARGETS" ]] && need+=" --ping-target"
    for f in $need; do
        if ! ts_help_has_flag "$help" "$f"; then
            log_warning "This build's 'twinstor setup --help' does not list ${f}, so the wizard will be run by hand."
            TS_ATTENDED="true"
            return 0
        fi
    done

    if [[ "$TS_TOPOLOGY" == "arbitrated" ]]; then
        local i
        for ((i = 0; i < 2; i++)); do
            if ! ts_ip_configured_on "$i" "${TS_DIRECT_IPS[$i]}"; then
                log_warning "${TS_DIRECT_IPS[$i]} is not configured on $(ts_host_label "$i") yet. Setup needs the"
                log_warning "direct link to have its static address before it can be scripted, so the"
                log_warning "wizard will be run by hand."
                TS_ATTENDED="true"
                return 0
            fi
        done
    fi
}

# The command that sets up host $1 (0 = first, 1 = second). The same CHAP
# password goes to both, so nothing has to be read back from the first host.
# --direct-ip is the PEER's end of the direct link.
ts_setup_command() {
    local idx="$1" peer=$((1 - $1)) t
    local cmd
    cmd="twinstor setup --peer-ip $(printf '%q' "${TS_HOST_IPS[$peer]}")"
    cmd+=" --backing-device $(printf '%q' "${TS_DEVICES[$idx]}")"
    cmd+=" --chap-password $(printf '%q' "$TS_CHAP") --yes"
    if [[ "$TS_TOPOLOGY" == "arbitrated" ]]; then
        cmd+=" --direct-ip $(printf '%q' "${TS_DIRECT_IPS[$peer]}")"
    fi
    for t in $TS_PING_TARGETS; do
        cmd+=" --ping-target $(printf '%q' "$t")"
    done
    printf '%s' "$cmd"
}

# Scripted setup, as Vates documents it for scripted installs: setup on the
# first host (it waits for the second), then on the second host with the same
# CHAP password. The first host is given time to finish its own disk and print
# "Action required" before the second is started, because a second host that
# starts early sets itself up as the first.
ts_run_setup_scripted() {
    TS_CHAP=$(ts_new_chap_password)
    local ip0="${TS_HOST_IPS[0]}" ip1="${TS_HOST_IPS[1]}"
    local log0="${DEPLOY_WORKDIR}/setup_host0.log"

    log_info "Starting setup on $(ts_host_label 0). Setup erases ${TS_DEVICES[0]} there..."
    ts_exec "$ip0" "$(ts_setup_command 0)" >"$log0" 2>&1 &
    local pid0=$!

    log_info "Waiting for $(ts_host_label 0) to be ready for the second host (this can take hours for a large disk)..."
    local waited=0 shown=0
    while ! grep -q 'Action required' "$log0" 2>/dev/null; do
        if ! kill -0 "$pid0" 2>/dev/null; then
            wait "$pid0" || true
            log_error "Setup on $(ts_host_label 0) stopped before it was ready for the second host:"
            echo ""
            tr -d '\r' <"$log0" | ts_redact
            return 1
        fi
        sleep 5
        waited=$((waited + 5))
        if ((waited - shown >= 60)); then
            shown=$waited
            log_info "  still setting up $(ts_host_label 0) ($((waited / 60)) min)..."
        fi
        if ((waited > 43200)); then
            kill "$pid0" 2>/dev/null || true
            log_error "Setup on $(ts_host_label 0) did not get ready within 12 hours."
            return 1
        fi
    done
    log_success "$(ts_host_label 0) is waiting for the second host."

    log_info "Running setup on $(ts_host_label 1). Setup erases ${TS_DEVICES[1]} there..."
    local rc=0
    ts_exec "$ip1" "$(ts_setup_command 1)" 2>&1 | tr -d '\r' | ts_redact || rc=${PIPESTATUS[0]}
    if ((rc != 0)); then
        log_error "Setup on $(ts_host_label 1) ended with exit ${rc}."
        kill "$pid0" 2>/dev/null || true
        return 1
    fi

    log_info "Waiting for $(ts_host_label 0) to finish..."
    local rc0=0
    wait "$pid0" || rc0=$?
    echo ""
    tr -d '\r' <"$log0" | ts_redact
    if ((rc0 != 0)); then
        log_error "Setup on $(ts_host_label 0) ended with exit ${rc0}."
        return 1
    fi
    TS_CHAP=""
}

# Attended setup: the wizard runs in this terminal on the first host while the
# operator runs it on the second in another terminal. Vates' wizard is the
# supported path, and this is what runs when scripting it is not possible.
ts_run_setup_attended() {
    local ip1="${TS_HOST_IPS[1]}"
    echo ""
    echo "=============================================="
    echo "  Run the setup wizard by hand"
    echo "=============================================="
    echo ""
    echo "  The wizard runs on the first host in THIS terminal now. It waits up to 30"
    echo "  minutes for the second host, so open a second terminal and run it there:"
    echo ""
    echo "    ssh ${HOST_USERNAME}@${ip1}"
    echo "    twinstor setup"
    echo ""
    echo "  Answers to give on both hosts:"
    echo "    network mode:  ${TS_TOPOLOGY}"
    if [[ "$TS_TOPOLOGY" == "arbitrated" ]]; then
        echo "    direct link:   $(ts_host_label 0) -> ${TS_DIRECT_IPS[0]}"
        echo "                   $(ts_host_label 1) -> ${TS_DIRECT_IPS[1]}"
    fi
    echo "    data device:   $(ts_host_label 0) -> ${TS_DEVICES[0]}"
    echo "                   $(ts_host_label 1) -> ${TS_DEVICES[1]}"
    [[ -n "$TS_PING_TARGETS" ]] && echo "    tie-breakers:  ${TS_PING_TARGETS}"
    echo "  On the first host, press Enter at the CHAP password question to generate one;"
    echo "  paste it when the second host asks."
    echo ""
    if ! prompt_yes_no "Start the wizard on $(ts_host_label 0) now?"; then
        return 1
    fi
    local rc=0
    ts_exec_tty "${TS_HOST_IPS[0]}" "twinstor setup" || rc=$?
    if ((rc != 0)); then
        log_warning "The wizard on $(ts_host_label 0) ended with exit ${rc}."
    fi
    echo ""
    if ! prompt_yes_no "Has the wizard finished on BOTH hosts?"; then
        log_info "Stopped. 'twinstor setup' resumes an unfinished setup, or offers to uninstall."
        return 1
    fi
}

# After a wizard run: write the extra tie-breaker addresses on both hosts,
# adding only the ones that are not already there. (Scripted setup passes them
# as --ping-target instead.)
ts_write_ping_targets() {
    local targets="$1" i t
    [[ -n "$targets" ]] || return 0
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        for t in $targets; do
            ts_exec "${TS_HOST_IPS[$i]}" "mkdir -p /etc/twinstor && touch /etc/twinstor/ping-targets && (grep -qx '$t' /etc/twinstor/ping-targets || echo '$t' >> /etc/twinstor/ping-targets)" >/dev/null 2>&1 || {
                log_warning "Could not write ${t} to /etc/twinstor/ping-targets on $(ts_host_label "$i")."
            }
        done
    done
    log_success "Extra tie-breaker addresses written to /etc/twinstor/ping-targets: ${targets}"
}

# After setup: wait for a healthy pair, then check the pool's HA settings.
ts_verify_deploy() {
    echo ""
    log_info "Waiting for both hosts to report healthy and ready (this can take a while while the disks sync)..."
    local i bad=0
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        if ts_wait_healthy "${TS_HOST_IPS[$i]}" 1800; then
            log_success "$(ts_host_label "$i"): healthy, ready"
        else
            log_error "$(ts_host_label "$i"): not healthy and ready after 30 minutes."
            bad=1
        fi
    done
    ts_each_host "twinstor status"
    if ((bad)); then
        log_error "Run Status again later, and 'twinstor doctor' on the host that is not ready."
        return 1
    fi
    ts_check_ha
}

# HA must be on and keep room for one host failure.
ts_check_ha() {
    local out enabled tolerate
    out=$(dom0_xe "pool-list params=ha-enabled,ha-host-failures-to-tolerate,ha-overcommitted") || out=""
    echo ""
    echo "Pool HA:"
    # shellcheck disable=SC2001 # it indents every line
    echo "$out" | sed 's/^/  /'
    enabled=$(sed -n 's/^ha-enabled[^:]*: *//p' <<<"$out" | head -1)
    tolerate=$(sed -n 's/^ha-host-failures-to-tolerate[^:]*: *//p' <<<"$out" | head -1)
    if [[ "$enabled" != "true" ]]; then
        log_warning "Pool HA is not enabled. Setup normally enables it."
    fi
    if [[ "$tolerate" != "1" ]]; then
        log_warning "ha-host-failures-to-tolerate is '${tolerate}', Vates asks for 1."
        if prompt_yes_no "Set ha-host-failures-to-tolerate=1 now?"; then
            dom0_xe "pool-param-set uuid=\$(xe pool-list --minimal) ha-host-failures-to-tolerate=1" >/dev/null || {
                log_error "Could not set it."
                return 1
            }
            log_success "ha-host-failures-to-tolerate set to 1."
        fi
    fi
}

ts_print_operating_rules() {
    echo ""
    echo "=============================================="
    echo "  Operating rules (from Vates' pages)"
    echo "=============================================="
    echo ""
    echo "  - HA can stay on for work on ONE host that comes back at the same version"
    echo "    (reboot, firmware, hardware swap): xe host-evacuate it first."
    echo "  - Turn HA off for anything that touches both hosts, and for any update:"
    echo "      xe pool-ha-disable"
    echo "      xe pool-ha-enable heartbeat-sr-uuids=<TwinStor SR uuid> ha-config:timeout=120"
    echo "    (use timeout 90 in arbitrated mode)."
    echo "  - Switch maintenance: HA off first. XCP-ng updates: Rolling Pool Update, HA off."
    echo "  - Do not rename a host after setup: the renamed host boots without storage."
    echo "  - A VM with PCI passthrough must not be HA-protected; use auto power-on instead."
    echo "  - Setup opened 7789/tcp (replication) and 3260/tcp (iSCSI) on each host."
    echo "  - Keep backing up your VMs. Two copies are not a backup."
    echo ""
}

ts_deploy() {
    ts_preflight || return 1

    ts_choose_topology

    TS_DEVICES=()
    local i
    for ((i = 0; i < 2; i++)); do
        ts_pick_device "$i" || return 1
        TS_DEVICES+=("$TS_PICKED_DEVICE")
    done

    TS_PING_TARGETS=$(ts_ask_ping_targets)

    # setup refuses a pair with no tie-breaker at all (no default gateway and
    # no --ping-target), because any replication interruption would freeze
    # storage. Say so before anything is erased rather than after.
    if [[ -z "$TS_PING_TARGETS" ]]; then
        for ((i = 0; i < 2; i++)); do
            if ! ts_exec "${TS_HOST_IPS[$i]}" "ip route | grep -q '^default'" >/dev/null 2>&1; then
                log_error "$(ts_host_label "$i") has no default gateway, and no extra tie-breaker address was given."
                log_error "TwinStor needs at least one always-on address to probe (a gateway, a managed"
                log_error "switch, a router). Run this again and give one."
                return 1
            fi
        done
    fi

    echo ""
    echo "=============================================="
    echo "  Summary"
    echo "=============================================="
    echo ""
    echo "  TwinStor ${TWINSTOR_VERSION} (SHA-256 ${TWINSTOR_SHA256:0:16}...)"
    echo "  Network mode:   ${TS_TOPOLOGY}"
    for ((i = 0; i < 2; i++)); do
        echo "  $(ts_host_label "$i"): data device ${TS_DEVICES[$i]}${TS_DIRECT_IPS[$i]:+, direct link ${TS_DIRECT_IPS[$i]}}"
    done
    [[ -n "$TS_PING_TARGETS" ]] && echo "  Extra tie-breakers: ${TS_PING_TARGETS}"
    echo ""
    echo "  !! THE DISKS OR PARTITIONS ABOVE WILL BE ERASED. THIS CANNOT BE UNDONE. !!"
    echo "  !! TwinStor is a lab-only tech preview.                                  !!"
    echo ""
    if ! ts_typed_confirm "Type WIPE to erase those devices and continue:" "WIPE"; then
        log_info "Cancelled. Nothing was changed."
        return 0
    fi

    for ((i = 0; i < 2; i++)); do
        ts_install_bundle "$i" || return 1
    done

    ts_choose_setup_mode
    if [[ "$TS_ATTENDED" == "true" ]]; then
        ts_run_setup_attended || return 1
        ts_write_ping_targets "$TS_PING_TARGETS"
    else
        ts_run_setup_scripted || return 1
    fi

    ts_verify_deploy || return 1
    ts_print_operating_rules
    log_success "TwinStor is deployed."
}

# --- Status, upgrade and the other operations --------------------------------

ts_op_status() {
    ts_require_installed || return 1
    ts_each_host "twinstor --version; echo; twinstor status; echo; twinstor doctor"
    ts_check_ha
}

# Upgrade one host at a time: new bundle, then upgrade-apply, then wait until
# that host is healthy before touching the next. Never both at once.
ts_op_upgrade() {
    ts_require_installed || return 1
    local i installed=""
    installed=$(ts_exec "${TS_HOST_IPS[0]}" "twinstor --version" 2>/dev/null | tr -d '\r' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1) || installed=""

    echo ""
    echo "  Installed: ${installed:-unknown}    Pinned bundle: ${TWINSTOR_VERSION}"
    if [[ "$installed" == "$TWINSTOR_VERSION" ]]; then
        log_info "Both match. Nothing to upgrade unless you pinned a rebuilt bundle."
    fi
    [[ -n "$installed" ]] && ts_upgrade_notes "$installed" "$TWINSTOR_VERSION"
    echo ""
    echo "  Guests keep running. Hosts are upgraded one at a time, and the second only"
    echo "  starts once the first is healthy again."
    echo ""
    if ! prompt_yes_no "Upgrade TwinStor to ${TWINSTOR_VERSION} on both hosts, one at a time?"; then
        return 0
    fi

    # Non-master first, so the master (and this connection) goes last.
    local order=() j
    for ((j = 0; j < ${#TS_HOST_IPS[@]}; j++)); do
        [[ $j -ne $TS_MASTER_IDX ]] && order+=("$j")
    done
    order+=("$TS_MASTER_IDX")

    for i in "${order[@]}"; do
        ts_install_bundle "$i" || return 1
        log_info "Checking that $(ts_host_label "$i") can upgrade now..."
        if ! ts_exec "${TS_HOST_IPS[$i]}" "twinstor upgrade-apply --check" 2>&1 | tr -d '\r'; then
            log_error "upgrade-apply --check refused on $(ts_host_label "$i"). Stopping; the other host is untouched."
            return 1
        fi
        log_info "Applying on $(ts_host_label "$i")..."
        ts_exec "${TS_HOST_IPS[$i]}" "twinstor upgrade-apply --yes" 2>&1 | tr -d '\r' || {
            log_error "upgrade-apply failed on $(ts_host_label "$i"). Stopping."
            return 1
        }
        if ! ts_wait_healthy "${TS_HOST_IPS[$i]}" 1800; then
            log_error "$(ts_host_label "$i") is not healthy and ready 30 minutes after the upgrade. Stopping."
            return 1
        fi
        log_success "$(ts_host_label "$i") upgraded and healthy."
    done
    ts_each_host "twinstor --version"
    log_success "Both hosts are on the same version."
}

# Replace a data disk: a full resync from the other host starts.
ts_op_replace_disk() {
    ts_require_installed || return 1
    ts_pick_host "Which host got the new disk?"
    local idx="$TS_PICK"
    ts_pick_device "$idx" || return 1
    local dev="$TS_PICKED_DEVICE"
    echo ""
    echo "  This starts a full resync from the other host (about 90 minutes for 500 GB on"
    echo "  1 Gbit/s). Run the VMs on the healthy host until it finishes."
    echo "  !! ${dev} on $(ts_host_label "$idx") WILL BE ERASED. !!"
    echo ""
    if ! ts_typed_confirm "Type WIPE to erase ${dev} and continue:" "WIPE"; then
        log_info "Cancelled. Nothing was changed."
        return 0
    fi
    ts_exec "${TS_HOST_IPS[$idx]}" "twinstor replace-backing --yes '$dev'" 2>&1 | tr -d '\r' || {
        log_error "replace-backing failed."
        return 1
    }
    ts_exec "${TS_HOST_IPS[$idx]}" "twinstor status" 2>&1 | tr -d '\r'
}

# Arbitrated only: move replication back to the direct cable after a fallback.
ts_op_failback() {
    ts_require_installed || return 1
    echo ""
    echo "  Use this after a 'twinstor_replication_fallback' alert, once the direct cable or"
    echo "  NIC is fixed. It only applies in arbitrated mode."
    ts_each_host "twinstor status"
    echo ""
    ts_pick_host "Run failback-replication on which host?"
    local idx="$TS_PICK"
    if ! prompt_yes_no "Run 'twinstor failback-replication' on $(ts_host_label "$idx")?"; then
        return 0
    fi
    ts_exec "${TS_HOST_IPS[$idx]}" "twinstor failback-replication" 2>&1 | tr -d '\r' || {
        log_error "failback-replication failed."
        return 1
    }
}

# Regenerate the persisted config on one host. Vates asks for a maintenance
# window and a reboot of that host afterwards; the reboot is left to the
# operator, because evacuating and rebooting a pool host is their decision.
ts_op_regenerate_config() {
    ts_require_installed || return 1
    echo ""
    echo "  Run this only to clear a 'config:' line in 'twinstor status', in a maintenance"
    echo "  window. Then reboot that host, wait for 'ready', and do the other host."
    ts_pick_host "Regenerate the config on which host?"
    local idx="$TS_PICK"
    if ! prompt_yes_no "Run 'twinstor regenerate-config --persist-only --yes' on $(ts_host_label "$idx")?"; then
        return 0
    fi
    ts_exec "${TS_HOST_IPS[$idx]}" "twinstor regenerate-config --persist-only --yes" 2>&1 | tr -d '\r' || {
        log_error "regenerate-config failed."
        return 1
    }
    echo ""
    echo "  Next: xe host-evacuate uuid=${TS_HOST_UUIDS[$idx]}, reboot $(ts_host_label "$idx"),"
    echo "  wait until 'twinstor status' shows 'ready', then repeat for the other host."
}

# Collect `twinstor support-bundle` from each host into the current directory.
# The bundle is written to a path chosen here (-o), copied back over SSH, and
# removed from the host.
ts_op_support_bundle() {
    ts_require_installed || return 1
    local i out remote file stamp
    stamp=$(date +%Y%m%d-%H%M%S)
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        remote="/root/twinstor-support-${TS_HOST_NAMES[$i]}-${stamp}.tar.gz"
        file="twinstor-support-${TS_HOST_NAMES[$i]}-${stamp}.tar.gz"
        log_info "Collecting the bundle on $(ts_host_label "$i")..."
        out=$(ts_exec "${TS_HOST_IPS[$i]}" "twinstor support-bundle -o '$remote'" 2>&1 | tr -d '\r') || {
            log_error "support-bundle failed on $(ts_host_label "$i")."
            echo "$out"
            continue
        }
        if ts_exec "${TS_HOST_IPS[$i]}" "cat '$remote'" >"$file" && [[ -s "$file" ]]; then
            log_success "Saved $(pwd)/${file}"
            ts_exec "${TS_HOST_IPS[$i]}" "rm -f '$remote'" >/dev/null 2>&1 || true
        else
            log_error "Could not copy ${remote} from $(ts_host_label "$i"); it is still on the host."
            rm -f "$file"
        fi
    done
    echo ""
    echo "  Post both bundles, what you did in order, and 'twinstor --version' on the TwinStor"
    echo "  thread: https://xcp-ng.org/forum/topic/12323/twinstor-next-gen-2-nodes-hci"
}

# Remove TwinStor from a host. It refuses while VMs still use the SR.
ts_op_uninstall() {
    ts_require_installed || return 1
    ts_pick_host "Uninstall TwinStor from which host?"
    local idx="$TS_PICK" flags=""
    echo ""
    echo "  'twinstor uninstall' refuses while VMs still use the SR. It leaves the network"
    echo "  settings of a direct link and any md-RAID array in place."
    if prompt_yes_no "Keep the data on the data device (--keep-data)?"; then
        flags+=" --keep-data"
    else
        echo "  !! The data device on $(ts_host_label "$idx") WILL BE WIPED. !!"
    fi
    if prompt_yes_no "Go ahead even if it cannot check that the SR is unused (--force)? Say no unless you know why"; then
        flags+=" --force"
    fi
    if ! ts_typed_confirm "Type UNINSTALL to remove TwinStor from $(ts_host_label "$idx"):" "UNINSTALL"; then
        log_info "Cancelled. Nothing was changed."
        return 0
    fi
    ts_exec_tty "${TS_HOST_IPS[$idx]}" "twinstor uninstall${flags}" || {
        log_error "uninstall ended with an error."
        return 1
    }
}

# --- Entry ---------------------------------------------------------------------

# The TwinStor sub-menu: --twinstor and the main menu's TwinStor entry both land
# here. It is shown before anything connects, so choosing Back costs nothing.
# Arguments: an optional action to run directly (update, for --twinstor-upgrade).
#
# ts_op_replace_disk, ts_op_failback, ts_op_regenerate_config and ts_op_uninstall
# are written but not offered here: the menu is install, update, status and the
# support bundle. They are what to add if the menu grows.
twinstor_menu() {
    local action="${1:-}"
    ts_precheck || return 0

    if [[ -z "$action" ]]; then
        deploy_choose "TwinStor (Vates tech preview, lab pools only)" \
            "install|Install TwinStor on a two-host pool (erases a disk or partition on each host)" \
            "update|Update TwinStor, one host at a time" \
            "status|Status and doctor on both hosts" \
            "bundle|Collect a support bundle from both hosts" \
            "back|Back"
        action="$DEPLOY_CHOICE"
    fi
    [[ "$action" == "back" ]] && return 0

    ts_session_start || return 0

    case "$action" in
        install) ts_deploy ;;
        update) ts_op_upgrade ;;
        status) ts_op_status ;;
        bundle) ts_op_support_bundle ;;
        *)
            log_error "Unknown TwinStor action: $action"; return 1
            ;;
    esac
}

# ============================================================================
# XOSTOR (Vates' LINSTOR/DRBD storage, 3 or more hosts)
#
# Aimed at XO built from sources, where XO's own XOSTOR page most likely cannot
# create the SR: its create call checks a licence that only XOA provides. This
# sub-menu works on the hosts directly, with the commands XCP-ng documents
# (https://docs.xcp-ng.org/xostor/). Install and read-only status exist; update
# is next.
# ============================================================================

# Banner, and the checks that hold before anything connects. Returns 1 under
# --dry-run (nothing to simulate); exits on --non-interactive.
xs_precheck() {
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        log_error "XOSTOR operations cannot be combined with --non-interactive."
        log_error "They connect to the pool and need answers that only exist at the prompts."
        exit 1
    fi

    echo ""
    echo "=============================================="
    echo "  XOSTOR *"
    echo "=============================================="
    echo ""
    echo "  * Unsupported by Vates for XO from sources, and untested here. XOSTOR"
    echo "    creation in XO needs a licence that only XOA provides. Use a lab pool."
    echo ""

    if [[ "$DRY_RUN" == "true" ]]; then
        log_warning "[DRY-RUN] XOSTOR operations run on remote hosts and cannot be"
        log_warning "[DRY-RUN] meaningfully simulated. No changes were made."
        return 1
    fi
}

# Status: the pool's LINSTOR SRs, then the four commands the XCP-ng docs use to
# check a pool (nodes, resources, storage pools, advice). `linstor` only works
# on the host running the controller, so each host is tried until one answers.
# Read only.
xs_op_status() {
    local srs i ctl=-1
    srs=$(dom0_exec 'xe sr-list type=linstor params=uuid,name-label,shared' 2>/dev/null | tr -d '\r' | sed -e '/^[[:space:]]*$/d') || srs=""
    if [[ -z "$srs" ]]; then
        log_warning "No XOSTOR (type linstor) storage repository found in this pool."
        return 0
    fi
    echo "  XOSTOR storage repositories"
    echo ""
    # shellcheck disable=SC2001 # it indents every line
    echo "$srs" | sed 's/^/    /'

    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        if ts_exec "${TS_HOST_IPS[$i]}" "linstor node list" >/dev/null 2>&1; then
            ctl=$i
            break
        fi
    done
    if [[ $ctl -lt 0 ]]; then
        log_error "'linstor node list' failed on every host: no LINSTOR controller answered."
        log_error "Check that linstor-controller is running on one host (systemctl status linstor-controller)."
        return 1
    fi

    echo ""
    echo "  LINSTOR controller: $(ts_host_label "$ctl")"
    local cmd
    for cmd in "linstor node list" "linstor resource list" "linstor storage-pool list" "linstor advise resource"; do
        echo ""
        echo "---- ${cmd} ----"
        ts_exec "${TS_HOST_IPS[$ctl]}" "$cmd" 2>&1 | tr -d '\r' || true
    done
}

# XOSTOR names that reach a shell or an xe argument: letters, digits, space,
# dot, underscore and dash only.
xs_valid_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._\ -]{0,62}$ ]]; }

# Wait for xapi to answer again after a toolstack restart. Arguments: seconds.
xs_wait_xapi() {
    local limit="${1:-180}" waited=0
    while ((waited < limit)); do
        if dom0_exec "xe host-list params=uuid --minimal" >/dev/null 2>&1; then
            return 0
        fi
        sleep 5
        waited=$((waited + 5))
    done
    return 1
}

# Choose the disks a host contributes. Sets XS_DISKS[idx] to a space-separated
# list of stable device names; empty means the host joins without a disk.
xs_pick_disks() {
    local idx="$1" ip="${TS_HOST_IPS[$1]}" raw
    raw=$(ts_exec_script "$ip" "$(ts_disk_candidates_script)" 2>/dev/null | tr -d '\r') || raw=""

    local -a devs=() labels=() chosen=()
    local dev size byid model serial kind
    while IFS='|' read -r dev size byid model serial kind; do
        [[ -n "$dev" ]] || continue
        devs+=("$byid")
        labels+=("${kind}  ${dev}  $((size / 1073741824)) GiB  ${model}  serial ${serial}  (${byid})")
    done <<<"$raw"

    while true; do
        local opts=() j c skip
        for j in "${!devs[@]}"; do
            skip=0
            for c in ${chosen[@]+"${chosen[@]}"}; do [[ "$c" == "${devs[$j]}" ]] && skip=1; done
            ((skip)) && continue
            opts+=("${devs[$j]}|${labels[$j]}")
        done
        if [[ ${#chosen[@]} -eq 0 ]]; then
            opts+=("__done__|No disk on this host (it joins as a diskless satellite)")
        else
            opts+=("__done__|Done with this host (${#chosen[@]} chosen)")
        fi
        deploy_choose "Disk for XOSTOR on $(ts_host_label "$idx") (erased; pick again to add more)" "${opts[@]}"
        [[ "$DEPLOY_CHOICE" == "__done__" ]] && break
        chosen+=("$DEPLOY_CHOICE")
    done
    XS_DISKS[idx]="${chosen[*]:-}"
}

# Read-only checks. Stops on what XOSTOR cannot work with, warns on what it can.
xs_preflight() {
    echo ""
    log_info "Checking the pool (nothing is changed)..."
    local n=${#TS_HOST_IPS[@]} i

    if ((n < 3)); then
        log_error "This pool has ${n} host(s). XOSTOR needs at least 3: DRBD quorum needs three reachable machines."
        return 1
    fi
    if ((n > 7)); then
        log_error "This pool has ${n} hosts. XOSTOR supports at most 7."
        return 1
    fi

    local ver first="" v
    for ((i = 0; i < n; i++)); do
        v=$(dom0_xe "host-param-get uuid=${TS_HOST_UUIDS[$i]} param-name=software-version param-key=product_version" 2>/dev/null) || v=""
        if [[ -z "$first" ]]; then first="$v"; fi
        if [[ "$v" != "$first" ]]; then
            log_error "Hosts run different XCP-ng versions ($(ts_host_label 0): ${first:-unknown}, $(ts_host_label "$i"): ${v:-unknown}). Update them to match first."
            return 1
        fi
        # LINSTOR listens unauthenticated on 3366 on the management address.
        if [[ ! "${TS_HOST_IPS[$i]}" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.) ]]; then
            log_warning "$(ts_host_label "$i") has a management address that is not private."
            log_warning "LINSTOR listens on TCP 3366 without authentication; XCP-ng says the management network must never be public."
            prompt_yes_no "Continue anyway?" || return 1
        fi
    done
    log_info "XCP-ng ${first} on all ${n} hosts."

    local existing
    existing=$(dom0_exec 'xe sr-list type=linstor params=uuid --minimal' 2>/dev/null | tr -d '\r') || existing=""
    if [[ -n "$existing" ]]; then
        log_error "This pool already has a XOSTOR (linstor) storage repository (${existing}). Not creating another."
        return 1
    fi

    local mem_kb
    for ((i = 0; i < n; i++)); do
        if ts_exec "${TS_HOST_IPS[$i]}" "vgs --noheadings -o vg_name 2>/dev/null | tr -d ' ' | grep -qx linstor_group" >/dev/null 2>&1; then
            log_error "$(ts_host_label "$i") already has a volume group named linstor_group. Remove it by hand if it is yours to remove; this script will not."
            return 1
        fi
        mem_kb=$(ts_exec "${TS_HOST_IPS[$i]}" "awk '/^MemTotal:/{print \$2}' /proc/meminfo" 2>/dev/null | tr -d '\r') || mem_kb=0
        if ((${mem_kb:-0} < 16 * 1024 * 1024)); then
            log_warning "$(ts_host_label "$i") has $((${mem_kb:-0} / 1048576)) GiB RAM. XCP-ng says dom0 needs about 16 GiB for ~100 volumes; LINSTOR can use a lot."
        fi
    done

    local unplugged
    unplugged=$(dom0_xe "pbd-list currently-attached=false params=sr-uuid --minimal" 2>/dev/null) || unplugged=""
    if [[ -n "$unplugged" ]]; then
        log_error "These SRs are not plugged on every host: ${unplugged}. Fix that first."
        return 1
    fi
    log_success "Pool checks passed."
}

# Pool HA must be off while the packages go in. Remember how it was set so it
# can be put back. Sets XS_HA_WAS_ON, XS_HA_SRS and XS_HA_TIMEOUT.
xs_ha_off() {
    XS_HA_WAS_ON=false
    XS_HA_SRS=""
    XS_HA_TIMEOUT=""
    local pool enabled
    pool=$(dom0_xe "pool-list --minimal") || return 1
    enabled=$(dom0_xe "pool-param-get uuid=${pool} param-name=ha-enabled") || enabled=""
    [[ "$enabled" == "true" ]] || return 0

    local vdis v srs=()
    vdis=$(dom0_xe "pool-param-get uuid=${pool} param-name=ha-statefiles" 2>/dev/null | tr ';,' '  ') || vdis=""
    for v in $vdis; do
        srs+=("$(dom0_xe "vdi-param-get uuid=${v} param-name=sr-uuid" 2>/dev/null)")
    done
    XS_HA_SRS=$(
        IFS=,
        echo "${srs[*]:-}"
    )
    XS_HA_TIMEOUT=$(dom0_xe "pool-param-get uuid=${pool} param-name=ha-config param-key=timeout" 2>/dev/null) || XS_HA_TIMEOUT=""

    echo ""
    echo "  Pool HA is on. XOSTOR cannot be set up while it is. This script will turn it off now"
    echo "  and turn it back on at the end with the same settings:"
    echo "    xe pool-ha-enable heartbeat-sr-uuids=${XS_HA_SRS} ha-config:timeout=${XS_HA_TIMEOUT:-60}"
    if [[ -z "$XS_HA_SRS" ]]; then
        log_error "Could not read the HA heartbeat SR, so HA could not be turned back on. Turn it off yourself and run this again."
        return 1
    fi
    prompt_yes_no "Turn pool HA off now?" || return 1
    dom0_xe "pool-ha-disable" >/dev/null || {
        log_error "Could not turn HA off."; return 1
    }
    XS_HA_WAS_ON=true
}

xs_ha_restore() {
    [[ "$XS_HA_WAS_ON" == "true" ]] || return 0
    xs_wait_xapi 180 || true
    if dom0_xe "pool-ha-enable heartbeat-sr-uuids=${XS_HA_SRS} ha-config:timeout=${XS_HA_TIMEOUT:-60}" >/dev/null 2>&1; then
        log_success "Pool HA is back on."
    else
        log_warning "Could not turn pool HA back on. Run on the pool master:"
        echo "    xe pool-ha-enable heartbeat-sr-uuids=${XS_HA_SRS} ha-config:timeout=${XS_HA_TIMEOUT:-60}"
    fi
}

# Undo the volume groups this run created.
xs_rollback_vgs() {
    local i
    for ((i = 0; i < ${#TS_HOST_IPS[@]}; i++)); do
        [[ "${XS_VG_MADE[$i]:-}" == "1" ]] || continue
        log_warning "Removing linstor_group from $(ts_host_label "$i")..."
        ts_exec "${TS_HOST_IPS[$i]}" "vgremove -f linstor_group && pvremove -ff -y ${XS_DISKS[$i]}" 2>&1 | tr -d '\r' || true
    done
}

# The install itself. The ordering follows the XCP-ng manual route: packages on
# every host, LVM on every host with disks, then one SR.
xs_do_install() {
    local n=${#TS_HOST_IPS[@]} i order=() out

    # Workers first, the master last: restarting it drops what the others wait on.
    for ((i = 0; i < n; i++)); do [[ $i -ne $TS_MASTER_IDX ]] && order+=("$i"); done
    order+=("$TS_MASTER_IDX")

    for i in "${order[@]}"; do
        log_info "Installing the XOSTOR packages on $(ts_host_label "$i")..."
        out=$(ts_exec "${TS_HOST_IPS[$i]}" "yum install -y xcp-ng-release-linstor && yum install -y xcp-ng-linstor && modprobe drbd" 2>&1 | tr -d '\r') || {
            log_error "Package install failed on $(ts_host_label "$i"):"
            echo "$out" | tail -15
            return 1
        }
    done

    for i in "${order[@]}"; do
        log_info "Restarting the toolstack on $(ts_host_label "$i")..."
        ts_exec "${TS_HOST_IPS[$i]}" "xe-toolstack-restart" >/dev/null 2>&1 || true
        if [[ $i -eq $TS_MASTER_IDX ]]; then
            xs_wait_xapi 180 || {
                log_error "The pool master did not come back after the toolstack restart."; return 1
            }
        fi
    done

    XS_VG_MADE=()
    for ((i = 0; i < n; i++)); do
        [[ -n "${XS_DISKS[$i]:-}" ]] || continue
        log_info "Creating linstor_group on $(ts_host_label "$i") (${XS_DISKS[$i]})..."
        local cmd="pvcreate -y ${XS_DISKS[$i]} && vgcreate linstor_group ${XS_DISKS[$i]}"
        XS_VG_MADE[i]=1
        if [[ "$XS_PROVISIONING" == "thin" ]]; then
            cmd+=" && lvcreate -l 100%FREE -T linstor_group/thin_device"
        fi
        out=$(ts_exec "${TS_HOST_IPS[$i]}" "$cmd" 2>&1 | tr -d '\r') || {
            log_error "LVM setup failed on $(ts_host_label "$i"):"
            echo "$out" | tail -10
            xs_rollback_vgs
            return 1
        }
    done

    local group="linstor_group"
    [[ "$XS_PROVISIONING" == "thin" ]] && group="linstor_group/thin_device"
    log_info "Creating the XOSTOR storage repository '${XS_SR_NAME}'..."
    out=$(dom0_exec "xe sr-create type=linstor shared=true name-label='${XS_SR_NAME}' device-config:group-name=${group} device-config:redundancy=${XS_REPLICATION} device-config:provisioning=${XS_PROVISIONING}" 2>&1 | tr -d '\r') || {
        log_error "sr-create failed:"
        echo "$out" | tail -15
        xs_rollback_vgs
        return 1
    }
    XS_SR_UUID=$(tail -1 <<<"$out")
    log_success "Created ${XS_SR_NAME} (${XS_SR_UUID})."
}

xs_op_install() {
    local n i
    XS_DISKS=()
    XS_VG_MADE=()
    xs_preflight || return 1
    n=${#TS_HOST_IPS[@]}

    echo ""
    echo "  * XOSTOR creation in XO needs a licence that only XOA provides. This script copies"
    echo "    the manual steps instead. Vates does not support that for XO from sources, and it"
    echo "    has not been run on a real pool. Use a lab pool."
    echo -n "  Type yes to go on: "
    local reply
    read -t 300 -r reply </dev/tty || {
        log_error "Input timeout"; exit 1
    }
    [[ "$reply" == "yes" ]] || {
        log_info "Cancelled."; return 0
    }

    deploy_choose "Provisioning" \
        "thin|Thin (LVM thin pool; snapshots, space used on demand)" \
        "thick|Thick (plain LVM; space reserved up front)"
    XS_PROVISIONING="$DEPLOY_CHOICE"

    for ((i = 0; i < n; i++)); do xs_pick_disks "$i"; done
    local with_disks=0
    for ((i = 0; i < n; i++)); do [[ -n "${XS_DISKS[$i]:-}" ]] && with_disks=$((with_disks + 1)); done
    if ((with_disks == 0)); then
        log_error "No disk was chosen on any host."
        return 1
    fi

    local ropts=() r
    for r in 1 2 3; do
        ((r <= with_disks)) && ropts+=("${r}|${r} cop$([[ $r -eq 1 ]] && echo y || echo ies) of every volume")
    done
    deploy_choose "Replication (cannot be changed after the SR exists)" "${ropts[@]}"
    XS_REPLICATION="$DEPLOY_CHOICE"
    if ((XS_REPLICATION == 1)); then
        log_warning "Replication 1 keeps a single copy: losing one disk loses that data."
    fi

    deploy_read_validated "Storage repository name" '^.+$' "XOSTOR" XS_SR_NAME xs_valid_name

    echo ""
    echo "  About to set up XOSTOR (${XS_PROVISIONING}, ${XS_REPLICATION} replica(s)) as '${XS_SR_NAME}':"
    for ((i = 0; i < n; i++)); do
        echo "    $(ts_host_label "$i"): ${XS_DISKS[$i]:-no disk (diskless)}"
    done
    echo "  The disks above will be ERASED."
    ts_typed_confirm "Type WIPE to erase them and continue:" "WIPE" || {
        log_info "Cancelled. Nothing was changed."; return 0
    }

    xs_ha_off || return 1
    local rc=0
    xs_do_install || rc=$?
    xs_ha_restore

    if ((rc != 0)); then
        log_error "XOSTOR setup did not finish. Packages that were installed stay installed."
        return 1
    fi
    echo ""
    log_info "Checking the result..."
    xs_op_status || return 1
    local attached
    attached=$(dom0_xe "pbd-list sr-uuid=${XS_SR_UUID} currently-attached=false params=host-uuid --minimal" 2>/dev/null) || attached="?"
    if [[ -n "$attached" ]]; then
        log_warning "The SR is not plugged on every host (unplugged on: ${attached})."
    else
        log_success "XOSTOR is plugged on every host."
    fi
}

# The XOSTOR sub-menu: the main menu's XOSTOR entry lands here. Shown before
# anything connects, so choosing Back costs nothing.
xostor_menu() {
    xs_precheck || return 0

    deploy_choose "XOSTOR * (unsupported for XO from sources, lab pools only)" \
        "install|Install XOSTOR on a pool of 3-7 hosts (erases the disks you pick)" \
        "status|Status of the LINSTOR nodes, resources and storage pools (read only)" \
        "back|Back"
    local action="$DEPLOY_CHOICE"
    [[ "$action" == "back" ]] && return 0

    ts_connect_pool || return 0

    case "$action" in
        install) xs_op_install ;;
        status) xs_op_status ;;
        *)
            log_error "Unknown XOSTOR action: $action"; return 1
            ;;
    esac
}

# ============================================================================
# Cloud-init VM Templates
#
# Builds XCP-ng VM templates from the distributions' own published cloud
# images, so a pool running XO from sources gets the same "pick a template,
# fill in the form, deploy" workflow that XOA's Hub provides.
#
# The Hub itself cannot be unlocked here: its catalogue is served by Vates and
# the `cloud.*` API backing it is not part of the open-source tree, so the Hub
# page is inert on a sources install no matter what the client is told. This
# builds the equivalent from upstream instead -- the images come from Debian,
# Ubuntu and friends directly, which means no third-party redistribution and a
# version the operator can pin.
#
# A template is not a file that can be copied in. It is a VM object whose disk
# has been prepared and which is then flagged as a template, so building one
# means importing the image, booting it once to install the guest tools, and
# scrubbing the machine-specific state the clone must not inherit. The boot is
# the slow part and the reason this is not instant: XCP-ng's guest agent has to
# be installed *inside* the image for XO to report a VM's IP address, and no
# amount of API work does that from outside.
# ============================================================================

# Catalogue of buildable templates. Each entry is:
#   key|display name|codename|image URL|default user|prep function|disk GiB|firmware
#
# The URL points at the distribution's own mirror. Checksums are not pinned
# here: every origin in this list publishes a checksum file beside the image,
# and deploy_verify_image_checksum reads it at build time, so a new upstream
# release is picked up without this table having to be edited. Which file and
# which algorithm is derived from the URL rather than declared here -- see
# deploy_checksum_source.
#
# ---------------------------------------------------------------------------
# Field 7: disk size, in GiB, optional
# ---------------------------------------------------------------------------
#
# The template's own disk. Left empty, a row gets TPL_DEFAULT_DISK_GB, which is
# sized for the 3 GiB Debian images. It is a per-row field because the images
# are not all the same size and a single global number cannot serve both: the
# figure has to clear the image's *virtual* size, and raising it for everyone
# inflates every VM cloned from every template, since a clone starts at the
# template's size unless the operator asks for more.
#
# Read the virtual size, not the download. A qcow2 is compressed and sparse, so
# the published file is far smaller than the disk it expands to -- Ubuntu 24.04
# is a 596 MiB download that becomes a 3.5 GiB disk. `qemu-img info` reports
# both; the "virtual size" line is the one that has to fit.
#
# Rows are kept in ascending order -- by distribution name, then by release --
# because this array is the menu's running order, drawn top to bottom exactly as
# written here. A new entry goes in its sorted position, not on the end.
#
# ---------------------------------------------------------------------------
# Field 8: boot firmware, optional
# ---------------------------------------------------------------------------
#
# Only the API build path reads this, and only because it has no way to work it
# out for itself. The SSH path decides firmware by reading the imported disk's
# partition table for an EFI system partition -- the right way round, since
# whether an image is UEFI-bootable is a property of that image -- but that
# needs block access to the VDI, and no XO endpoint exposes one.
#
# So a row may declare `uefi` or `bios` here for the API path to use. Left
# empty it defaults to uefi, which is correct for every entry but Alpine: the
# others all ship an ESP alongside a BIOS boot partition, so a VM created from
# them boots either way. Alpine's image is BIOS-only and says `bios` here. The
# way to find out which an image is remains reading the disk -- either by
# building it once over SSH, or with `qemu-img`/`fdisk` on the downloaded
# image.
#
# A row that sets field 8 and wants the default disk leaves field 7 empty
# ("...|tpl_prep_x||bios"), so every row has seven or eight fields.
#
# ---------------------------------------------------------------------------
# Placeholder rows: prep function "-"
# ---------------------------------------------------------------------------
#
# A row whose prep function field is a single "-" is a *planned* template, not
# a buildable one. It is drawn in the menu as "Coming Soon..." and cannot be
# ticked; tpl_build_one refuses it too, so nothing reaches a build even if a
# selection were constructed some other way. tpl_is_placeholder is the one
# place that decision is made.
#
# No row currently uses it -- every entry in the catalogue below is buildable.
# The mechanism stays for the case of adding a distribution whose image has not
# yet been read: the row can land with "-" so the menu answers "is my
# distribution going to be here?" before the code that builds it exists.
#
# Three things a new non-Debian entry needs, all solved generically rather than
# per-distribution:
#
#   1. Image format. Debian publishes raw; everyone else publishes qcow2. The
#      import writes the file into a VDI over XAPI's raw endpoint, so a qcow2
#      would land as a qcow2 *file* on the disk and the VM would not boot.
#      Solved: deploy_import_vdi_staged converts a non-raw image to raw on the
#      pool master with qemu-img before the import. Note this needs the
#      *staged* path -- there is nothing to convert in a stream -- so a qcow2
#      row cannot fall back to streaming when /var/tmp is short.
#   2. Checksum format. Solved: deploy_checksum_source picks the sums file and
#      the algorithm from the image's own URL, and deploy_verify_image_checksum
#      parses either of the two shapes those files come in -- coreutils'
#      "<hash>  <file>" (Debian, Ubuntu, AlmaLinux) or the BSD tag
#      "SHA256 (<file>) = <hash>" (CentOS Stream, Rocky). The shape is not a
#      property of the family: AlmaLinux and CentOS Stream both publish a file
#      called CHECKSUM and disagree on what goes in it, which is why the parse
#      is tried both ways rather than selected by origin. Fedora publishes the
#      BSD tag shape too, but under a name carrying the release and compose
#      rather than a fixed one, so it is the origin that made the filename
#      derived instead of constant -- see deploy_checksum_source. Rocky matches
#      CentOS Stream on all three releases. Alpine publishes a third shape, a
#      per-image "<image>.sha512" holding only the digest, read only when the
#      sums file is named for the image being checked.
#   3. Guest preparation. tpl_prep_debian is apt-based, and Ubuntu shares it.
#      Confirmed rather than assumed: Ubuntu packages xe-guest-utilities (which
#      Debian 13 does not), so there both the ISO path and the apt fallback
#      work. tpl_prep_rhel is the dnf counterpart and serves the RHEL rebuilds
#      -- AlmaLinux, CentOS Stream and Rocky, all releases. All three Fedora entries
#      have their own, tpl_prep_fedora: install.sh does not recognise Fedora
#      and refuses, so its guest tools come from the documented -d/-m override,
#      the ISO tarball, or Fedora's own package -- the tiers linux_util's
#      installer already uses. Alpine has its own, tpl_prep_alpine: no bash,
#      no systemd, and guest tools from its own apk package, since the ISO's
#      install.sh is a bash script that does not know Alpine.
#
# Version coverage below is deliberate: current supported releases only.
# Ubuntu is the LTS line (interim releases are nine-month lifespans and would
# be stale before a template built from one was retired). Fedora carries its
# two supported releases. The RHEL rebuilds carry 8/9/10, matching what their
# mirrors publish today. Alpine carries the newest stable branch that has a
# cloud image published.
#
# ---------------------------------------------------------------------------
# Pick the variant with a full kernel, not the "cloud" one
# ---------------------------------------------------------------------------
#
# Debian publishes genericcloud and generic side by side, identical in size and
# nearly identical in name. They do not ship the same kernel -- read out of the
# images themselves:
#
#   genericcloud  vmlinuz-6.12.107+deb13-cloud-amd64
#   generic       vmlinuz-6.12.107+deb13-amd64
#
# The cloud kernel is trimmed for headless virtual machines and leaves out the
# framebuffer and DRM drivers a graphical console needs. A VM built from it runs
# perfectly -- boots, gets an IP, runs the guest agent -- and its console in XO
# is unreadable garbage from the first frame, worst under UEFI. Nothing reports
# an error, because nothing has failed.
#
# So this table uses generic. The equivalent trap exists for other
# distributions under other names; when adding an image, check what kernel it
# carries rather than taking the most cloud-sounding filename.
#
# ---------------------------------------------------------------------------
# Adding an image: boot firmware is decided from the disk, not from this table
# ---------------------------------------------------------------------------
#
# Nothing about firmware is declared here, and nothing should be. After the
# build boot, tpl_disk_supports_uefi reads the imported disk's GPT and looks for
# an EFI system partition; tpl_seal_template then publishes the template as UEFI
# when one is present and as BIOS when it is not. XO's New VM form offers that
# as its "Boot firmware" default, so it is what an operator gets without opening
# advanced settings.
#
# UEFI is preferred wherever the image supports it -- it is required for Secure
# Boot and a vTPM, and the cloud images that ship an ESP ship a BIOS boot
# partition beside it, so choosing BIOS in the dropdown still produces a working
# VM. The reverse is not true: UEFI firmware with no bootloader to load does not
# fall back to BIOS, it fails to boot.
#
# So a new entry needs no firmware decision made for it, and none should be
# hardcoded. Two things worth knowing when adding one:
#
#   - Judge from the disk, never from the distribution. Whether an image is
#     UEFI-bootable is a property of that image, and vendors ship BIOS-only and
#     UEFI-capable variants under similar names.
#   - Early boot output can render as coloured noise under UEFI and then correct
#     itself once the kernel takes over the framebuffer. That is normal and is
#     not evidence of a failed boot -- XO's own Hub templates do the same thing.
#     Do not read a garbled console as a missing ESP.
TPL_CATALOG=(
    # 10 GiB, not the 4 GiB default. Every image in this family is a 10 GiB
    # virtual disk -- read off `qemu-img info`'s "virtual size" for all three
    # AlmaLinux releases, both CentOS Stream releases and all three Rocky Linux
    # releases. That is the figure the VDI has to clear, and it is a property of
    # the image, not of the download: AlmaLinux 8 is a 1.55 GiB download and
    # AlmaLinux 10 a 0.48 GiB one, and both expand to the same 10 GiB.
    #
    # XO's own Hub lists its AlmaLinux 9 template at exactly 10 GiB, which
    # agrees. Its AlmaLinux 8 entry says 4 GiB, but that is an image pinned at
    # 8.5 from 2021; the current 8.10 image is not that image, so the smaller
    # figure does not transfer. Do not size these from the Hub card.
    #
    # No EOL gate on AlmaLinux 8: it is supported until 2029-05-31, which is
    # years outside the one-year horizon that would warrant one. Its image
    # being frozen at the final 8.10 point release is not the same thing as
    # the distribution being near end of life.
    "almalinux8|AlmaLinux 8|8|https://repo.almalinux.org/almalinux/8/cloud/x86_64/images/AlmaLinux-8-GenericCloud-latest.x86_64.qcow2|almalinux|tpl_prep_rhel|10"
    "almalinux9|AlmaLinux 9|9|https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2|almalinux|tpl_prep_rhel|10"
    "almalinux10|AlmaLinux 10|10|https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2|almalinux|tpl_prep_rhel|10"
    # Alpine Linux 3.24, the newest stable branch with a cloud image published
    # (3.25's releases/cloud directory is still empty). Every point below was
    # read off generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2 itself:
    #
    #   - The bios variant, not the uefi one. The build boot always runs under
    #     BIOS (see tpl_create_build_vm), so a UEFI-only image would never
    #     finish its preparation. This image has no partition table at all:
    #     the whole disk is one ext4 filesystem with syslinux in its boot
    #     sector, so there is no ESP and the template is published as BIOS.
    #     Field 8 says `bios` because the API path cannot read the disk.
    #   - A 200 MiB virtual disk, so the 4 GiB default (field 7 left empty)
    #     clears it many times over. With no partition, cloud-init's growpart
    #     has nothing to grow; its resizefs grows the filesystem to the disk.
    #   - alpine, from the image's /etc/cloud/cloud.cfg
    #     (system_info.default_user.name), with lock_passwd: False and shell
    #     /bin/ash -- there is no bash in the image.
    #   - The virt kernel builds in Xen's block and network front-ends, so it
    #     boots on XCP-ng with no initramfs change.
    #   - The point release is in the filename and Alpine publishes no
    #     "latest" name, so a newer 3.24 image means editing this URL.
    "alpine324|Alpine Linux 3.24|3.24|https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2|alpine|tpl_prep_alpine||bios"
    # Both CentOS Stream rows: 10 GiB for the same reason as the AlmaLinux rows
    # above, read off `qemu-img info`'s "virtual size" -- 9 downloads as
    # 1.19 GiB and 10 as 1.00 GiB, and both expand to the same 10 GiB.
    #
    # cloud-user, not centos: read out of each image's own /etc/cloud/cloud.cfg,
    # where system_info.default_user.name says so on both releases.
    #
    # No firmware field on either. Both GPTs carry an EFI system partition
    # alongside a BIOS boot partition -- read off the images' partition tables
    # -- so tpl_disk_supports_uefi finds the ESP and publishes them as UEFI,
    # which is the default this field would have set anyway. Confirmed on a
    # real pool for 9: templates built from it boot under both BIOS and UEFI.
    #
    # 10 has three partitions to 9's four -- it carries no separate /boot --
    # which changes nothing here: the ESP is what is looked for, and the build
    # never assumes a partition count.
    "centos9|CentOS Stream 9|9-stream|https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2|cloud-user|tpl_prep_rhel|10"
    "centos10|CentOS Stream 10|10-stream|https://cloud.centos.org/centos/10-stream/x86_64/images/CentOS-Stream-GenericCloud-10-latest.x86_64.qcow2|cloud-user|tpl_prep_rhel|10"
    "debian12|Debian 12 (Bookworm)|bookworm|https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.raw|debian|tpl_prep_debian|"
    "debian13|Debian 13 (Trixie)|trixie|https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.raw|debian|tpl_prep_debian|"
    # 5 GiB, not the 4 GiB default: read off `qemu-img info`'s "virtual size"
    # for this image -- a 556 MiB download that expands to a 5 GiB disk, so the
    # default would not clear it at all.
    #
    # fedora, not cloud-user: read out of the image's own
    # /etc/cloud/cloud.cfg, where system_info.default_user.name says so.
    #
    # tpl_prep_fedora, not the RHEL rebuilds' script. Fedora's guest tools do
    # not come from the ISO the way theirs do: install.sh does not recognise
    # Fedora and refuses, and Fedora packages xe-guest-utilities-latest in its
    # own updates repository, which tpl_prep_rhel does not touch. Its prep
    # script is therefore separate rather than a shared one with a branch in it,
    # so the AlmaLinux, CentOS Stream and Rocky path is not touched.
    # cloud-utils-growpart is present, its sshd carries the Include line, and
    # SELINUX is enforcing -- all read off the image.
    #
    # No firmware field: the GPT carries an EFI system partition alongside a
    # BIOS boot partition -- read off the image's partition table -- so
    # tpl_disk_supports_uefi finds the ESP and publishes it as UEFI.
    #
    # The root filesystem is btrfs with subvolumes, unlike every other row
    # here. Nothing in the build reads the filesystem -- the import is
    # block-level and growpart works on the partition -- so this changes
    # nothing, but it is why mounting the image by offset alone shows
    # subvolumes rather than /etc.
    "fedora43|Fedora 43|43|https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2|fedora|tpl_prep_fedora|5"
    # Fedora 44: read the same way as 43 and identical on every point that
    # matters -- default user fedora, lock_passwd: True, sshd carrying the
    # Include line, SELINUX enforcing, and the same 5 GiB virtual size off
    # `qemu-img info`. xe-guest-utilities-latest, cloud-init and
    # cloud-utils-growpart are all present in its repositories.
    #
    # Its partition table has three entries to 43's four -- no separate /boot,
    # so root is partition 3 -- which changes nothing here: the ESP is what
    # tpl_disk_supports_uefi looks for and the build never assumes a partition
    # count.
    "fedora44|Fedora 44|44|https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2|fedora|tpl_prep_fedora|5"
    # Fedora 45: read the same way as 44 and identical on every point that
    # matters -- default user fedora, lock_passwd: True, sshd carrying the
    # Include line, SELINUX enforcing, cloud-utils-growpart present, and the
    # same 5 GiB virtual size off `qemu-img info`. Its GPT has the same three
    # partitions as 44 (BIOS boot, EFI system partition, btrfs root), so it is
    # published as UEFI the same way. xe-guest-utilities-latest, cloud-init and
    # cloud-utils-growpart are all in its repositories. The published
    # Fedora-Cloud-45-1.4-x86_64-CHECKSUM digest matched the image downloaded.
    "fedora45|Fedora 45|45|https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2|fedora|tpl_prep_fedora|5"
    # Rocky Linux 8, 9 and 10: same family as AlmaLinux and CentOS Stream, so all
    # three run the same tpl_prep_rhel rather than a copy. Every point below was
    # read off the GenericCloud image itself -- 8.10, 9.8 and 10.2:
    #
    #   - 10 GiB virtual disk on all three, not the 4 GiB default -- `qemu-img
    #     info` "virtual size" off each qcow2 header (downloads are 1.92, 0.60
    #     and 0.51 GiB, all expanding to 10 GiB).
    #   - rocky on all three, from each image's /etc/cloud/cloud.cfg
    #     (system_info.default_user.name), with lock_passwd: True, so
    #     tpl_prep_rhel's cloud.cfg.d drop-in is what keeps the shipped password
    #     login working on a clone.
    #   - sshd differs by release, and tpl_prep_rhel already handles both: 8's
    #     OpenSSH ships neither the Include line nor /etc/ssh/sshd_config.d
    #     (like AlmaLinux 8), so the script edits sshd_config directly; 9 and 10
    #     ship both, so it drops a file in.
    #   - No firmware field: each GPT carries an EFI system partition -- a vfat
    #     /boot/efi in the image's fstab, /boot/efi/EFI/rocky populated -- so
    #     tpl_disk_supports_uefi finds the ESP and publishes UEFI, the default
    #     this field would have set anyway.
    #
    # 8 is confirmed on Nick's pool (built, cloned, boots UEFI, guest agent
    # 7.30.0-18, gets an IP). 9 and 10 have not been built on a pool yet -- the
    # one open question is whether the guest-tools ISO's install.sh recognises
    # el9/el10 with no -d/-m override, which it did for el8.
    "rockylinux8|Rocky Linux 8|8|https://dl.rockylinux.org/pub/rocky/8/images/x86_64/Rocky-8-GenericCloud-Base.latest.x86_64.qcow2|rocky|tpl_prep_rhel|10"
    "rockylinux9|Rocky Linux 9|9|https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2|rocky|tpl_prep_rhel|10"
    "rockylinux10|Rocky Linux 10|10|https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2|rocky|tpl_prep_rhel|10"
    # Deprecated: free support for 22.04 ends 2027-04-30, so this entry is
    # scheduled to go on 2027-06-01. Kept in the list until then so the menu
    # says so rather than the row silently vanishing.
    #
    # No disk override: this image expands to 2.2 GiB, comfortably inside the
    # 4 GiB default and smaller than either later release. The figure is per
    # image, not per distribution -- taking 24.04's 6 GiB as "what Ubuntu needs"
    # would inflate every VM cloned from this one for no reason.
    "ubuntu2204|Ubuntu 22.04 LTS (Jammy)|jammy|https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img|ubuntu|tpl_prep_debian|"
    # 6 GiB, not the 4 GiB default: the qcow2 is a 596 MiB download that expands
    # to a 3.5 GiB disk, so the default would leave almost no margin. Read off
    # `qemu-img info`'s "virtual size", which is the figure the VDI must clear.
    "ubuntu2404|Ubuntu 24.04 LTS (Noble)|noble|https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img|ubuntu|tpl_prep_debian|6"
    # 6 GiB for the same reason as 24.04: an 823 MiB download that expands to
    # the same 3.5 GiB disk.
    "ubuntu2604|Ubuntu 26.04 LTS (Resolute)|resolute|https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img|ubuntu|tpl_prep_debian|6"
)

# Where the guest tools ISO lives. Every XCP-ng host ships this SR; the ISO
# inside it is what installs the guest agent, and its absence is the one
# failure that leaves a template XO cannot report an IP for.
TPL_TOOLS_ISO_NAME="guest-tools.iso"

# Default sizing for the template itself. These are what the New VM form is
# pre-filled with; the operator overrides them per VM at creation time, so they
# are starting points rather than limits.
TPL_DEFAULT_RAM_GB=2
TPL_DEFAULT_VCPUS=2

# The floor for static-min, separate from the RAM figure above.
#
# static-min is the smallest XAPI would shrink a guest to if ballooning were
# ever enabled; it is not the memory a VM gets, which is dynamic-min/max. Set
# to 1 GiB to match the VMs already on the pool -- they run 1 GiB against a
# much larger dynamic allocation -- rather than to the template's own RAM,
# which pinned all four figures together and left no headroom below.
#
# Only the SSH path can set this: XO's API accepts memoryMin and discards it,
# so an API-built template keeps the base template's 128 MiB. Either way the
# operator can change it at or after VM creation.
TPL_STATIC_MIN_GB=1

# The template's own disk. cloud-init's growpart expands the filesystem to fill
# whatever the operator asks for at deploy time, so this only has to hold the
# image.
#
# It was 8 GiB, on the belief that a VDI sized close to the image left the raw
# import "no margin" and made it fail. That was wrong, and it came from the same
# mistaken reading that treated a correctly imported sparse disk as an empty
# one. XO's own Hub template for this image is 3,223,322,624 bytes against a
# 3,221,225,472-byte image -- about two megabytes of headroom -- and imports
# fine.
#
# 4 GiB keeps a real margin over the current 3 GiB images without inflating
# every VM cloned from the template, since a clone starts at the template's size
# unless the operator asks for more. Sized in GiB rather than to the image so a
# slightly larger upstream release does not silently start failing; if an image
# ever approaches this, the number moves.
#
# This is the *default*, not the only value: an image that needs more says so in
# its catalogue row's seventh field rather than pushing this number up for
# everyone. Ubuntu's images expand to 3.5 GiB and take that route.
TPL_DEFAULT_DISK_GB=4

# State for the build in progress, cleared between templates.
TPL_VM_UUID=""
TPL_ROOT_VDI=""
TPL_CIDATA_VDI=""
TPL_CIDATA_ISO=""
TPL_SSH_KEY=""
TPL_BUILD_STARTED="false"
# The guest agent's version, observed while the build VM was still running.
# XAPI clears PV-drivers-version when the domain goes away, so it cannot be
# read after the preparation boot powers the VM off.
TPL_AGENT_SEEN=""

# --- Catalogue helpers ------------------------------------------------------

# Field n of a catalogue row, 1-indexed.
tpl_field() {
    local row="$1" n="$2"
    cut -d'|' -f"$n" <<<"$row"
}

# True when a row is a placeholder -- a planned template with no build behind
# it yet. Marked by a prep function of "-", because that is the field a real
# row cannot do without: a placeholder is precisely an entry with nothing to
# run inside the guest.
#
# Kept as a function rather than an inline test so the menu, the builder and
# the tests all decide it the same way. Both callers matter: the menu is what
# stops an operator selecting one, and tpl_build_one is what stops a selection
# built any other way from reaching a download.
tpl_is_placeholder() {
    [[ "$(tpl_field "$1" 6)" == "-" ]]
}

# The next row the cursor should land on, skipping placeholders.
#
# Arguments: current index, step (-1 up / 1 down), row count. Prints the index.
#
# Placeholders are drawn but cannot be ticked, so stopping on one gives the
# operator a cursor position where SPACE does nothing -- and with most of the
# catalogue currently unbuildable, it means scrolling through a run of a dozen
# inert rows to reach the next real one. Skipping them makes the arrow keys
# move between the entries that can actually be selected.
#
# Wraps in both directions, like the plain arithmetic it replaces. The loop is
# bounded by the row count rather than by finding a match, so a catalogue of
# nothing but placeholders returns the starting index instead of spinning
# forever -- that cannot happen today, but a menu that hangs is a much worse
# failure than one whose cursor does not move.
tpl_next_selectable() {
    local cur="$1" step="$2" count="$3"
    local i idx=$cur
    for ((i = 0; i < count; i++)); do
        idx=$(((idx + step + count) % count))
        if ! tpl_is_placeholder "${TPL_CATALOG[$idx]}"; then
            printf '%s' "$idx"
            return 0
        fi
    done
    printf '%s' "$cur"
}

# Find a catalogue row by its key. Prints the row, or nothing when unknown.
tpl_row_for_key() {
    local want="$1" row
    for row in "${TPL_CATALOG[@]}"; do
        [[ "$(tpl_field "$row" 1)" == "$want" ]] && {
            printf '%s\n' "$row"; return 0
        }
    done
    return 1
}

# --- Template existence -----------------------------------------------------

# The name a built template carries. Kept in one function because both the
# build and the "already present" check have to agree on it exactly, and a
# mismatch would rebuild a template that already exists on every run.
tpl_template_name() {
    local display="$1"
    printf '%s Cloud-init' "$display"
}

# True when a template of this name is already on the pool. Checked before
# building rather than after, so a re-run costs one `xe` call instead of a
# download and a boot.
tpl_template_exists() {
    local name="$1" found
    found=$(dom0_xe "template-list name-label='${name}' params=uuid --minimal" 2>/dev/null | tr -d '\r')
    [[ -n "$found" ]]
}

# --- Guest preparation scripts ---------------------------------------------
#
# One function per distribution family, emitting the script that runs *inside*
# the guest on its single boot. These do the work that cannot be done from the
# outside: install the guest agent, then scrub the identity the clone must
# generate fresh.
#
# Every one of them must end by powering the VM off. The build waits for the
# VM to halt as its signal that preparation finished, so a script that returns
# without shutting down hangs the build until the timeout.

# Emit the in-guest preparation script for Debian and derivatives.
#
# The guest tools come from the ISO rather than apt. Debian 13 has no
# xe-guest-utilities package -- the apt path fails with "unable to locate", and
# silently, because cloud-init does not abort a failed package install -- so
# the ISO is the only route that works there. It is also the route XCP-ng's own
# documentation gives.
tpl_prep_debian() {
    local user="$1"
    # The heredoc is quoted so the guest script is emitted verbatim -- nothing
    # in it should be expanded by this shell. The one value that does have to
    # be substituted is the account name, done here rather than by unquoting
    # the heredoc and risking every $ in the script expanding too.
    cat <<'PREP_EOF' | sed "s/__TPL_USER__/${user}/g"
#!/bin/bash
# Prepares a cloud image for use as an XCP-ng template. Runs once, inside the
# guest, then powers the VM off.
exec > /var/log/xo-template-prep.log 2>&1
set -x

export DEBIAN_FRONTEND=noninteractive

# --- guest tools ---
# From the ISO: the distro package does not exist on every release, and when it
# is missing apt fails without stopping cloud-init, which produces a template
# that looks fine and never reports an IP.
install_guest_tools() {
    local mnt=/mnt
    if ! mountpoint -q "$mnt" && mount /dev/cdrom "$mnt" 2>/dev/null; then
        if [[ -f "$mnt/Linux/install.sh" ]]; then
            bash "$mnt/Linux/install.sh" -n
            umount "$mnt" 2>/dev/null || true
            return 0
        fi
        umount "$mnt" 2>/dev/null || true
    fi
    # Fallback for images whose release does package it.
    apt-get install -y xe-guest-utilities || true
}
install_guest_tools

# --- cloud-init and disk growth ---
# growroot is what lets the operator ask for a bigger disk than the image at
# deploy time and have the filesystem actually fill it.
apt-get update -qq || true
apt-get install -y cloud-init cloud-initramfs-growroot || true

# --- shipped login ---
# The template carries a known password so a freshly deployed VM is reachable
# without the operator having to supply a cloud-config first. This matches how
# the equivalent Hub templates behave; anyone wanting key-only access supplies
# ssh_authorized_keys at VM creation and can lock the password afterwards.
echo "__TPL_USER__:__TPL_USER__" | chpasswd
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/99-xo-template.conf

# --- scrub machine identity ---
# Everything below this line exists so that clones do not share an identity.
# Skipping any of it produces VMs that collide on the network: a shared
# machine-id breaks DHCP leases and systemd journals, and shared host keys mean
# every VM presents the same SSH fingerprint.
cloud-init clean --logs --seed
rm -rf /var/lib/cloud/instances /var/lib/cloud/instance
rm -f /var/log/cloud-init.log /var/log/cloud-init-output.log
truncate -s 0 /etc/machine-id
truncate -s 0 /var/lib/dbus/machine-id 2>/dev/null || true
find /etc/ssh -type f -name 'ssh_host_*' -delete
# The build's temporary key was installed by cloud-init for the default user
# (and for root, behind a "log in as" prefix). Remove it so the template does
# not carry an entry for a key generated on the build machine.
sed -i '/xo template build (temporary)/d' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true
# The build gave this VM the hostname "xo-template-build" from the prep drive.
# Clear it so the template ships no hostname: each clone then takes its own
# from cloud-init or DHCP instead of inheriting the build VM's name.
truncate -s 0 /etc/hostname
hostnamectl set-hostname "" 2>/dev/null || true
apt-get clean
rm -f /root/.bash_history /home/*/.bash_history

# The build watches for the VM to halt. This must be the last thing that runs.
shutdown -h now
PREP_EOF
}

# Emit the in-guest preparation script for the RHEL rebuilds.
#
# Deliberately not tpl_prep_debian, and not a copy of it: the two differ in
# package manager, in where the guest tools come from, and in what has to be
# scrubbed. Do not add a third for Rocky -- it is the same family and the same
# script, and a per-distro copy is how one of them silently stops getting
# fixes. The catalogue rows point every RHEL-family entry here, AlmaLinux and
# CentOS Stream alike.
#
# The guest tools come from the ISO, for a stronger reason than on Debian:
# Emit the in-guest preparation script for the RHEL rebuilds.
#
# Deliberately not tpl_prep_debian, and not a copy of it: the two differ in
# package manager, in where the guest tools come from, and in what has to be
# scrubbed. Do not add a third for Rocky -- it is the same family and the same
# script, and a per-distro copy is how one of them silently stops getting
# fixes. The catalogue rows point every RHEL-family entry here, AlmaLinux and
# CentOS Stream alike.
#
# The guest tools are installed from the ISO for every row here, with no
# per-distro branch and no package fallback attempted. AlmaLinux 8/9/10 and
# CentOS Stream 9/10 package xe-guest-utilities nowhere -- checked against base
# repos and EPEL. Rocky 8's EPEL does carry xe-guest-utilities-latest, but
# routing it through the same ISO path as the rest keeps this one function, so
# the row does not depend on that package. If the ISO is not attached the build
# fails rather than shipping a template that never reports an IP.
tpl_prep_rhel() {
    local user="$1"
    # Quoted heredoc for the same reason as the Debian path: the guest script
    # is emitted verbatim and only the account name is substituted.
    cat <<'PREP_EOF' | sed "s/__TPL_USER__/${user}/g"
#!/bin/bash
# Prepares a cloud image for use as an XCP-ng template. Runs once, inside the
# guest, then powers the VM off.
exec > /var/log/xo-template-prep.log 2>&1
set -x

# --- guest tools ---
# ISO only, no package fallback -- see tpl_prep_rhel's header for why. If the
# ISO is not attached the template will not report an IP, and that has to be
# visible in the log rather than silently skipped.
install_guest_tools() {
    local mnt=/mnt
    if ! mountpoint -q "$mnt" && mount /dev/cdrom "$mnt" 2>/dev/null; then
        if [[ -f "$mnt/Linux/install.sh" ]]; then
            bash "$mnt/Linux/install.sh" -n
            umount "$mnt" 2>/dev/null || true
            return 0
        fi
        umount "$mnt" 2>/dev/null || true
    fi
    echo "WARNING: guest-tools ISO not found; template will not report an IP"
    return 1
}
install_guest_tools || true

# --- cloud-init and disk growth ---
# cloud-utils-growpart is this family's equivalent of Debian's
# cloud-initramfs-growroot: it is what lets an operator ask for a bigger disk
# at deploy time and have the filesystem actually fill it. Present in
# appstream on 8, 9 and 10 -- checked, not assumed.
dnf install -y cloud-init cloud-utils-growpart || true

# --- shipped login ---
# Same rationale as the Debian path: a known password so a freshly deployed VM
# is reachable before the operator supplies a cloud-config.
echo "__TPL_USER__:__TPL_USER__" | chpasswd

# A drop-in only works where sshd reads one. AlmaLinux 8 ships neither the
# sshd_config.d directory nor the Include line that pulls it in -- its OpenSSH
# predates both -- so a drop-in written there is silently ignored and the
# template ends up refusing password logins with nothing in the log to say
# why. 9 and 10 do ship both. Checked on all three rather than assumed, so
# this edits the main file when there is no working include, and drops a file
# in when there is.
if grep -q '^Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null; then
    mkdir -p /etc/ssh/sshd_config.d
    printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/99-xo-template.conf
else
    sed -i 's/^[[:space:]]*#*[[:space:]]*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    grep -q '^PasswordAuthentication yes' /etc/ssh/sshd_config \
        || printf '\nPasswordAuthentication yes\n' >> /etc/ssh/sshd_config
fi

# Setting the password above is not enough on its own. Every image in this
# family declares lock_passwd: True for its default user -- read out of the
# AlmaLinux and CentOS Stream images' own cloud.cfg -- and cloud-init's user
# module re-locks that account on *every* boot ("Default locking down the
# account", cloudinit/distros/__init__.py). A clone therefore came up with the
# password set here already locked, and password login failed however sshd was
# configured.
#
# Written as a drop-in under cloud.cfg.d rather than by editing cloud.cfg,
# because a drop-in survives a cloud-init package update and does not depend on
# the shipped file's exact indentation. The merge is a deep one -- verified on
# cloud-init 23.4 (AlmaLinux 8) and 25.2 (Fedora), where the image's own
# default_user name survives and only these keys change -- so this must not be
# rewritten as a whole-block replacement.
#
# ssh_pwauth is set here too, for completeness rather than necessity: the sshd
# configuration above already decides this on these images. Setting both means
# neither mechanism has to be the one that holds.
#
# This is a shipped-login convenience and is meant to be replaced: install your
# own SSH keys and lock the password again, or supply ssh_authorized_keys at VM
# creation and never use it.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-xo-template-login.cfg <<'CLOUDCFG_EOF'
# Written by the XO template build. Ships a usable password login on first
# boot; remove this file once you have installed your own SSH keys.
system_info:
  default_user:
    lock_passwd: False
ssh_pwauth: True
CLOUDCFG_EOF

# --- SELinux ---
# Enforcing by default in this family, unlike Debian. Relabel on next boot:
# the files written above were created without the contexts SELinux expects,
# and an unlabelled sshd_config.d drop-in is exactly the kind of thing that
# leaves a clone refusing logins with nothing obvious in the log.
touch /.autorelabel

# --- scrub machine identity ---
# Everything below this line exists so that clones do not share an identity.
cloud-init clean --logs --seed
rm -rf /var/lib/cloud/instances /var/lib/cloud/instance
rm -f /var/log/cloud-init.log /var/log/cloud-init-output.log
truncate -s 0 /etc/machine-id
truncate -s 0 /var/lib/dbus/machine-id 2>/dev/null || true
find /etc/ssh -type f -name 'ssh_host_*' -delete
# The build's temporary key was installed by cloud-init for the default user
# (and for root, behind a "log in as" prefix). Remove it so the template does
# not carry an entry for a key generated on the build machine.
sed -i '/xo template build (temporary)/d' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true
# The build gave this VM the hostname "xo-template-build" from the prep drive.
# Clear it so the template ships no hostname: each clone then takes its own
# from cloud-init or DHCP instead of inheriting the build VM's name.
truncate -s 0 /etc/hostname
hostnamectl set-hostname "" 2>/dev/null || true

# Drop the network config anaconda/cloud-init left behind. On this family a
# baked-in NetworkManager connection carries the build VM's MAC and DHCP
# client-id, which a clone then reuses -- two VMs, one lease.
rm -f /etc/sysconfig/network-scripts/ifcfg-e* 2>/dev/null || true
find /etc/NetworkManager/system-connections -type f -delete 2>/dev/null || true

dnf clean all
rm -rf /var/cache/dnf
rm -f /root/.bash_history /home/*/.bash_history

# The build watches for the VM to halt. This must be the last thing that runs.
shutdown -h now
PREP_EOF
}
# Emit the in-guest preparation script for Fedora.
#
# Separate from tpl_prep_rhel on purpose, and not a refactor of it: the RHEL
# rebuilds' script is proven and stays exactly as it is. The two differ only in
# the guest-tools step, but that step is the whole reason Fedora failed, and
# sharing it would mean editing the path AlmaLinux and CentOS Stream already
# build on. Do not merge them.
#
# Everything else here is the same work the RHEL script does, for the same
# reasons documented there: dnf, SELinux relabel, sshd drop-in, NetworkManager
# scrub, machine-identity scrub.
#
# The guest-tools step follows linux_util's installer
# (lib/installers/xen_guest_utilities.sh), which already solved this:
#
#   1. ISO with "-d fedora -m <major>". install.sh recognises Debian, CentOS,
#      RHEL, SLES and Ubuntu by name and refuses anything else, which is what
#      Fedora hits. XCP-ng documents -d/-m for exactly that case, and
#      linux_util passes the distribution's own id -- "-d fedora", reserving
#      "-d rhel" for the RHEL derivatives.
#      https://docs.xcp-ng.org/vms/#linux-guest-tools
#   2. The tgz on the ISO, unpacked into /etc and /usr by hand. The documented
#      manual route for a distribution install.sh will not serve.
#   3. Fedora's own package. Fedora ships xe-guest-utilities-latest in its
#      updates repository, built from the same upstream -- note the "-latest"
#      suffix, since the bare name finds nothing. XCP-ng's docs send Fedora to
#      a package rather than the ISO, though they name EPEL, which has no
#      Fedora branch.
#
# Each tier is checked by looking for xe-daemon on disk rather than trusting an
# exit status, and the service is enabled and started after a package install
# because the package does not enable it.
tpl_prep_fedora() {
    local user="$1"
    # Quoted heredoc for the same reason as the other paths: the guest script
    # is emitted verbatim and only the account name is substituted.
    cat <<'PREP_EOF' | sed "s/__TPL_USER__/${user}/g"
#!/bin/bash
# Prepares a cloud image for use as an XCP-ng template. Runs once, inside the
# guest, then powers the VM off.
exec > /var/log/xo-template-prep.log 2>&1
set -x

# --- guest tools ---
guest_tools_present() {
    command -v xe-daemon >/dev/null 2>&1 \
        || [ -x /usr/sbin/xe-daemon ] \
        || [ -x /usr/bin/xe-daemon ]
}

enable_guest_service() {
    systemctl enable xe-linux-distribution.service 2>/dev/null || true
    systemctl start xe-linux-distribution.service 2>/dev/null || true
}

install_guest_tools() {
    local mnt=/mnt
    local did major tgz tmp

    did=$(. /etc/os-release 2>/dev/null && echo "$ID")
    major=$(. /etc/os-release 2>/dev/null && echo "${VERSION_ID%%.*}")

    if ! mountpoint -q "$mnt" && mount /dev/cdrom "$mnt" 2>/dev/null; then
        # Tier 1: the ISO installer, told what it is looking at.
        if [ -f "$mnt/Linux/install.sh" ] && [ -n "$did" ] && [ -n "$major" ]; then
            bash "$mnt/Linux/install.sh" -n -d "$did" -m "$major" || true
            if guest_tools_present; then
                umount "$mnt" 2>/dev/null || true
                return 0
            fi
        fi

        # Tier 2: the tgz on the ISO, unpacked by hand.
        tgz=$(find "$mnt/Linux/" -name 'xe-guest-utilities_*_all.tgz' 2>/dev/null | head -1)
        if [ -n "$tgz" ]; then
            tmp=$(mktemp -d /tmp/xe-guest-tools-XXXXXX)
            if tar -xzf "$tgz" -C "$tmp" 2>/dev/null; then
                [ -d "$tmp/etc" ] && cp -a "$tmp/etc/." /etc/ 2>/dev/null || true
                [ -d "$tmp/usr" ] && cp -a "$tmp/usr/." /usr/ 2>/dev/null || true
                systemctl daemon-reload 2>/dev/null || true
            fi
            rm -rf "$tmp"
            if guest_tools_present; then
                enable_guest_service
                umount "$mnt" 2>/dev/null || true
                return 0
            fi
        fi

        umount "$mnt" 2>/dev/null || true
    fi

    # Tier 3: Fedora's own package.
    dnf install -y xe-guest-utilities-latest 2>/dev/null \
        || dnf install -y xe-guest-utilities 2>/dev/null \
        || true
    if guest_tools_present; then
        enable_guest_service
        return 0
    fi

    echo "WARNING: guest tools not installed; template will not report an IP"
    return 1
}
install_guest_tools || true

# --- cloud-init and disk growth ---
# cloud-utils-growpart is what lets an operator ask for a bigger disk at deploy
# time and have the filesystem actually fill it. Present on Fedora 43.
dnf install -y cloud-init cloud-utils-growpart || true

# --- shipped login ---
# A known password so a freshly deployed VM is reachable before the operator
# supplies a cloud-config.
echo "__TPL_USER__:__TPL_USER__" | chpasswd

# Fedora 43 ships sshd_config.d and the Include line that reads it -- checked
# on the image itself -- so the drop-in is the branch taken. The else arm is
# kept for a release that changes its mind.
if grep -q '^Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null; then
    mkdir -p /etc/ssh/sshd_config.d
    printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/99-xo-template.conf
else
    sed -i 's/^[[:space:]]*#*[[:space:]]*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    grep -q '^PasswordAuthentication yes' /etc/ssh/sshd_config \
        || printf '\nPasswordAuthentication yes\n' >> /etc/ssh/sshd_config
fi

# Setting the password above is not enough on its own. The image's cloud.cfg
# declares lock_passwd: True for its default user, and cloud-init's user module
# re-locks that account on *every* boot -- "Default locking down the account"
# in cloudinit/distros/__init__.py -- so a clone would come up with the
# password we just set already locked, and password login would fail however
# sshd is configured.
#
# Written as a drop-in under cloud.cfg.d rather than by editing cloud.cfg,
# because a drop-in survives a cloud-init package update and does not depend on
# the exact indentation of the shipped file. Later files win, so the 99- prefix
# puts this after the image's own configuration.
#
# ssh_pwauth is set here too, for completeness rather than necessity: the sshd
# drop-in above already wins on this image, because Fedora's Include sits near
# the top of sshd_config and sshd takes the first value it reads, ahead of the
# line cloud-init writes further down. Setting both means neither mechanism has
# to be the one that holds.
#
# This is the shipped-login convenience the other templates have, and it is
# meant to be replaced: install your own SSH keys and lock the password again,
# or supply ssh_authorized_keys at VM creation and never use it.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-xo-template-login.cfg <<'CLOUDCFG_EOF'
# Written by the XO template build. Ships a usable password login on first
# boot; remove this file once you have installed your own SSH keys.
system_info:
  default_user:
    lock_passwd: False
ssh_pwauth: True
CLOUDCFG_EOF

# --- SELinux ---
# Enforcing on Fedora. Relabel on next boot: the files written above were
# created without the contexts SELinux expects, and an unlabelled sshd drop-in
# is exactly the kind of thing that leaves a clone refusing logins.
touch /.autorelabel

# --- scrub machine identity ---
# Everything below this line exists so that clones do not share an identity.
cloud-init clean --logs --seed
rm -rf /var/lib/cloud/instances /var/lib/cloud/instance
rm -f /var/log/cloud-init.log /var/log/cloud-init-output.log
truncate -s 0 /etc/machine-id
truncate -s 0 /var/lib/dbus/machine-id 2>/dev/null || true
find /etc/ssh -type f -name 'ssh_host_*' -delete
# The build's temporary key was installed by cloud-init for the default user
# (and for root, behind a "log in as" prefix). Remove it so the template does
# not carry an entry for a key generated on the build machine.
sed -i '/xo template build (temporary)/d' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true
# The build gave this VM the hostname "xo-template-build" from the prep drive.
# Clear it so the template ships no hostname: each clone then takes its own
# from cloud-init or DHCP instead of inheriting the build VM's name.
truncate -s 0 /etc/hostname
hostnamectl set-hostname "" 2>/dev/null || true

# A baked-in NetworkManager connection carries the build VM's MAC and DHCP
# client-id, which a clone then reuses -- two VMs, one lease.
find /etc/NetworkManager/system-connections -type f -delete 2>/dev/null || true

dnf clean all
rm -rf /var/cache/dnf
rm -f /root/.bash_history /home/*/.bash_history

# The build watches for the VM to halt. This must be the last thing that runs.
shutdown -h now
PREP_EOF
}

# Emit the in-guest preparation script for Alpine Linux.
#
# Its own function, not a branch in another, because almost nothing carries
# over: Alpine has no bash, no systemd and no dnf or apt. Every point here was
# read off the 3.24 cloud image rather than assumed:
#
#   - POSIX sh, not bash. The image has busybox ash and nothing else, so a
#     "#!/bin/bash" script would never start and the build would wait out its
#     full timeout. The "shell: /bin/bash" in the shared cloud-config does no
#     harm: Alpine's cloud-init creates the account with /bin/sh whatever it
#     is asked for (seen on a boot of the image with that cloud-config).
#   - Guest tools from Alpine's own package, xe-guest-utilities in the
#     community repository (enabled in the image), with its OpenRC service
#     added to the default runlevel and started so the agent reports during
#     this boot. The ISO is still attached by the build but not used: its
#     install.sh is a bash script that recognises Debian, CentOS, RHEL, SLES
#     and Ubuntu, and its tarball carries systemd units.
#   - poweroff, not shutdown. Busybox ships no shutdown command.
#   - doas, not sudo. The image has doas and no sudo, so the sudo rule in the
#     build's cloud-config does nothing here; a doas.d rule gives the account
#     the same password-free root the other templates ship.
#   - dhcpcd keeps a DUID in /var/lib/dhcpcd and its configuration sends it as
#     the client id, so a clone carrying the build VM's DUID asks for the build
#     VM's lease. Removed with the rest of the identity.
#   - /etc/hostname goes back to "localhost", what the image shipped, rather
#     than empty: OpenRC's hostname service reads that file at boot.
#   - sshd reads sshd_config.d (the Include line is there), so the drop-in
#     works. The image's cloud.cfg says ssh_pwauth: false, which cloud-init
#     applies to sshd_config on a clone's first boot; the drop-in is read
#     first and wins, and the cloud.cfg.d file below says True as well.
tpl_prep_alpine() {
    local user="$1"
    # Quoted heredoc for the same reason as the other paths: the guest script
    # is emitted verbatim and only the account name is substituted.
    cat <<'PREP_EOF' | sed "s/__TPL_USER__/${user}/g"
#!/bin/sh
# Prepares a cloud image for use as an XCP-ng template. Runs once, inside the
# guest, then powers the VM off.
exec > /var/log/xo-template-prep.log 2>&1
set -x

# --- guest tools ---
# Alpine's own package; see tpl_prep_alpine's header for why not the ISO.
# Checked by looking for xe-daemon rather than trusting apk's exit status, and
# a missing agent is written to the log rather than silently skipped.
apk update || true
apk add xe-guest-utilities || true
if [ -x /usr/sbin/xe-daemon ]; then
    rc-update add xe-guest-utilities default || true
    rc-service xe-guest-utilities start || true
else
    echo "WARNING: guest tools not installed; template will not report an IP"
fi

# --- shipped login ---
# A known password so a freshly deployed VM is reachable before the operator
# supplies a cloud-config.
echo "__TPL_USER__:__TPL_USER__" | chpasswd
mkdir -p /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/99-xo-template.conf

# Alpine ships no sudo, so a cloud-config's "sudo:" line for its own user
# (written to /etc/sudoers.d by cloud-init) would do nothing. The real package
# makes that line work as it does on the other templates.
apk add sudo || echo "WARNING: sudo not installed; cloud-config sudo: lines will not work"
# The image has no /bin/bash and /etc/shells lists only sh and ash, so an
# account whose cloud-config says "shell: /bin/bash" (as the other templates'
# do) is refused at login. Install it so one cloud-config works everywhere.
apk add bash || echo "WARNING: bash not installed; accounts with shell /bin/bash cannot log in"

# The equivalent of the other templates' NOPASSWD sudo rule.
mkdir -p /etc/doas.d
printf 'permit nopass __TPL_USER__\n' > /etc/doas.d/99-xo-template.conf
chmod 0600 /etc/doas.d/99-xo-template.conf

# The image already leaves the default user unlocked; written anyway, so the
# shipped login does not depend on the next image keeping that default. Remove
# this file once you have installed your own SSH keys.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-xo-template-login.cfg <<'CLOUDCFG_EOF'
# Written by the XO template build. Ships a usable password login on first
# boot; remove this file once you have installed your own SSH keys.
system_info:
  default_user:
    lock_passwd: False
ssh_pwauth: True
CLOUDCFG_EOF

# --- scrub machine identity ---
# Everything below this line exists so that clones do not share an identity.
cloud-init clean --logs --seed
rm -rf /var/lib/cloud/instances /var/lib/cloud/instance
rm -f /var/log/cloud-init.log /var/log/cloud-init-output.log
# Plain redirections and globs, not truncate or find -delete: those are
# busybox build options, and the shell's own forms need nothing.
if [ -f /etc/machine-id ]; then
    : > /etc/machine-id
fi
rm -f /etc/ssh/ssh_host_*
# The build's temporary key was installed by cloud-init for the default user
# (and for root, behind a "log in as" prefix). Remove it so the template does
# not carry an entry for a key generated on the build machine.
sed -i '/xo template build (temporary)/d' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true
# The build gave this VM the hostname "xo-template-build" from the prep drive.
# Put back the image's own "localhost" so each clone takes its name from
# cloud-init or DHCP instead of inheriting the build VM's.
printf 'localhost\n' > /etc/hostname
# dhcpcd's DUID, lease and secret: a clone reusing them asks for the build
# VM's lease.
rm -rf /var/lib/dhcpcd/* /etc/dhcpcd.duid /etc/dhcpcd.secret 2>/dev/null || true

rm -rf /var/cache/apk/*
rm -f /root/.ash_history /home/*/.ash_history

# The build watches for the VM to halt. This must be the last thing that runs.
poweroff
PREP_EOF
}

# Decide whether a VDI actually holds a disk image, by reading its first sector.
#
# This replaces a check on physical-utilisation, which cannot answer the
# question: on a thin SR that number is allocated blocks, and XAPI imports raw
# images with vhd-tool's --prezeroed on anything that is not lvm/lvmoiscsi/
# lvmohba, so zero blocks are skipped rather than written. A correctly imported
# cloud image can therefore allocate a few kilobytes and be entirely intact.
#
# The disk is read over XAPI's /export_raw_vdi endpoint with a ranged GET.
# There is no `xe vdi-attach` -- VDI.attach is an API call the CLI does not
# expose -- and attaching to dom0 would in any case have to be undone before
# the VBD could be plugged into the build VM. A range request touches nothing
# and transfers one kilobyte.
#
# Every image in the catalogue is a whole-disk image, so sector 0 carries either
# an MBR (the 0x55AA signature at offset 510) or a protective MBR in front of a
# GPT ("EFI PART" at offset 512). Absence of both means nothing usable landed.
# Alpine's image has no partition table, but its sector 0 is syslinux's boot
# sector, which carries the same 0x55AA signature -- read off the image -- so
# it passes the same check.
tpl_disk_has_partition_table() {
    local vdi="$1"
    local vdi_ref sig=""

    if ! vdi_ref=$(deploy_vdi_ref "$vdi"); then
        # Inconclusive, not failed: refusing a build over a check that could
        # not run is the mistake this function exists to undo.
        log_warning "  could not resolve the disk to verify it; skipping the check."
        return 0
    fi

    # The read must be capped on the pool master, not by asking politely for a
    # range. /export_raw_vdi has no Range handling at all (export_raw_vdi.ml
    # answers a plain 200 and streams the whole disk), so `curl -r 0-1023`
    # is ignored and the entire VDI comes back -- 8 GiB, expanded about
    # three-and-a-half times by `od`, into a command substitution. Bash tries to
    # hold the result in a single string and segfaults. `head -c` in front of od
    # bounds it at one kilobyte, and closing the pipe stops curl at once.
    #
    # od rather than xxd: xxd is not on a stock XCP-ng dom0.
    sig=$(dom0_exec "curl -sk -f --max-time 120 \
        '$(deploy_export_url "${vdi_ref}")' \
        2>/dev/null | head -c 1024 | od -An -tx1 -v | tr -d ' \n'")

    if ((${#sig} < 1040)); then
        log_warning "  could not read the disk to verify it; skipping the check."
        return 0
    fi

    # MBR signature 0x55AA lives at offset 510, i.e. hex characters 1020..1023.
    [[ "${sig:1020:4}" == "55aa" ]] && return 0

    # A GPT disk still carries a protective MBR, so the check above normally
    # catches it; this covers an image written with a bare GPT header.
    # "EFI PART" == 4546492050415254, at offset 512 (hex characters 1024..).
    [[ "${sig:1024:16}" == "4546492050415254" ]] && return 0

    return 1
}
# Decide which boot firmware a template should advertise, by looking for an EFI
# system partition on the disk that was actually imported.
#
# This is not a property of the distribution, it is a property of the image, and
# the two do not track each other: an image can be perfectly good and still have
# nothing for UEFI firmware to load. So it is read off the disk rather than
# assumed, per image, every build. If a future catalogue entry ships a BIOS-only
# image, it gets a BIOS template without anyone having to remember to say so.
#
# UEFI is preferred when the disk supports it. It is what XO's own Hub templates
# end up being used as, it is required for Secure Boot and a vTPM, and the
# images that carry an ESP carry a BIOS boot partition beside it -- so an
# operator who wants BIOS still gets a working VM by choosing it in the same
# dropdown. When no ESP is present the template must say bios: UEFI firmware
# with no bootloader to load does not fall back, it simply fails to boot.
#
# GPT is read from the disk over the same export the partition-table check uses.
# The partition array starts at LBA 2 by default and each entry is 128 bytes,
# and a partition's type is the first 16 bytes as a mixed-endian GUID. The ESP
# type is C12A7328-F81F-11D2-BA4B-00A0C93EC93B, which on the wire is the byte
# sequence 28732AC11FF8D211BA4B00A0C93EC93B.
#
# Reading only the first sectors is what produced a wrong answer once already:
# a 32 KiB window truncates the 16 KiB partition array often enough to miss the
# ESP entirely and report an image as BIOS-only when it is not. 40 KiB covers
# LBA 2 through the whole 128-entry array with room to spare.
TPL_ESP_GUID_LE="28732ac11ff8d211ba4b00a0c93ec93b"

tpl_disk_supports_uefi() {
    local vdi="$1"
    local vdi_ref sig=""

    deploy_vdi_ref "$vdi" >/dev/null 2>&1 || return 1
    vdi_ref=$(deploy_vdi_ref "$vdi")

    sig=$(dom0_exec "curl -sk -f --max-time 180 \
        '$(deploy_export_url "${vdi_ref}")' \
        2>/dev/null | head -c 40960 | od -An -tx1 -v | tr -d ' \n'")

    # No GPT at all means no ESP. "EFI PART" at offset 512.
    [[ "${sig:1024:16}" == "4546492050415254" ]] || return 1

    # The partition array is scanned as a whole rather than entry by entry:
    # the type GUID is at a fixed offset inside each 128-byte entry, but a
    # substring search over the array finds it wherever the entry sits, and the
    # GUID is long enough that a false positive is not a practical concern.
    [[ "$sig" == *"${TPL_ESP_GUID_LE}"* ]]
}

tpl_find_tools_iso() {
    # Exact name only. Pools accumulate "Old version of guest-tools.iso"
    # alongside the current one, and a substring match would return several
    # uuids -- which `vm-cd-insert cd-name=` then rejects as ambiguous.
    local vdi
    vdi=$(dom0_xe "vdi-list name-label='${TPL_TOOLS_ISO_NAME}' params=uuid --minimal" 2>/dev/null | tr -d '\r' | cut -d',' -f1)
    printf '%s' "$vdi"
}

# Attach the guest tools ISO to a VM.
#
# The base template provisions no CD drive, so there is nothing for
# `vm-cd-insert` to insert into -- it has to be created first. Attaching the
# VDI by uuid rather than by name also sidesteps the duplicate-name problem
# entirely.
#
# Takes the VM uuid rather than reading TPL_VM_UUID, because both the template
# builder and the deploy path attach the same ISO the same way. Device 3 is
# free in both: each uses 0 for the root disk and 1 for its config drive.
tpl_attach_tools_iso() {
    local vm_uuid="$1" vdi="$2"

    # An empty CD VBD. `type=CD mode=RO` with no VDI is how xe models a drive
    # with no disc in it; `vbd-insert` then loads one.
    local cd_vbd
    cd_vbd=$(dom0_xe "vbd-create vm-uuid=${vm_uuid} device=3 type=CD mode=RO" 2>/dev/null | tr -d '\r')
    if [[ -z "$cd_vbd" ]]; then
        return 1
    fi

    dom0_xe "vbd-insert uuid=${cd_vbd} vdi-uuid=${vdi}" >/dev/null 2>&1
}

# Generate the throwaway SSH key the preparation boot authorises.
#
# ONE implementation, called by both build paths. Do not inline a second
# ssh-keygen: the removal-then-check below is not boilerplate, it is the fix
# for a real bug, and a copy that omits either half reintroduces it silently.
#
# Removed first, and the result checked. ssh-keygen refuses to write over an
# existing key -- it asks "Overwrite (y/n)?" and, with no answer available,
# exits 1 without generating anything. On a multi-template run the path is the
# same every time, so every build after the first hit that: the failure went to
# /dev/null, its exit status was never tested, and the build carried on and
# baked the *previous* template's key into this template's config drive.
# Nothing reported an error, because nothing looked.
#
# Both halves matter. Removing the old key stops the collision; checking the
# status means that if key generation ever fails for some other reason -- no
# entropy, a full disk, a read-only workdir -- the build stops here rather than
# continuing towards a config drive with no key in it.
#
# Prints the public key. The private half's path is NOT set here: callers
# capture this with $( ), which runs it in a subshell, so an assignment made in
# the body dies with that subshell and leaves the caller pointing at nothing.
# tpl_ssh_key_path builds the path instead, so the one spelling of it is shared
# by this function and by every caller that needs to read the key afterwards.
tpl_ssh_key_path() {
    printf '%s' "${DEPLOY_WORKDIR}/tpl_key"
}

# Preserve the current build key for a VM that a failed build is about to
# leave running "for inspection".
#
# The key tpl_build_ssh_key generates lives under DEPLOY_WORKDIR and is
# deliberately ephemeral: tpl_build_ssh_key deletes it at the start of the
# *next* build in the same multi-template run, and tpl_cleanup's EXIT trap
# shreds and removes it (and the rest of DEPLOY_WORKDIR) when this script
# exits -- both of which happen before an operator reading "left running for
# inspection" ever gets a chance to use it. Copied here, once, into its own
# directory outside DEPLOY_WORKDIR so neither the next build nor the exit
# trap can take it first.
#
# Prints the copied private key's path, or nothing if the copy failed --
# callers fall back to naming the log file alone.
tpl_save_inspection_key() {
    local src="$TPL_SSH_KEY"
    [[ -n "$src" && -f "$src" ]] || return 0
    local dir
    dir=$(mktemp -d --tmpdir xo-template-inspect-XXXXXX 2>/dev/null) || return 0
    if ! cp "$src" "${dir}/tpl_key" 2>/dev/null; then
        rm -rf "$dir"
        return 0
    fi
    chmod 600 "${dir}/tpl_key"
    printf '%s' "${dir}/tpl_key"
}

tpl_build_ssh_key() {
    local TPL_SSH_KEY
    TPL_SSH_KEY=$(tpl_ssh_key_path)
    rm -f "${TPL_SSH_KEY}" "${TPL_SSH_KEY}.pub"
    if ! ssh-keygen -t ed25519 -N "" -C "xo template build (temporary)" \
        -f "${TPL_SSH_KEY}" >/dev/null 2>&1; then
        log_error "  could not generate the temporary build key at ${TPL_SSH_KEY}."
        return 1
    fi
    local pubkey
    pubkey=$(<"${TPL_SSH_KEY}.pub")
    printf '%s' "${pubkey%$'\n'}"
}

# The cloud-init document that prepares a build VM.
#
# ONE implementation, called by both build paths -- the SSH path writes it to
# an ISO it builds locally, the API path hands the same text to XO, which
# builds the drive itself. Do not write a second copy for a new path: the two
# must produce byte-identical guests, and a duplicate drifts the moment either
# is edited. That is not hypothetical -- this function exists because there
# were two copies, and only one of them would have received the next fix.
#
# The prep script is embedded rather than fetched. A build that reaches out to
# a git host mid-run fails on an air-gapped pool and silently changes behaviour
# when the remote does, neither of which belongs in something that produces a
# golden image.
#
# Arguments: default user, prep function name, public key.
tpl_cloud_config() {
    local user="$1" prep_fn="$2" pubkey="$3"
    printf '#cloud-config\n'
    printf 'users:\n'
    printf '  - name: %s\n' "$user"
    printf '    sudo: ALL=(ALL) NOPASSWD:ALL\n'
    printf '    shell: /bin/bash\n'
    printf '    lock_passwd: false\n'
    printf '    ssh_authorized_keys:\n'
    printf '      - %s\n' "$pubkey"
    printf 'write_files:\n'
    printf '  - path: /root/xo-template-prep.sh\n'
    printf "    permissions: '0755'\n"
    printf '    content: |\n'
    "$prep_fn" "$user" | sed 's/^/      /'
    printf 'runcmd:\n'
    printf '  - [ /root/xo-template-prep.sh ]\n'
}

# Build the cloud-init drive that drives the single preparation boot.
#
# This is not the config drive the operator's VMs get -- theirs comes from XO
# at creation time. This one exists only to run the prep script once, and is
# destroyed before the template is sealed so no trace of it is inherited.
tpl_build_prep_drive() {
    local row="$1"
    local user prep_fn
    user=$(tpl_field "$row" 5)
    prep_fn=$(tpl_field "$row" 6)

    local dir="${DEPLOY_WORKDIR}/tpl-cidata"
    rm -rf "$dir"
    mkdir -p "$dir"

    # A throwaway key so the build can reach the guest if it has to be
    # diagnosed. It lives under DEPLOY_WORKDIR and dies with it -- unless a
    # failed build leaves the VM running for inspection, in which case
    # tpl_save_inspection_key copies it out first. See that function.
    #
    # Removed first, and the result checked. ssh-keygen refuses to write over an
    # existing key -- it asks "Overwrite (y/n)?" and, with no answer available,
    # exits 1 without generating anything. On a multi-template run the path was
    # the same every time, so every build after the first hit that: the failure
    # went to /dev/null, its exit status was never tested, and the build carried
    # on and baked the *previous* template's key into this template's config
    # drive. Nothing reported an error, because nothing looked.
    #
    # Both halves matter. Removing the old key stops the collision; checking the
    # status means that if key generation ever fails for some other reason --
    # no entropy, a full disk, a read-only workdir -- the build stops here
    # rather than continuing towards a config drive with no key in it.
    # Assigned here, not inside tpl_build_ssh_key: that is captured with $( ),
    # so anything it sets is confined to the subshell.
    local pubkey
    TPL_SSH_KEY=$(tpl_ssh_key_path)
    pubkey=$(tpl_build_ssh_key) || return 1

    printf 'instance-id: xo-template-build\nlocal-hostname: xo-template-build\n' >"${dir}/meta-data"
    : >"${dir}/network-config"

    # The prep script is embedded rather than fetched. A build that reaches out
    # to a git host mid-run fails on an air-gapped pool and silently changes
    # behaviour when the remote does, neither of which belongs in something
    # that produces a golden image.
    tpl_cloud_config "$user" "$prep_fn" "$pubkey" >"${dir}/user-data"

    # Rebuilt from scratch each time: the path is reused across templates, so a
    # stale ISO left in place would be attached to the next build and hand it
    # the previous template's preparation script.
    local iso="${DEPLOY_WORKDIR}/tpl-cidata.iso"
    rm -f "$iso"
    local iso_rc=0
    if command -v genisoimage >/dev/null 2>&1; then
        genisoimage -quiet -output "$iso" -volid cidata -joliet -rock \
            "${dir}/user-data" "${dir}/meta-data" "${dir}/network-config" || iso_rc=$?
    else
        xorriso -as mkisofs -quiet -o "$iso" -V cidata -J -r \
            "${dir}/user-data" "${dir}/meta-data" "${dir}/network-config" 2>/dev/null || iso_rc=$?
    fi
    # Both the status and the file, because an ISO writer that exits 0 having
    # written nothing usable would otherwise pass. This drive carries the entire
    # preparation; a build that boots without it wastes the full timeout.
    if ((iso_rc != 0)) || [[ ! -s "$iso" ]]; then
        log_error "  could not build the cloud-init drive at ${iso}."
        return 1
    fi
    TPL_CIDATA_ISO="$iso"
}

# Create the VM the template is built from, import the image into it, and boot
# it once so the prep script runs.
tpl_create_build_vm() {
    local row="$1" name="$2"
    local url
    url=$(tpl_field "$row" 4)

    # Field 7 overrides the default disk size for images that need a bigger
    # one. Validated rather than trusted: an empty field is the normal case and
    # means "use the default", but a malformed one would otherwise reach
    # `vdi-create virtual-size=` as a bad value, where it fails with an XAPI
    # error that says nothing about the catalogue row that caused it.
    local disk_gb
    disk_gb=$(tpl_field "$row" 7)
    if [[ ! "$disk_gb" =~ ^[0-9]+$ ]] || ((disk_gb == 0)); then
        disk_gb="$TPL_DEFAULT_DISK_GB"
    fi

    local base
    base=$(dom0_xe "template-list name-label='Other install media' params=uuid --minimal" | tr -d '\r')
    if [[ -z "$base" ]]; then
        log_error "Could not find the 'Other install media' template on this host."
        return 1
    fi

    # Named so it reads as a step in progress rather than a VM someone
    # abandoned: it is visible in XO for the few minutes the preparation boot
    # takes, and on failure it is deliberately left behind for its log.
    TPL_VM_UUID=$(dom0_xe "vm-install template=${base} new-name-label='[building template] ${name}' sr-uuid=${DEPLOY_SR_UUID}" | tr -d '\r')
    if [[ -z "$TPL_VM_UUID" ]]; then
        log_error "Failed to create the build VM."
        return 1
    fi
    TPL_BUILD_STARTED="true"

    # Drop any disk the base template provisioned so device 0 is free.
    local vbd vdi
    for vbd in $(dom0_xe "vbd-list vm-uuid=${TPL_VM_UUID} type=Disk params=uuid --minimal" | tr ',' ' '); do
        [[ -n "$vbd" ]] || continue
        vdi=$(dom0_xe "vbd-param-get uuid=${vbd} param-name=vdi-uuid" 2>/dev/null | tr -d '\r' || echo "")
        dom0_xe "vbd-destroy uuid=${vbd}" >/dev/null 2>&1 || true
        [[ -n "$vdi" && "$vdi" != "<not in database>" ]] && dom0_xe "vdi-destroy uuid=${vdi}" >/dev/null 2>&1 || true
    done

    local mem="${TPL_DEFAULT_RAM_GB}GiB"
    local static_min="${TPL_STATIC_MIN_GB}GiB"

    # A floor above the allocation would be rejected by XAPI's ordering rule,
    # so it is clamped rather than sent as configured.
    ((TPL_STATIC_MIN_GB > TPL_DEFAULT_RAM_GB)) && static_min="$mem"
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} VCPUs-max=${TPL_DEFAULT_VCPUS}" >/dev/null
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} VCPUs-at-startup=${TPL_DEFAULT_VCPUS}" >/dev/null

    # Present the vCPUs as cores on one socket rather than a socket each.
    #
    # The base template leaves cores-per-socket at 1, so a 2-vCPU VM arrives as
    # a two-socket machine. Guests licence and schedule per socket, and every
    # VM on a live pool that was not built from this path has
    # cores-per-socket equal to its vCPU count.
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} platform:cores-per-socket=${TPL_DEFAULT_VCPUS}" >/dev/null 2>&1 || true

    # Viridian is Hyper-V enlightenment, for Windows guests. The
    # "Other install media" base template turns it on, and nothing in this build
    # turned it back off, so every template produced here advertised itself to
    # Linux as a Hyper-V machine. Surveyed against a live pool: the only VMs
    # with viridian enabled are the Windows ones and the ones this script built.
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} platform:viridian=false" >/dev/null 2>&1 || true
    # static-min lower than the rest on purpose -- see TPL_STATIC_MIN_GB.
    # XAPI requires static-max >= dynamic-max >= dynamic-min >= static-min, so
    # a floor below the other three is valid; equal to them is what this used
    # to send.
    dom0_xe "vm-memory-limits-set uuid=${TPL_VM_UUID} static-min=${static_min} dynamic-min=${mem} dynamic-max=${mem} static-max=${mem}" >/dev/null

    # Firmware for the *build*: BIOS, always, whatever the finished template
    # ends up advertising.
    #
    # A UEFI guest writes its boot entries into its own NVRAM on first boot.
    # Building under UEFI would bake this build VM's entries into the template,
    # where they are at best redundant and at worst point at a disk layout the
    # clone does not have. BIOS reads the disk directly and records nothing.
    # tpl_seal_template sets the firmware the operator is offered, after this
    # boot has happened.
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} HVM-boot-policy='BIOS order'" >/dev/null
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} HVM-boot-params:order=cd" >/dev/null

    # A standard VGA device with 8 MiB behind it, in place of the stock 4 MiB
    # cirrus adapter that leaves XO's console at 640x480.
    #
    # Both halves are needed, and 8 is the number. Setting vga=std alone leaves
    # videoram at whatever the base template carried, which is 4 -- checked on a
    # live pool, a template built that way came out std/4 and its UEFI VMs had
    # an unreadable console. 16 is no better: it renders as coloured noise under
    # UEFI. Every working UEFI VM on that pool runs std with 8. XAPI accepts any
    # of these without complaint, so a wrong value fails silently and only shows
    # up on the console.
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} platform:vga=std" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} platform:videoram=8" >/dev/null 2>&1 || true

    log_info "  creating the root disk..."
    TPL_ROOT_VDI=$(dom0_xe "vdi-create sr-uuid=${DEPLOY_SR_UUID} name-label='${name} root' virtual-size=${disk_gb}GiB type=user" | tr -d '\r')
    if [[ ! "$TPL_ROOT_VDI" =~ ^[0-9a-f-]{36}$ ]]; then
        # Anything but a uuid here -- an error string, an empty line -- becomes
        # a malformed import URL further down, where the endpoint accepts the
        # connection, writes a few kilobytes and stops. That failure reads as a
        # sizing problem rather than a bad reference, so it is caught here.
        log_error "  the pool master did not return a disk uuid: ${TPL_ROOT_VDI:-<empty>}"
        return 1
    fi
    dom0_xe "vbd-create vm-uuid=${TPL_VM_UUID} vdi-uuid=${TPL_ROOT_VDI} device=0 bootable=true type=Disk mode=RW" >/dev/null

    log_info "  importing the cloud image (this is the longest step)..."
    log_info "    ${url}"
    if ! deploy_import_vdi_from_url "$TPL_ROOT_VDI" "$url"; then
        log_error "Failed to import the cloud image."
        return 1
    fi

    # Confirm the image actually landed, by reading what is on the disk rather
    # than by how much of it the SR has allocated.
    #
    # physical-utilisation is not a measure of bytes written. On a thin SR it
    # reports allocated blocks, and XAPI imports a raw image with vhd-tool's
    # --prezeroed flag on any SR that is not lvm/lvmoiscsi/lvmohba
    # (sm_fs_ops.ml: must_write_zeroes_into_new_vdi), which skips zero blocks
    # instead of writing them. A cloud image is a partition table, a bootloader
    # and a mostly empty filesystem, so a *correct* import of one allocates
    # almost nothing: the Debian 13 image lands at 19456 bytes on thin NFS, and
    # a Debian cloud image imported by other means sits at 11264 on the same
    # pool. A byte threshold therefore condemns every successful import on thin
    # storage -- which it did, on every run, while the imports were fine.
    #
    # What distinguishes an imported disk from a blank one is its content. The
    # first sector of any of these images carries a partition table, so attach
    # the disk to dom0 and ask for it. That is true regardless of SR type,
    # allocation policy or how sparse the image happens to be.
    if ! tpl_disk_has_partition_table "$TPL_ROOT_VDI"; then
        log_error "  the image import reported success but the disk has no"
        log_error "  partition table, so nothing usable was written to it."
        local vsize sr_uuid sr_type used
        vsize=$(dom0_xe "vdi-param-get uuid=${TPL_ROOT_VDI} param-name=virtual-size" 2>/dev/null | tr -d '\r')
        sr_uuid=$(dom0_xe "vdi-param-get uuid=${TPL_ROOT_VDI} param-name=sr-uuid" 2>/dev/null | tr -d '\r')
        sr_type=$(dom0_xe "sr-param-get uuid=${sr_uuid} param-name=type" 2>/dev/null | tr -d '\r')
        used=$(dom0_xe "vdi-param-get uuid=${TPL_ROOT_VDI} param-name=physical-utilisation" 2>/dev/null | tr -d '\r')
        log_error "  disk ${TPL_ROOT_VDI}"
        log_error "    virtual-size ${vsize:-unknown}, allocated ${used:-unknown}"
        log_error "    SR ${sr_uuid:-unknown} (type ${sr_type:-unknown})"
        log_error "  XAPI logs the import on the pool master:"
        log_error "    ssh ${HOST_USERNAME}@${POOL_MASTER_IP} grep -i vhd-tool /var/log/xensource.log"
        return 1
    fi
    tpl_log_image_imported

    # The prep drive.
    TPL_CIDATA_VDI=$(dom0_xe "vdi-create sr-uuid=${DEPLOY_SR_UUID} name-label='${name} cidata' virtual-size=16MiB type=user" | tr -d '\r')
    if ! deploy_import_vdi_from_file "$TPL_CIDATA_VDI" "$TPL_CIDATA_ISO"; then
        log_error "Failed to import the preparation config drive."
        return 1
    fi
    dom0_xe "vbd-create vm-uuid=${TPL_VM_UUID} vdi-uuid=${TPL_CIDATA_VDI} device=1 type=Disk mode=RO" >/dev/null

    # The guest tools ISO, mounted for the prep script to install from.
    local tools_vdi
    tools_vdi=$(tpl_find_tools_iso)
    if [[ -z "$tools_vdi" ]]; then
        # Fatal rather than a warning. On Debian 13 there is no
        # xe-guest-utilities package for the prep script to fall back to, so
        # without the ISO the build produces a template whose VMs never report
        # an IP -- which looks like success and is discovered much later.
        log_error "  ${TPL_TOOLS_ISO_NAME} was not found on this pool."
        log_error "  It normally lives in the 'XCP-ng Tools' storage repository."
        log_error "  Without it the guest agent cannot be installed and XO would"
        log_error "  never report an IP address for VMs built from this template."
        return 1
    fi

    if ! tpl_attach_tools_iso "$TPL_VM_UUID" "$tools_vdi"; then
        log_error "  could not attach ${TPL_TOOLS_ISO_NAME} to the build VM."
        return 1
    fi

    dom0_xe "vif-create vm-uuid=${TPL_VM_UUID} network-uuid=${DEPLOY_NETWORK_UUID} device=0" >/dev/null

    log_info "  booting once to install the guest agent and scrub machine state..."
    log_info "  (this takes a few minutes and the VM powers itself off when done)"
    dom0_xe "vm-start uuid=${TPL_VM_UUID}" >/dev/null
    return 0
}

# Wait for the preparation boot to finish. The prep script ends in a shutdown,
# so the VM halting is the completion signal -- there is no need to reach into
# the guest, and nothing to reach it over once the host keys are deleted.
# Read the build VM's power state through whichever path this run is using.
#
# The two build paths ask XAPI the same question by different routes -- `xe` on
# dom0, or XO's REST API. Split out so the wait loop below can be ONE loop
# rather than one per path.
tpl_power_state() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        local resp
        resp=$(tpl_api_get "vms/${TPL_VM_UUID}?fields=power_state" 2>/dev/null) || return 1
        tpl_json_field "$resp" "power_state" | tr '[:upper:]' '[:lower:]'
    else
        dom0_xe "vm-param-get uuid=${TPL_VM_UUID} param-name=power-state" 2>/dev/null | tr -d '\r'
    fi
}

# The guest agent's version, if it can be seen. Empty when it cannot.
#
# Only the SSH path can read this: PV-drivers-version is cleared when the
# domain goes away, so it has to be caught mid-boot, and XO's REST API does not
# expose it. That is why it is a *secondary* signal -- see the caller.
tpl_agent_version() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        return 0
    fi
    dom0_xe "vm-param-get uuid=${TPL_VM_UUID} param-name=PV-drivers-version" 2>/dev/null | tr -d '\r'
}

# Wait for the preparation boot to finish. The prep script ends in a shutdown,
# so the VM halting is the completion signal -- there is no need to reach into
# the guest, and nothing to reach it over once the host keys are deleted.
#
# ONE loop for both build paths. It was two, which meant the API copy silently
# lacked the agent observation below and backed off on a different schedule --
# the same wait behaving differently depending on how it connected. Anything
# path-specific belongs in tpl_power_state or tpl_agent_version, not in a
# second copy of this loop.
tpl_wait_for_prep() {
    local timeout="${1:-900}" user="${2:-}"
    local waited=0 interval=15 state=""

    # Wait for the VM to actually start before watching for it to stop.
    #
    # Without this the loop below reads "halted" on its first pass -- XAPI has
    # not necessarily moved the VM out of that state by the time the start
    # returns -- and treats a VM that never booted as a finished preparation.
    # The template then seals with no guest agent installed and no machine
    # state scrubbed, which looks exactly like success.
    local starting=0
    while ((starting < 120)); do
        state=$(tpl_power_state)
        [[ "$state" == "running" ]] && break
        sleep 5
        starting=$((starting + 5))
    done
    if [[ "$state" != "running" ]]; then
        log_error "The build VM did not start (power state: ${state:-unknown})."
        return 1
    fi

    # Watch for the guest agent while the VM is still up.
    #
    # PV-drivers-version is populated by the agent from inside the guest and
    # cleared when the domain goes away, so it cannot be read after the
    # preparation boot -- which deliberately ends with the VM powering itself
    # off. Observing it here, in the poll that is already running, is therefore
    # the only way to see it at all. It is a *secondary* signal: on this pool
    # every halted VM reports it empty, working ones included, and on guest
    # tools that ship the management agent without versioned PV drivers it may
    # never appear even while running. tpl_build_one's check does not depend
    # on it, which is also what lets the API path leave it empty.
    TPL_AGENT_SEEN=""
    local pv=""
    while ((waited < timeout)); do
        state=$(tpl_power_state)
        if [[ -z "$TPL_AGENT_SEEN" && "$state" == "running" ]]; then
            pv=$(tpl_agent_version)
            [[ "$pv" =~ [0-9]+\.[0-9]+ ]] && TPL_AGENT_SEEN="$pv"
        fi
        if [[ "$state" == "halted" ]]; then
            return 0
        fi
        # Poll quickly until the agent has been seen, then back off.
        if [[ -n "$TPL_AGENT_SEEN" ]]; then
            sleep "$interval"
        else
            sleep 5
            waited=$((waited - interval + 5))
        fi
        waited=$((waited + interval))
        if ((waited % 120 == 0)); then
            log_info "    still preparing (${waited}s elapsed)..."
        fi
    done

    log_error "The preparation boot did not finish within ${timeout}s."
    log_error "The VM '${TPL_VM_NAME:-build}' is left running for inspection:"
    log_error "  its prep log is at /var/log/xo-template-prep.log inside the guest."
    local inspect_key
    inspect_key=$(tpl_save_inspection_key)
    if [[ -n "$inspect_key" ]]; then
        log_error "  find its IP in XO, then:"
        log_error "    ssh -i ${inspect_key} ${user:-<user>}@<vm-ip> 'tail -f /var/log/xo-template-prep.log'"
    else
        log_error "  its SSH key could not be preserved for inspection; use XO's console."
    fi
    return 1
}

# Strip the build scaffolding and seal the VM as a template.
tpl_seal_template() {
    local name="$1"

    # The preparation drive must not survive into the template: cloud-init
    # would find a used seed on every clone and skip the operator's own config.
    local vbd
    for vbd in $(dom0_xe "vbd-list vm-uuid=${TPL_VM_UUID} type=Disk params=uuid --minimal" | tr ',' ' '); do
        [[ -n "$vbd" ]] || continue
        local vdi
        vdi=$(dom0_xe "vbd-param-get uuid=${vbd} param-name=vdi-uuid" 2>/dev/null | tr -d '\r' || echo "")
        if [[ "$vdi" == "$TPL_CIDATA_VDI" ]]; then
            dom0_xe "vbd-destroy uuid=${vbd}" >/dev/null 2>&1 || true
            dom0_xe "vdi-destroy uuid=${vdi}" >/dev/null 2>&1 || true
        fi
    done
    TPL_CIDATA_VDI=""

    dom0_xe "vm-cd-eject uuid=${TPL_VM_UUID}" >/dev/null 2>&1 || true

    # The firmware the operator is offered.
    #
    # XO's New VM form takes its "Boot firmware" default straight from the
    # template -- xo-web's new-vm form does
    # `hvmBootFirmware: defined(() => template.boot.firmware, '')`, reading
    # HVM-boot-params:firmware -- so whatever is set here is what someone gets
    # without opening advanced settings. Left unset it reads as BIOS.
    #
    # Which one is right depends on the image, not on the distribution, so it is
    # decided by looking at the disk that was actually imported: UEFI when it
    # carries an EFI system partition, BIOS when it does not. Set after the
    # build boot, which always runs under BIOS, so no NVRAM from this VM is
    # baked into the template.
    if tpl_disk_supports_uefi "$TPL_ROOT_VDI"; then
        dom0_xe "vm-param-set uuid=${TPL_VM_UUID} HVM-boot-params:firmware=uefi" >/dev/null 2>&1 || true
        log_info "  the image carries an EFI system partition; publishing as UEFI."
    else
        dom0_xe "vm-param-set uuid=${TPL_VM_UUID} HVM-boot-params:firmware=bios" >/dev/null 2>&1 || true
        log_info "  the image has no EFI system partition; publishing as BIOS."
    fi

    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} name-label='${name}'" >/dev/null
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} name-description='${TPL_DESCRIPTION}'" >/dev/null

    # XO's VM General tab reads other-config:base_template_name to show what a
    # VM was built from. Left as the scaffolding it happens to have been built
    # on, every VM cloned from this template reports "Other install media"
    # instead of the template the operator actually picked. Cosmetic -- the
    # field only steers behaviour on the PV install path, which an HVM guest
    # never takes -- but it is the field someone reads to answer that question.
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} other-config:base_template_name='${name}'" >/dev/null 2>&1 || true
    dom0_xe "vm-param-set uuid=${TPL_VM_UUID} is-a-template=true" >/dev/null

    return 0
}

# Remove a half-built VM. Called when a build fails partway: the wreckage is a
# VM with a multi-gigabyte disk attached, which is worth clearing rather than
# leaving for the operator to identify and unpick by hand.
tpl_cleanup_failed_build() {
    [[ "$TPL_BUILD_STARTED" == "true" ]] || return 0
    [[ -n "$TPL_VM_UUID" ]] || return 0

    local state
    state=$(dom0_xe "vm-param-get uuid=${TPL_VM_UUID} param-name=power-state" 2>/dev/null | tr -d '\r')
    if [[ "$state" == "running" || "$state" == "paused" ]]; then
        dom0_xe "vm-shutdown --force uuid=${TPL_VM_UUID}" >/dev/null 2>&1 || true
    fi
    # Destroys the VM and every disk that came with it.
    dom0_xe "vm-uninstall --force uuid=${TPL_VM_UUID}" >/dev/null 2>&1 || true

    TPL_VM_UUID=""
    TPL_ROOT_VDI=""
    TPL_CIDATA_VDI=""
    TPL_BUILD_STARTED="false"
}

# ============================================================================
# The API path's implementations of the build steps
#
# The SSH path drives `xe` on dom0; these do the same work over XO's API. They
# are called from the same places, so a build reads the same either way and the
# progress messages, error handling and cleanup are shared.
#
# xo-cli covers what REST does not (see the block above tpl_select_build_method).
# It is invoked with --url and --token on every call rather than relying on a
# stored registration: a build must not depend on, or disturb, whatever the
# operator has already registered xo-cli against.
# ============================================================================

# Run an xo-cli command against the configured XO, printing its output.
tpl_xo_cli() {
    # Handles the XO API token or password: no XO_DEBUG trace inside, see the
    # note at the top of this file.
    local -
    set +x
    local base
    base=$(tpl_api_base_url)

    # The token goes in through a private xo-cli settings file, not the
    # command line. xo-cli takes it only two ways: inside --url
    # ("https://token@xo.company.net/", per its --help) or from the file
    # `xo-cli register` writes. A URL argument is readable by every local user
    # in ps for as long as xo-cli runs. So each call gets its own 0700
    # XDG_CONFIG_HOME holding that file, removed afterwards -- which also
    # leaves alone whatever the operator has registered xo-cli against.
    # (There is no standalone --token for a command invocation: one is read
    # as a positional argument and fails with "invalid arg: <the token>".)
    local cfg_home rc=0
    cfg_home=$(mktemp -d --tmpdir xo-cli-cfg-XXXXXX) || return 1
    chmod 700 "$cfg_home"
    if ! xo_cli_write_config "$cfg_home" "$base" XO_API_TOKEN; then
        rm -rf "$cfg_home"
        echo "could not write a temporary xo-cli configuration"
        return 1
    fi

    # --au (--allowUnauthorized) for the same reason curl gets -k: the common
    # target is an XO with a self-signed certificate.
    XDG_CONFIG_HOME="$cfg_home" xo-cli --au "$@" 2>&1 || rc=$?
    rm -rf "$cfg_home"
    return "$rc"
}

# POST a REST path with a JSON body and print the response.
tpl_api_post() {
    tpl_api_request POST "$1" "${2:-}"
}

# Wait for an asynchronous REST action and print the id it produced.
#
# Actions that create objects answer 202 with {"taskId": "..."} rather than the
# object itself -- verified against a live instance: POST create_vm returns a
# task, and the VM's id appears in that task's `result.id` once its `status`
# reaches "success". Reading the POST body for an id therefore finds none, and
# the build fails claiming XO returned nothing while the VM it asked for is
# being built perfectly well.
#
# Sets TPL_API_TASK_RESULT to the created object's id, and on failure sets
# TPL_API_TASK_ERROR to why.
#
# It returns its id in a global rather than on stdout so that the caller can
# run it in the *current* shell. Called as `id=$(tpl_api_await_task ...)` the
# whole function body runs in a subshell, so every TPL_API_TASK_ERROR it sets
# is discarded when that subshell exits -- and the caller, reading the variable
# it still holds from before the call, reports "unknown error" for a failure
# whose reason XO had stated plainly.
tpl_api_await_task() {
    local task_id="$1" timeout="${2:-300}"
    local waited=0 resp status

    TPL_API_TASK_RESULT=""
    TPL_API_TASK_ERROR=""

    while ((waited < timeout)); do
        resp=$(tpl_api_get "tasks/${task_id}" 2>/dev/null) || true
        status=$(tpl_json_field "$resp" "status")
        case "$status" in
            success)
                # `result` is an object holding the id; tpl_json_field takes
                # the first "id" in the body, and the task's own id comes
                # first, so the result section is isolated before reading it.
                TPL_API_TASK_RESULT=$(printf '%s' "${resp#*\"result\"}" | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
                return 0
                ;;
            failure | cancelled)
                # XO reports a failed task's reason in several shapes depending
                # on what threw: a plain `message`, an XAPI error carried in
                # `result` (whose `code` is the useful part -- and its `message`
                # may be absent entirely), or nothing but the status. Each is
                # tried in turn so the operator sees the most specific one XO
                # actually sent, rather than the bare word "failure".
                TPL_API_TASK_ERROR=$(tpl_json_field "$resp" "message")
                if [[ -z "$TPL_API_TASK_ERROR" ]]; then
                    local result_part="${resp#*\"result\"}"
                    TPL_API_TASK_ERROR=$(tpl_json_field "$result_part" "code")
                    [[ -n "$TPL_API_TASK_ERROR" ]] \
                        && TPL_API_TASK_ERROR="${TPL_API_TASK_ERROR} $(printf '%s' "$result_part" \
                            | sed -n 's/.*"params"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/(\1)/p' | head -1)"
                fi
                [[ -z "${TPL_API_TASK_ERROR// /}" ]] && TPL_API_TASK_ERROR="$status"
                return 1
                ;;
        esac
        sleep 3
        waited=$((waited + 3))
    done

    TPL_API_TASK_ERROR="the task did not finish within ${timeout}s"
    return 1
}

# Pull one JSON string field out of a response.
#
# XO's REST responses are flat enough for this, and a build must not require
# jq on the operator's machine -- the SSH path needs no JSON tooling at all,
# and adding a hard dependency for the API path would be a step backwards.
tpl_json_field() {
    local json="$1" field="$2"
    printf '%s' "$json" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -1
}

# The id of the object in a REST collection whose <field> is exactly <value>.
#
# Separate from tpl_json_id_matching, which greps object text for a substring.
# That is right for "the template called Other install media" and wrong the
# moment a pool holds names that contain one another -- an upgraded host keeps
# "Old version of guest-tools.iso" beside "guest-tools.iso", and a substring
# match takes whichever is listed first, quietly installing guest tools from a
# superseded ISO. XO's own ?filter= is a substring match too, so it cannot
# settle this either; the exactness has to happen here.
#
# Objects are pretty-printed across several lines, so the match is made on the
# whole response with awk tracking the current object rather than by splitting
# on braces.
tpl_json_id_where() {
    tpl_json_field_where "$1" "$2" "$3" id
}

# As above, but returns <want> from the matching object rather than its id.
# Needed because a template's `id` and `uuid` differ and the two are not
# interchangeable -- see tpl_api_create_build_vm.
tpl_json_field_where() {
    local json="$1" field="$2" value="$3" want="${4:-id}"
    printf '%s' "$json" | awk -v f="\"${field}\"" -v v="\"${value}\"" -v w="\"${want}\"" -v bare="${value}" '
        # Braces escaped: busybox awk reads an unescaped { as the start of a
        # repetition quantifier and rejects the pattern outright ("bad regex
        # ... Unmatched \{"), so every lookup through here returns nothing on
        # a musl system. gawk accepts either form.
        /^[[:space:]]*\{/ { id = ""; hit = 0 }
        {
            line = $0
            if (index(line, w) == 1 || index(line, "    " w) == 1 || index(line, w ":") > 0) {
                rest2 = substr(line, index(line, w) + length(w))
                if (match(rest2, /"[^"]*"/)) {
                    seg = substr(rest2, RSTART + 1, RLENGTH - 2)
                    id = seg
                }
            }
            if (index(line, f) && index(line, bare)) {
                # Confirm the value is the whole field, not a suffix of it.
                rest = substr(line, index(line, f) + length(f))
                if (match(rest, /"[^"]*"/)) {
                    got = substr(rest, RSTART, RLENGTH)
                    if (got == v) hit = 1
                }
                # Unquoted scalars -- booleans and numbers -- which JSON writes
                # bare. `management` on a PIF is the case this exists for: the
                # quoted branch above can never match `"management": true`, and
                # a lookup for it silently returned nothing rather than failing.
                if (!hit && match(rest, /:[[:space:]]*[^",}[:space:]]+/)) {
                    got = substr(rest, RSTART, RLENGTH)
                    sub(/^:[[:space:]]*/, "", got)
                    if (got == bare) hit = 1
                }
            }
        }
        /^[[:space:]]*\}/ { if (hit && id != "") { print id; exit } }
    '
}

# Whether a string is an id XO could have returned.
#
# NOT a uuid test. Real objects -- VMs, VDIs, SRs, networks, pools -- carry a
# plain 36-character uuid, but a *template* is identified by its pool uuid and
# its own uuid joined with a dash, giving 73 characters:
#
#   751d40fa-60b5-82cf-e735-6ed42d0e03f8-552bce37-51b2-445d-84f2-5f33fa112d7e
#
# Read off this pool, not assumed. A `^[0-9a-f-]{36}$` check rejects that
# outright, which is how "Could not find the 'Other install media' template"
# came to be reported for a template the API had just returned.
tpl_is_xo_id() {
    [[ "$1" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})?$ ]]
}

# The id of the first object in a REST collection whose text matches a pattern.
#
# ONE implementation. There were three copies of this; add a caller, not a
# fourth copy.
#
# Objects are accumulated with awk rather than split on '}' with tr. Splitting
# assumed a collection arrives as one line, so the chunk grep matched held both
# the name and the id; XO in fact pretty-prints across lines, leaving the
# matched line holding the name alone and the following sed finding no id at
# all. That returned empty, which the callers read as "no such object": the
# cloud-init drive was never detached from a finished template, so a clone
# found a used seed and skipped the operator's own cloud-config.
#
# Arguments: the response body, the grep flags to use ("-F" for a literal,
# "-Ei" for a case-insensitive regex), and the pattern.
tpl_json_id_matching() {
    local json="$1" grep_flag="$2" pattern="$3"
    local obj id
    # One object per line, id and all, so a match has the id beside it.
    while IFS= read -r obj; do
        if grep -q "$grep_flag" -- "$pattern" <<<"$obj"; then
            id=$(printf '%s' "$obj" \
                | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
            if [[ -n "$id" ]]; then
                printf '%s' "$id"
                return 0
            fi
        fi
    done < <(printf '%s' "$json" | awk '
        # Braces escaped for busybox awk, as in tpl_json_field_where.
        /^[[:space:]]*\{/ { buf = ""; depth = 1; next }
        /^[[:space:]]*\}/ { if (depth) { print buf; depth = 0 }; next }
        depth { gsub(/^[[:space:]]+/, "", $0); buf = buf " " $0 }
    ')
    return 0
}

# The objects in a REST collection whose <field> is exactly <value>, printed
# as they came (one pretty-printed object after another), so the result can
# be handed to tpl_json_field / tpl_json_field_where like any response.
#
# This is how lookups are kept to one pool: XO lists every pool's objects
# together, so the build asks for `$pool` alongside what it needs and keeps
# only the chosen pool's objects before matching on anything else.
tpl_json_objects_where() {
    local json="$1" field="$2" value="$3"
    printf '%s' "$json" | awk -v f="\"${field}\"" -v v="\"${value}\"" '
        # Braces escaped for busybox awk, as in tpl_json_field_where.
        /^[[:space:]]*\{/ { buf = ""; hit = 0; inobj = 1 }
        inobj {
            buf = buf $0 "\n"
            p = index($0, f ":")
            if (p == 0) p = index($0, f " :")
            if (p > 0) {
                rest = substr($0, p + length(f))
                if (match(rest, /"[^"]*"/) && substr(rest, RSTART, RLENGTH) == v) hit = 1
            }
        }
        /^[[:space:]]*\}/ { if (inobj && hit) printf "%s", buf; inobj = 0 }
    '
}

# Choose the one pool an API build works on, from a `pools?fields=id,
# name_label,...` response. Sets TPL_API_POOL_ID. With several pools the
# operator is asked; with one it is used without asking.
TPL_API_POOL_ID=""
tpl_api_choose_pool() {
    local pools="$1"
    local -a pool_opts=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && pool_opts+=("$line")
    done < <(printf '%s' "$pools" | awk '
        /^[[:space:]]*\{/ { id = ""; name = "" }
        match($0, /"id"[[:space:]]*:[[:space:]]*"[^"]*"/) {
            s = substr($0, RSTART, RLENGTH); sub(/^"id"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); id = s
        }
        match($0, /"name_label"[[:space:]]*:[[:space:]]*"[^"]*"/) {
            s = substr($0, RSTART, RLENGTH); sub(/^"name_label"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); name = s
        }
        /^[[:space:]]*\}/ { if (id != "") print id "|" (name != "" ? name : id) }
    ')

    if [[ ${#pool_opts[@]} -eq 0 ]]; then
        log_error "XO returned no pools. Is a host connected to this XO?"
        return 1
    fi
    # Already chosen this run (before the template picker, for its labels):
    # keep it, so the operator is asked once and labels and build agree.
    if [[ -n "$TPL_API_POOL_ID" ]]; then
        local opt
        for opt in "${pool_opts[@]}"; do
            [[ "${opt%%|*}" == "$TPL_API_POOL_ID" ]] && return 0
        done
    fi
    deploy_choose "Which pool should the templates be built on?" "${pool_opts[@]}"
    TPL_API_POOL_ID="$DEPLOY_CHOICE"
    return 0
}

# Resolve the SR and network through the API, in place of tpl_resolve_storage
# and tpl_resolve_network's `xe` calls.
#
# The same choice is made as the SSH path makes: the pool's default SR, and the
# management network. Both are what a VM created in XO's own New VM form would
# get, so a template built either way lands in the same place.
#
# Everything is taken from one pool. XO lists every pool it manages in one
# response, and reading the first "id" and the first "default_SR" separately
# could pair one pool with another pool's SR; the PIFs and templates were not
# filtered by pool at all. With several pools the operator picks one.
tpl_api_resolve_targets() {
    local pools default_sr pool_id
    if ! pools=$(tpl_api_get "pools?fields=id,default_SR,name_label"); then
        log_error "Could not list pools from XO."
        return 1
    fi

    tpl_api_choose_pool "$pools" || return 1
    pool_id="$TPL_API_POOL_ID"

    default_sr=$(tpl_json_field "$(tpl_json_objects_where "$pools" id "$pool_id")" "default_SR")
    if [[ -z "$default_sr" ]]; then
        log_error "This pool has no default SR set. Set one in XO, or use"
        log_error "TEMPLATE_BUILD_METHOD=ssh to pick storage on the pool master."
        return 1
    fi
    DEPLOY_SR_UUID="$default_sr"

    local srs label
    if srs=$(tpl_api_get "srs/${default_sr}?fields=name_label"); then
        label=$(tpl_json_field "$srs" "name_label")
    fi
    log_info "Storage: ${label:-$default_sr} (the pool's default SR)"

    # The management network, matching the SSH path's `pif-list management=true`.
    #
    # Asked for by the same property, not by position. Listing networks and
    # taking the first is what this did before, and XO's ordering is not the
    # pool's: on a live pool it returned "Host internal management network" on
    # one run and "Pool-wide network 3" on the next, both of which carry no PIF
    # at all. A VM on either boots fine and can reach nothing -- so the
    # preparation boot, which installs the guest tools and updates packages
    # from the distribution's mirrors, hangs until it times out with no
    # indication that the network was the problem.
    #
    # PIFs carry `management`, networks do not, so the question is asked of the
    # PIF and the answer read off its $network. A pool has one management PIF
    # per host, all on the same network, so any of them gives the same answer.
    local pifs net_id
    if ! pifs=$(tpl_api_get "pifs?fields=management,\$network,\$pool&limit=2000"); then
        log_error "Could not list PIFs from XO."
        return 1
    fi
    pifs=$(tpl_json_objects_where "$pifs" '$pool' "$pool_id")
    net_id=$(tpl_json_field_where "$pifs" management true '$network')

    if [[ -z "$net_id" ]]; then
        # No management PIF is a pool XO cannot be managing, but fall back to a
        # network that at least has a physical interface rather than failing:
        # the SSH path falls back too, and an unrouted network is worse than a
        # guess at a routed one.
        local nets
        if ! nets=$(tpl_api_get "networks?fields=id,name_label,PIFs,\$pool&limit=2000"); then
            log_error "Could not list networks from XO."
            return 1
        fi
        nets=$(tpl_json_objects_where "$nets" '$pool' "$pool_id")
        net_id=$(printf '%s' "$nets" | awk '
            /^[[:space:]]*\{/ { id = ""; haspif = 0 }
            /"id"[[:space:]]*:/ && id == "" {
                if (match($0, /"id"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                    seg = substr($0, RSTART, RLENGTH)
                    if (match(seg, /:[[:space:]]*"[^"]*"/)) {
                        id = substr(seg, RSTART + 1, RLENGTH - 1)
                        gsub(/[[:space:]"]/, "", id)
                    }
                }
            }
            /"PIFs"[[:space:]]*:[[:space:]]*\[[[:space:]]*"/ { haspif = 1 }
            /^[[:space:]]*\}/ { if (haspif && id != "") { print id; exit } }
        ' | head -1)
        [[ -n "$net_id" ]] && log_warning "No management PIF found; using the first network with an uplink."
    fi

    if [[ -z "$net_id" ]]; then
        log_error "No network with a physical interface found on this pool."
        log_error "  A template build needs a network that reaches the internet:"
        log_error "  the preparation boot installs the guest tools and updates"
        log_error "  packages from the distribution's mirrors."
        return 1
    fi
    DEPLOY_NETWORK_UUID="$net_id"

    local netinfo
    if netinfo=$(tpl_api_get "networks/${net_id}?fields=name_label" 2>/dev/null); then
        log_info "Network: $(tpl_json_field "$netinfo" "name_label") (the management network)"
    else
        log_info "Network: ${net_id} (the management network)"
    fi
    return 0
}

# The success line after an image import, on either build path. It says
# "checksum verified" only when deploy_verify_image_checksum really matched a
# digest; otherwise the warning it printed explains why not.
tpl_log_image_imported() {
    if [[ "$DEPLOY_IMAGE_VERIFIED" == "true" ]]; then
        log_success "  image imported and checksum verified"
    else
        log_success "  image imported (checksum not verified; see the warning above)"
    fi
}

# Import a cloud image into a new VDI on the default SR.
#
# The image is streamed from its mirror straight into XO's import endpoint, so
# it is never written to a file on the way. That matters on the in-VM case,
# where the machine running this is the XO VM and has no room to spare for a
# multi-gigabyte staging file.
#
# A qcow2 image is converted to raw here before the upload, because XO's import
# endpoint accepts raw and VHD only -- see tpl_api_import_image. That needs
# qemu-img on this machine, where the SSH path needs it on the pool master.
#
# The qcow2 download and its raw conversion go in a directory under /var/tmp,
# not in DEPLOY_WORKDIR: that one is made by `mktemp --tmpdir`, which is /tmp,
# and on Debian 13 /tmp is a tmpfs capped at half the RAM. A 6 GiB XO VM had
# about 3 GiB there, and Ubuntu 26.04 needs 2.9 GiB at once -- every byte of it
# taken from the memory xo-server runs in. /var/tmp is on disk everywhere.
# The directory is made once per run, on the first qcow2 image, so a raw-only
# selection writes nothing there; tpl_cleanup removes it.
TPL_API_STAGE_BASE="/var/tmp"
TPL_API_STAGE_DIR=""
tpl_api_import_image() {
    local name="$1" url="$2"
    local base resp rc=0
    # The base the preflight actually reached XO on, not a freshly guessed one:
    # tpl_api_request settles https-vs-http on the first call, and re-deriving
    # it here would send the image to a scheme this XO may not answer.
    base="${TPL_API_BASE_USED:-$(tpl_api_base_url)}"

    # XO's import endpoint takes raw or VHD -- and nothing else.
    #
    # Read off the controller, not assumed: SR_importVdi is called with
    # `raw ? SUPPORTED_VDI_FORMAT.raw : SUPPORTED_VDI_FORMAT.vhd`, and the VDI
    # import route types its format parameter as
    # `Exclude<SUPPORTED_VDI_FORMAT, 'qcow2'>` -- qcow2 is excluded by name.
    # So there is no "hand it a qcow2 and let XO sort it out": a qcow2 sent
    # with raw=false is read as a VHD and fails on its footer checksum, which
    # is what "invalid footer checksum 0" means.
    #
    # Everything in the catalogue except Debian ships qcow2, so those are
    # converted here before the upload -- the same conversion the SSH path
    # does on the pool master, done locally because that is where the bytes
    # are on this path.
    local local_file="" upload_file="" converted="" stream_digest=""
    DEPLOY_IMAGE_VERIFIED=false
    case "$url" in
        *.raw)
            # Raw streams straight through: nothing to convert, and staging a
            # 3 GiB file to disk for no reason is worth avoiding.
            upload_file=""
            ;;
        *)
            # Safety net: the preflight (tpl_api_ensure_qemu_img) already
            # offered to install this and routed to SSH if it could not, so
            # reaching here means something removed qemu-img mid-run.
            if ! command -v qemu-img >/dev/null 2>&1; then
                log_error "  ${url##*/} is a qcow2 image and XO's import endpoint"
                log_error "  does not accept qcow2, so it has to be converted first."
                log_error "  Install qemu-img (packaged as qemu-utils on Debian/Ubuntu,"
                log_error "  qemu-tools on openSUSE), or use TEMPLATE_BUILD_METHOD=ssh,"
                log_error "  which converts on the pool master instead."
                return 1
            fi
            # mktemp -d, not a fixed name: /var/tmp is world-writable, and a
            # predictable path there could be a symlink someone else planted.
            if [[ -z "$TPL_API_STAGE_DIR" || ! -d "$TPL_API_STAGE_DIR" ]]; then
                if ! TPL_API_STAGE_DIR=$(mktemp -d "${TPL_API_STAGE_BASE}/xo-templates-XXXXXX"); then
                    TPL_API_STAGE_DIR=""
                    log_error "  could not create a work directory in ${TPL_API_STAGE_BASE}."
                    return 1
                fi
                chmod 700 "$TPL_API_STAGE_DIR"
            fi
            local_file="${TPL_API_STAGE_DIR}/image.qcow2"
            converted="${TPL_API_STAGE_DIR}/image.raw"
            # Cleared rather than resumed: `curl -C -` would top a stale file
            # from a previous template up to a plausible length and hand it to
            # qemu-img, which fails in a way that reads as a bad mirror. The
            # workdir is per-run, so there is never anything here worth keeping.
            rm -f "$local_file" "$converted"

            # A progress bar for the same reason the SSH path has one: this is
            # several minutes of silence otherwise, and silence on the longest
            # step reads as a hang worth killing. --retry likewise -- a
            # multi-gigabyte download over one connection eventually hits a
            # transient error, and restarting it from zero is the worst way to
            # find that out.
            #
            # deploy_curl_with_progress rather than curl's own --progress-bar:
            # that one repaints the whole line on every update, which on a
            # remote terminal is a cursor visibly scribbling back and forth.
            # Ours appends only the blocks that are new. The size comes from
            # the origin so there is a percentage to draw; without it the bar
            # falls back to a running byte count, which is still better than
            # silence.
            local dl_size
            dl_size=$(curl -fsSLI "$url" 2>/dev/null | tr -d '\r' \
                | grep -i '^content-length:' | tail -1 | awk '{print $2}')
            [[ "$dl_size" =~ ^[0-9]+$ ]] || dl_size=""

            # Room for the download and its conversion, checked before either
            # starts. The same budget as the SSH path's staging check
            # (deploy_import_vdi_staged): the expanded size is not known until
            # the file is here, so it is estimated at four times the download,
            # plus the download itself, plus headroom; 4 GiB when the mirror
            # gives no size. Numeric before (( )), as there.
            local need_mb=4096 free_mb
            if [[ -n "$dl_size" ]] && ((dl_size > 0)); then
                # shellcheck disable=SC2017 # whole MB first is close enough, and can't overflow
                need_mb=$((dl_size / 1048576 * 5 + 256))
            fi
            free_mb=$(df -BM --output=avail "$TPL_API_STAGE_DIR" 2>/dev/null | tail -1 | tr -d ' M')
            if [[ "$free_mb" =~ ^[0-9]+$ ]] && ((free_mb < need_mb)); then
                log_error "  not enough free space in ${TPL_API_STAGE_BASE} to download and convert"
                log_error "  ${url##*/}: ${free_mb} MiB free, about ${need_mb} MiB needed."
                log_error "  Free up space there and retry (check it with: df -h ${TPL_API_STAGE_BASE}),"
                log_error "  or use TEMPLATE_BUILD_METHOD=ssh, which converts on the pool master."
                return 1
            fi

            log_info "    downloading the image..."
            if ! deploy_curl_with_progress "$local_file" "$dl_size" \
                -fL --no-progress-meter -o "$local_file" \
                --retry 5 --retry-delay 3 --retry-all-errors \
                --speed-limit 1024 --speed-time 120 --max-time 3600 "$url"; then
                log_error "  could not download ${url}"
                rm -f "$local_file"
                return 1
            fi

            # Checked as downloaded, before the conversion: the origin
            # publishes a digest of the file it publishes, as on the SSH path.
            if ! deploy_verify_image_checksum "$url" "$local_file" local; then
                rm -f "$local_file"
                return 1
            fi

            # qemu-img is silent and takes a minute or two on a 3.5 GiB
            # image, so the size is printed rather than leaving another
            # unexplained pause between two progress bars.
            #
            # The last "virtual-size", not the first: newer qemu-img lists the
            # file's own size under "children" before the image's real one,
            # so the first match is the 0.5 GiB qcow2 file, not its 10 GiB
            # disk. Squashing the JSON onto one line lets the greedy match
            # land on the last, as the SSH path does.
            local vsize
            vsize=$(qemu-img info --output=json "$local_file" 2>/dev/null \
                | tr -d ' \n' | sed -n 's/.*"virtual-size":\([0-9]*\).*/\1/p')
            if [[ "$vsize" =~ ^[0-9]+$ ]]; then
                # One decimal place: bash does integer division, so a 3.5 GiB
                # image printed as "0 GiB" and read as a failed size lookup
                # rather than as the rounding it was.
                local tenths=$((vsize / 107374182))
                log_info "    converting it to raw ($((tenths / 10)).$((tenths % 10)) GiB expanded)..."
            else
                log_info "    converting it to raw..."
            fi
            # qemu-img's own message is kept and shown on failure: "could not
            # convert" alone does not say whether the disk filled or the
            # download was bad.
            local convert_err
            if ! convert_err=$(qemu-img convert -f qcow2 -O raw "$local_file" "$converted" 2>&1); then
                log_error "  could not convert the image to raw."
                [[ -n "$convert_err" ]] && log_error "  qemu-img said: ${convert_err}"
                rm -f "$local_file" "$converted"
                return 1
            fi
            rm -f "$local_file"
            upload_file="$converted"
            ;;
    esac

    # This is the one call that cannot go through tpl_api_request: it streams a
    # multi-gigabyte body, so it needs no overall timeout (the shared 60s would
    # abort every build) and must not buffer the response first. Everything
    # else about it -- the cookie, the -k, -L, the base URL -- matches,
    # deliberately.
    local resp_file http_code
    resp_file=$(mktemp --tmpdir xo-import-XXXXXX)

    local target
    target="${base}/rest/v0/srs/${DEPLOY_SR_UUID}/vdis?raw=true&name_label=$(tpl_urlencode "${name} root")"

    log_info "    uploading it to Xen Orchestra..."
    if [[ -n "$upload_file" ]]; then
        # A file, so curl can set Content-Length -- which XAPI needs, and which
        # a streamed body cannot provide.
        # --progress-bar, not -s: this is a multi-gigabyte PUT over the
        # network and is the second-longest step of a build. The bar goes to
        # stderr and the status code to stdout, so the capture is unaffected.
        #
        # Our bar, not curl's, for the same reason the download uses ours:
        # curl repaints the whole line every update and leaves the cursor
        # sitting in it. The upload cannot measure progress by watching a file
        # grow the way the download does -- the bytes are leaving, not
        # arriving -- so the body is fed through a counter; see
        # deploy_curl_upload_with_progress.
        #
        # The size is the file's own, which is what Content-Length has to be
        # anyway: a fifo has no length curl can discover, and XAPI refuses a
        # chunked body.
        #
        # -T -, never --data-binary @-: the latter reads the whole body into
        # memory before sending, and a converted image is its full virtual
        # size (10 GiB for AlmaLinux), so the kernel killed curl part-way.
        # -T - streams. The empty Transfer-Encoding header stops curl adding
        # "chunked" beside our Content-Length, as on the SSH path.
        local up_size
        up_size=$(stat -c %s "$upload_file" 2>/dev/null || echo 0)
        deploy_curl_upload_with_progress "$upload_file" "$up_size" http_code \
            -k -L --post301 --post302 --post303 -X POST \
            --speed-limit 1024 --speed-time 120 \
            -K <(xo_cookie_config XO_API_TOKEN) \
            -H 'Content-Type: application/octet-stream' \
            -T - -H 'Transfer-Encoding:' \
            --output "$resp_file" --write-out '%{http_code}' \
            "$target" || rc=$?
    else
        # Ours, not curl's --progress-bar, for the same reason as every other
        # transfer here: curl repaints the whole line on each update. Nothing
        # is on disk on this path, so the count comes from the middle of the
        # pipe -- see deploy_curl_stream_with_progress.
        #
        # The size is asked of the origin so there is a percentage to draw. It
        # is only ever used for the bar: the body is streamed, so no
        # Content-Length is set from it and a mirror that declines to say
        # costs nothing but the percentage.
        local stream_size
        stream_size=$(curl -fsSLI "$url" 2>/dev/null | tr -d '\r' \
            | grep -i '^content-length:' | tail -1 | awk '{print $2}')
        [[ "$stream_size" =~ ^[0-9]+$ ]] || stream_size=""

        # Streamed with -T - when the origin gave a size, for the reason on
        # the file upload above: --data-binary @- holds the whole image in
        # memory first. XAPI needs a length, so a mirror that will not give
        # one falls back to the buffering form, which does learn it.
        local -a body_args=(--data-binary @-)
        if [[ -n "$stream_size" ]]; then
            body_args=(-T - -H "Content-Length: ${stream_size}" -H 'Transfer-Encoding:')
        fi
        # Nothing lands on disk here, so the image is hashed as it streams
        # past and checked once XO has the disk; a mismatch fails the build
        # and tpl_api_cleanup_failed_build deletes the disk.
        deploy_curl_stream_with_progress \
            --digest "$(deploy_image_digest_bits "$url")" stream_digest \
            "$url" "$stream_size" http_code \
            -s -k -L --post301 --post302 --post303 -X POST \
            --speed-limit 1024 --speed-time 120 \
            -K <(xo_cookie_config XO_API_TOKEN) \
            -H 'Content-Type: application/octet-stream' \
            "${body_args[@]}" \
            --output "$resp_file" --write-out '%{http_code}' \
            "$target" || rc=$?
    fi

    resp=$(<"$resp_file")
    rm -f "$resp_file" "$converted"

    if ((rc != 0)) || [[ ! "$http_code" =~ ^2 ]]; then
        log_error "  the image import failed (HTTP ${http_code:-none})."
        [[ -n "$resp" ]] && log_error "  ${resp}"
        return 1
    fi

    TPL_ROOT_VDI=$(tpl_json_field "$resp" "id")
    if ! tpl_is_xo_id "$TPL_ROOT_VDI"; then
        log_error "  XO did not return a disk id for the imported image."
        [[ -n "$resp" ]] && log_error "  it said: ${resp}"
        return 1
    fi

    # The streamed (raw) upload: compare the digest taken on the way past.
    # The converted path already verified its download above.
    if [[ -z "$upload_file" ]]; then
        if ! deploy_verify_image_checksum "$url" "$stream_digest" digest; then
            log_error "  the image XO received is not the published one; removing it."
            return 1
        fi
    fi

    tpl_log_image_imported
    return 0
}

# Percent-encode a string for use in a query parameter.
tpl_urlencode() {
    local s="$1" out="" c i
    for ((i = 0; i < ${#s}; i++)); do
        c="${s:i:1}"
        case "$c" in
            [a-zA-Z0-9.~_-]) out+="$c" ;;
            *) out+=$(printf '%%%02X' "'$c") ;;
        esac
    done
    printf '%s' "$out"
}

# Create the build VM and attach the imported disk.
#
# cloud_config is passed to XO, which builds the NoCloud drive itself -- so the
# API path needs no ISO writer on this machine, where the SSH path needs
# genisoimage or xorriso.
tpl_api_create_build_vm() {
    local row="$1" name="$2"
    local url user prep_fn
    url=$(tpl_field "$row" 4)
    user=$(tpl_field "$row" 5)
    prep_fn=$(tpl_field "$row" 6)

    log_info "  importing the cloud image (this is the longest step)..."
    log_info "    ${url}"
    if ! tpl_api_import_image "$name" "$url"; then
        return 1
    fi

    # The same key and the same payload the SSH path uses -- literally the same
    # two functions, not a copy of them. See the notes above tpl_build_ssh_key
    # and tpl_cloud_config for why this must not be inlined again.
    local pubkey cloud_config
    TPL_SSH_KEY=$(tpl_ssh_key_path)
    pubkey=$(tpl_build_ssh_key) || return 1
    cloud_config=$(tpl_cloud_config "$user" "$prep_fn" "$pubkey")

    # The base template, matching the SSH path's "Other install media".
    #
    # Asked for by name through XO's own filter first, because a pool can carry
    # several hundred templates and the default page size is not guaranteed to
    # reach the one we want. The unfiltered listing is the fallback for an XO
    # whose filter syntax differs, and only then do we give up -- reporting how
    # many templates came back, since "none at all" and "many but not that one"
    # are different problems with different fixes.
    # `uuid`, not `id`.
    #
    # A template carries both, and they are not the same string. `id` is REST's
    # routing key and joins the pool uuid to the object uuid:
    #
    #   id   751d40fa-...-6ed42d0e03f8-552bce37-51b2-445d-84f2-5f33fa112d7e
    #   uuid 552bce37-51b2-445d-84f2-5f33fa112d7e
    #
    # create_vm resolves its `template` against XAPI objects, so it wants the
    # uuid; handed the compound id it answers "no such object" while quoting
    # the exact string the listing had just returned. Every other object type
    # here -- SRs, networks, pools -- reports id and uuid identically, which is
    # why this is the only lookup that has to ask for both.
    local tpls base_tpl count
    #
    # Kept to the build pool: every pool ships its own "Other install media",
    # and create_vm on this pool cannot use another pool's.
    tpls=$(tpl_api_get "vm-templates?fields=id,uuid,name_label,\$pool&filter=$(tpl_urlencode 'name_label:"Other install media"')&limit=200" 2>/dev/null) || tpls=""
    tpls=$(tpl_json_objects_where "$tpls" '$pool' "$TPL_API_POOL_ID")
    base_tpl=$(tpl_json_field_where "$tpls" name_label 'Other install media' uuid)

    if [[ -z "$base_tpl" ]]; then
        if ! tpls=$(tpl_api_get "vm-templates?fields=id,uuid,name_label,\$pool&limit=5000"); then
            log_error "Could not list VM templates from XO."
            return 1
        fi
        tpls=$(tpl_json_objects_where "$tpls" '$pool' "$TPL_API_POOL_ID")
        base_tpl=$(tpl_json_field_where "$tpls" name_label 'Other install media' uuid)
    fi
    if [[ -z "$base_tpl" ]]; then
        count=$(printf '%s' "$tpls" | grep -o '"id"' | wc -l | tr -d ' ')
        log_error "Could not find the 'Other install media' template on this pool."
        log_error "  XO returned ${count} template(s) for this account."
        if [[ "$count" == "0" ]]; then
            log_error "  None at all usually means the token's account cannot see"
            log_error "  the pool's objects -- the REST API needs an admin account."
        else
            log_error "  It is the stock XCP-ng template every host ships; if it"
            log_error "  has been renamed or removed, use TEMPLATE_BUILD_METHOD=ssh."
        fi
        return 1
    fi

    log_info "  creating the build VM..."
    local body resp
    body=$(tpl_api_vm_create_body "$name" "$base_tpl" "$cloud_config")
    if ! resp=$(tpl_api_post "pools/${TPL_API_POOL_ID}/actions/create_vm" "$body"); then
        log_error "Failed to create the build VM."
        [[ -n "$resp" ]] && log_error "  ${resp}"
        return 1
    fi

    # 202 with a taskId is the normal answer here; the VM id arrives in the
    # task. A body that already carries an id is accepted too, so this works
    # on an XO that answers synchronously.
    local task_id
    task_id=$(tpl_json_field "$resp" "taskId")
    if [[ -n "$task_id" ]]; then
        # Not `$(tpl_api_await_task ...)`: the reason a failed task gives is
        # returned in a global, which a command substitution's subshell would
        # throw away. See the notes on that function.
        if tpl_api_await_task "$task_id" 600; then
            TPL_VM_UUID="$TPL_API_TASK_RESULT"
        else
            log_error "Failed to create the build VM: ${TPL_API_TASK_ERROR:-unknown error}"
            return 1
        fi
    else
        TPL_VM_UUID=$(tpl_json_field "$resp" "id")
    fi

    if ! tpl_is_xo_id "$TPL_VM_UUID"; then
        log_error "XO did not return a VM id: ${resp:-<empty>}"
        return 1
    fi
    TPL_BUILD_STARTED="true"

    # The placeholder goes *before* the root disk is attached, not after, and
    # the order is the whole point.
    #
    # XAPI hands each new VBD the lowest free slot. Destroying the placeholder
    # afterwards frees slot 0 but does not move anything into it, so the root
    # disk keeps whatever slot it was given while the placeholder still held 0
    # -- observed on this pool as userdevice 2, behind the cloud-config drive
    # at 1, with the BIOS finding no bootable disk where it looks and the build
    # boot hanging until its timeout.
    tpl_api_drop_placeholder_disk

    # Attach the imported disk at device 0, bootable.
    log_info "  attaching the root disk..."
    # "VM" and "VDI", capitalised, and "userdevice" as a string.
    #
    # Read off the endpoint's own schema, which requires exactly those keys and
    # gives them in that case. Lowercase VM/VDI are rejected with a 422 whose
    # message ("'VDI' is required") names fields the request appears to
    # contain, so the mistake is not obvious from the error.
    #
    # userdevice is stated rather than left to XAPI: `bootable` marks which
    # disk may be booted, but the BIOS boots the *first* one, so the flag alone
    # does not put this disk where the firmware looks.
    local vbd_resp
    if ! vbd_resp=$(tpl_api_post "vbds" "$(printf '{"VM":"%s","VDI":"%s","userdevice":"0","bootable":true,"mode":"RW"}' \
        "$TPL_VM_UUID" "$TPL_ROOT_VDI")"); then
        log_error "Could not attach the imported disk to the build VM."
        [[ -n "$vbd_resp" ]] && log_error "  ${vbd_resp}"
        return 1
    fi

    return 0
}

# Body for POST /pools/{id}/actions/create_vm.
#
# Kept separate so the JSON is readable and so the escaping of the cloud-init
# document -- which is multi-line YAML going into a JSON string -- happens in
# exactly one place.
tpl_api_vm_create_body() {
    local name="$1" template="$2" cloud_config="$3"
    local mem_bytes=$((TPL_DEFAULT_RAM_GB * 1024 * 1024 * 1024))
    local cc_escaped

    # JSON-escape: backslashes, quotes, then newlines and tabs.
    cc_escaped=$(printf '%s' "$cloud_config" \
        | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' \
        | awk '{printf "%s\\n", $0}')

    # The `vdis` entry is a throwaway 8 MiB disk, and it is what makes
    # cloud_config work at all.
    #
    # XO builds the NoCloud drive during create_vm, and createCloudInitConfig
    # refuses outright when the new VM has no disk yet:
    #
    #   Can't create cloud init config drive for VM without disks
    #
    # -- read off this pool's own failed task, not inferred. The imported root
    # disk cannot be supplied here to satisfy it: `vdis` takes size/name_label
    # and *creates* blank disks, with no field naming an existing VDI, and
    # create_vm is the only endpoint that accepts cloud_config at all, so the
    # config drive cannot be added after the real disk is attached either.
    #
    # So the VM is created holding one small placeholder purely to get past
    # that check, and tpl_api_drop_placeholder_disk destroys it once the
    # imported disk is on. 8 MiB because the size is never used -- the disk is
    # written to by nothing and exists for the length of one API call.
    printf '{"name_label":"[building template] %s","template":"%s","cpus":%s,"memory":%s,"cloud_config":"%s","vdis":[{"name_label":"%s","size":8388608,"sr":"%s"}],"vifs":[{"network":"%s"}],"boot":false}' \
        "$name" "$template" "$TPL_DEFAULT_VCPUS" "$mem_bytes" "$cc_escaped" \
        "$TPL_API_PLACEHOLDER_DISK" "$DEPLOY_SR_UUID" "$DEPLOY_NETWORK_UUID"
}

# Destroy the placeholder disk created alongside the cloud-init drive.
#
# Matched by name_label, which is why that name is a constant rather than
# spelled out at both ends: the imported root disk and the cloud-init drive sit
# on the same VM and neither must be touched. A VM whose listing cannot be read
# is left alone rather than guessed at -- an 8 MiB disk left behind is a far
# smaller problem than destroying the wrong one.
tpl_api_drop_placeholder_disk() {
    local vdis id
    vdis=$(tpl_api_get "vms/${TPL_VM_UUID}/vdis?fields=id,name_label" 2>/dev/null) || return 0
    id=$(tpl_json_id_where "$vdis" name_label "$TPL_API_PLACEHOLDER_DISK")
    [[ -z "$id" ]] && return 0
    # The empty third argument is required, not decorative: tpl_api_request
    # reads its body as "$3" with no default, and the script runs under
    # `set -u`, so a two-argument call dies with "unbound variable".
    tpl_api_request DELETE "vdis/${id}" "" >/dev/null 2>&1 || true
    return 0
}

# Attach the guest-tools ISO, which installs the agent XO needs to report a
# VM's IP address. JSON-RPC only -- there is no REST route for inserting a CD.
tpl_api_attach_tools_iso() {
    local out
    if out=$(tpl_xo_cli vm.insertCd id="$TPL_VM_UUID" cd_id="$TPL_TOOLS_ISO_NAME" force=true); then
        DEPLOY_TOOLS_ATTACHED="true"
        return 0
    fi

    # Try by VDI id: insertCd wants the ISO's own id, and pools differ in
    # whether the name resolves.
    #
    # Matched on the exact name, not a substring. A pool that has been upgraded
    # carries "Old version of guest-tools.iso" entries beside the current one,
    # and a substring match hits whichever came back first -- installing guest
    # tools from a superseded ISO, which is the sort of thing that works often
    # enough to go unnoticed.
    local isos iso_id
    # Only this pool's copy can be inserted into this pool's VM.
    if isos=$(tpl_api_get "vdis?fields=id,name_label,\$pool&limit=2000"); then
        isos=$(tpl_json_objects_where "$isos" '$pool' "$TPL_API_POOL_ID")
        iso_id=$(tpl_json_id_where "$isos" name_label "$TPL_TOOLS_ISO_NAME")
    fi
    if [[ -n "$iso_id" ]] && tpl_xo_cli vm.insertCd id="$TPL_VM_UUID" cd_id="$iso_id" force=true >/dev/null; then
        DEPLOY_TOOLS_ATTACHED="true"
        return 0
    fi

    log_warning "  could not attach ${TPL_TOOLS_ISO_NAME}; the template will be"
    log_warning "  built without the guest agent and XO will not report an IP"
    log_warning "  address for VMs cloned from it."
    return 0
}

# Start the build VM.
tpl_api_start_vm() {
    tpl_api_post "vms/${TPL_VM_UUID}/actions/start" '{}' >/dev/null
}

# Apply over REST the same VM settings tpl_create_build_vm applies over SSH.
#
# The values are not restated here. They are read out of tpl_create_build_vm
# itself with `declare -f`, so that function stays the only place they are
# written down and a template comes out the same whichever way the pool was
# reached. Choosing a different connection must not change what gets built.
#
# Only the spelling differs between the transports: `xe` takes platform keys,
# XO's PATCH /vms/{id} takes camelCase. That mapping is the one thing this
# function knows, and a platform key with no REST equivalent is skipped rather
# than guessed at.
tpl_api_configure_build_vm() {
    local ssh_src key value rest_prop body=""
    ssh_src=$(declare -f tpl_create_build_vm)

    while IFS= read -r key; do
        [[ -z "$key" ]] && continue
        value="${key#*=}"
        key="${key%%=*}"

        # The build VM's vCPU count is spelled as a variable in the source.
        value="${value//\$\{TPL_DEFAULT_VCPUS\}/$TPL_DEFAULT_VCPUS}"

        # viridian goes through JSON-RPC, not this PATCH. REST accepts it in
        # the body, answers 200, and leaves the property untouched -- checked
        # on a live pool, where a template built by this path came out
        # viridian=true while the same request's vga, videoram and
        # coresPerSocket all applied. vm.set does set it, so it is sent there
        # instead of being quietly lost.
        if [[ "$key" == "viridian" ]]; then
            tpl_xo_cli vm.set id="$TPL_VM_UUID" viridian="$value" >/dev/null 2>&1 || true
            continue
        fi

        case "$key" in
            cores-per-socket) rest_prop="coresPerSocket" ;;
            vga) rest_prop="vga" ;;
            videoram) rest_prop="videoram" ;;
            *) continue ;;
        esac

        # Unquoted for numbers and booleans, quoted for strings: the schema
        # types these individually (videoram is an enum of numbers, viridian a
        # boolean, vga an enum of strings) and a quoted number is rejected.
        if [[ "$value" =~ ^([0-9]+|true|false)$ ]]; then
            body="${body:+${body},}\"${rest_prop}\":${value}"
        else
            body="${body:+${body},}\"${rest_prop}\":\"${value}\""
        fi
    done < <(printf '%s' "$ssh_src" \
        | sed -n 's/.*vm-param-set uuid=[^ ]* platform:\([a-z-]*\)=\([^"]*\)".*/\1=\2/p')

    # Memory, as close as XO's API gets to vm-memory-limits-set.
    #
    # static-min cannot be raised through XO at all: memoryMin over REST and
    # through vm.set both answer success and leave it at the base template's
    # 128 MiB -- tried singly and with all four keys together against a live
    # pool. Only `xe vm-memory-limits-set` moves it, which is what the SSH
    # path uses and what this path exists to avoid needing.
    #
    # So an API-built template records static: [134217728, 2147483648] where an
    # SSH-built one records the figure twice, and this does carry into VMs made
    # from it -- XO's Advanced tab shows "Static: 128 MiB/2 GiB" on one and
    # "2 GiB/2 GiB" on the other. Inert in practice: static-min is only the
    # floor XAPI may shrink a guest to under ballooning, and dynamic min and
    # max are both the full figure here so ballooning never engages. Checked
    # against a live pool whose own VMs run static-min far below their dynamic
    # allocation with no effect. Left as XO reports it rather than papered
    # over, and recorded here so it is known.
    local mem_bytes=$((TPL_DEFAULT_RAM_GB * 1024 * 1024 * 1024))
    body="${body:+${body},}\"memory\":${mem_bytes},\"memoryMax\":${mem_bytes}"
    body="${body},\"memoryStaticMax\":${mem_bytes}"

    # Failure here is not fatal: these settings improve the template rather
    # than making it work at all, and a build that has already imported an
    # image should not be thrown away because one cosmetic field was refused.
    # It is reported, though, because the point is that the two paths agree --
    # so a silent skip would hide exactly the drift this guards against.
    if ! tpl_api_request PATCH "vms/${TPL_VM_UUID}" "{${body}}" >/dev/null 2>&1; then
        log_warning "  could not apply the build VM's display and CPU topology"
        log_warning "  settings; the template will work but may differ from one"
        log_warning "  built over SSH (HTTP ${TPL_API_LAST_CODE:-?})."
    fi

    # Boot order, through JSON-RPC because REST has no route for it: PATCH
    # /vms/{id} takes 36 properties and no boot policy among them. Read from
    # the SSH function for the same reason as everything above.
    local order
    order=$(printf '%s' "$ssh_src" \
        | sed -n 's/.*HVM-boot-params:order=\([a-z]*\)".*/\1/p' | head -1)
    [[ -n "$order" ]] \
        && tpl_xo_cli vm.setBootOrder vm="$TPL_VM_UUID" order="$order" >/dev/null 2>&1 || true

    return 0
}

# Seal the build VM into a template.
#
# The firmware decision is the one thing the API cannot make the way the SSH
# path does: reading the imported disk's partition table needs block access to
# the VDI, and no XO endpoint exposes that. So it comes from the catalogue's
# eighth field instead -- see the note above TPL_CATALOG.
tpl_api_seal_template() {
    local name="$1" firmware="$2"

    # Detach the cloud-init drive XO created, so a clone does not find a used
    # seed and skip the operator's own config. destroy_cloud_config_vdi on
    # create_vm only fires on first boot, which this VM has had.
    local vbds
    if vbds=$(tpl_api_get "vms/${TPL_VM_UUID}/vdis?fields=id,name_label" 2>/dev/null); then
        local cc_vdi
        cc_vdi=$(tpl_json_id_matching "$vbds" -Ei 'cloud.?config|cloudinit|cidata')
        if [[ -n "$cc_vdi" ]]; then
            tpl_xo_cli vdi.delete id="$cc_vdi" >/dev/null 2>&1 || true
        fi
    fi

    tpl_xo_cli vm.ejectCd id="$TPL_VM_UUID" >/dev/null 2>&1 || true

    # Firmware, name and description, all settable over REST -- through the
    # one request function, like every other call here, rather than a second
    # hand-rolled curl with its own idea of the URL and the auth header.
    tpl_api_request PATCH "vms/${TPL_VM_UUID}" \
        "$(printf '{"nameLabel":"%s","nameDescription":"%s","hvmBootFirmware":"%s"}' \
            "$name" "$TPL_DESCRIPTION" "$firmware")" >/dev/null 2>&1 || true

    log_info "  publishing as ${firmware^^} (from the catalogue)."

    # other-config:base_template_name is the one property the SSH path sets
    # that this path cannot.
    #
    # XO's General tab reads it to show what a VM was built from, so a clone of
    # an API-built template reports "Other install media" where a clone of an
    # SSH-built one reports the template's real name. Nothing in XO's API
    # writes other_config: PATCH /vms/{id} has no such property among its 36,
    # and JSON-RPC exposes no other_config setter either (vm.set takes 35
    # named fields, none of them it) -- checked against a live instance, not
    # assumed. Reaching it needs `xe` on the pool master, which is exactly what
    # this path exists to avoid.
    #
    # Cosmetic: the field only steers behaviour on the PV install path, which
    # an HVM guest never takes. Left unset rather than faked, and recorded here
    # so the difference is known rather than discovered.

    # Seal. JSON-RPC only: there is no REST route that flips is_a_template.
    local out
    if ! out=$(tpl_xo_cli vm.convertToTemplate id="$TPL_VM_UUID"); then
        log_error "Could not convert the VM into a template."
        [[ -n "$out" ]] && log_error "  ${out}"
        return 1
    fi

    return 0
}

# Remove a half-built VM, as tpl_cleanup_failed_build does over SSH.
tpl_api_cleanup_failed_build() {
    # The imported disk is destroyed even when no VM was ever created.
    #
    # On this path the disk is imported *before* the VM, so a failure in
    # between -- no base template, a rejected create -- leaves a multi-gigabyte
    # VDI on the SR that nothing references and nothing will ever collect. It
    # has to be cleared on its own account, not as a side effect of deleting a
    # VM that may not exist. (Destroying the VM does take its disks with it,
    # so this runs first and blanks the reference to avoid a second attempt.)
    if [[ -n "$TPL_ROOT_VDI" && -z "$TPL_VM_UUID" ]]; then
        log_info "  removing the imported disk left by the failed build..."
        tpl_xo_cli vdi.delete id="$TPL_ROOT_VDI" >/dev/null 2>&1 || true
        TPL_ROOT_VDI=""
    fi

    [[ "$TPL_BUILD_STARTED" == "true" ]] || return 0
    [[ -n "$TPL_VM_UUID" ]] || return 0

    local state
    state=$(tpl_power_state 2>/dev/null || echo "")
    if [[ "$state" == "running" || "$state" == "paused" ]]; then
        tpl_api_post "vms/${TPL_VM_UUID}/actions/hard_shutdown" '{}' >/dev/null 2>&1 || true
    fi
    tpl_xo_cli vm.delete id="$TPL_VM_UUID" >/dev/null 2>&1 || true

    TPL_VM_UUID=""
    TPL_ROOT_VDI=""
    TPL_CIDATA_VDI=""
    TPL_BUILD_STARTED="false"
}

# --- Dispatch ---------------------------------------------------------------
#
# One entry per build step, sending it to whichever path this run selected.
# tpl_build_one calls only these, so the sequence of a build -- and its
# progress messages, its checks and its cleanup -- is written once and shared.

tpl_template_exists_dispatch() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        # Asked by name (XO's filter is a substring match, so the exact
        # match is still made here) and kept to the build pool: a same-named
        # template on another pool is not this pool's, and listing every
        # template with a limit missed one once a pool held more than that.
        local resp
        resp=$(tpl_api_get "vm-templates?fields=name_label,\$pool&filter=$(tpl_urlencode "name_label:\"$1\"")&limit=200" 2>/dev/null) || return 1
        resp=$(tpl_json_objects_where "$resp" '$pool' "$TPL_API_POOL_ID")
        grep -qF "\"$1\"" <<<"$resp"
    else
        tpl_template_exists "$1"
    fi
}

tpl_create_build_vm_dispatch() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        tpl_api_create_build_vm "$1" "$2" || return 1
        # Before the boot, like the SSH path: cores-per-socket and the VGA
        # device are read by the guest as it comes up.
        tpl_api_configure_build_vm
        tpl_api_attach_tools_iso
        log_info "  starting the preparation boot..."
        tpl_api_start_vm || return 1
    else
        tpl_create_build_vm "$1" "$2"
    fi
}

# The guest agent's own report of the guest OS, read off the halted VM.
#
# Proves the preparation boot actually ran: only the agent writes this, so a
# VM that booted and halted without preparing has nothing here. Both paths read
# the same XAPI field, one through `xe` and one through XO.
tpl_os_version_dispatch() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        local resp
        resp=$(tpl_api_get "vms/${TPL_VM_UUID}?fields=os_version" 2>/dev/null) || return 0
        # os_version is an object; its "name" is the distro string the SSH
        # path's os-version parameter reports.
        tpl_json_field "$resp" "name"
    else
        dom0_xe "vm-param-get uuid=${TPL_VM_UUID} param-name=os-version" 2>/dev/null | tr -d '\r'
    fi
}

# Firmware for a template, for the API path only.
#
# The SSH path reads the imported disk and decides from what is on it, which is
# the right way round and stays. The API path cannot -- no XO endpoint gives
# block access to a VDI -- so it takes the catalogue's eighth field, defaulting
# to uefi, which is correct for every image in the catalogue except Alpine's,
# whose row says bios. See the note on field 8 above TPL_CATALOG.
tpl_row_firmware() {
    local fw
    fw=$(tpl_field "$1" 8)
    case "$fw" in
        uefi | bios) printf '%s' "$fw" ;;
        *) printf 'uefi' ;;
    esac
}

tpl_seal_template_dispatch() {
    local row="$1" name="$2"
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        tpl_api_seal_template "$name" "$(tpl_row_firmware "$row")"
    else
        tpl_seal_template "$name"
    fi
}

tpl_cleanup_failed_build_dispatch() {
    if [[ "$TPL_BUILD_METHOD" == "api" ]]; then
        tpl_api_cleanup_failed_build
    else
        tpl_cleanup_failed_build
    fi
}

# Build one template: one image, one firmware mode, start to finish.
# Returns 0 when the template was built or already existed (TPL_SKIPPED says
# which), 1 when the build failed.
TPL_SKIPPED=false
tpl_build_one() {
    local row="$1"
    local key display user
    key=$(tpl_field "$row" 1)
    display=$(tpl_field "$row" 2)
    user=$(tpl_field "$row" 5)

    # Second line of defence. The menu will not let a placeholder be ticked,
    # but a selection can also arrive from a key on the command line, and a
    # placeholder has no prep function to run -- so refuse here rather than
    # download an image the rest of the build cannot use.
    if tpl_is_placeholder "$row"; then
        echo ""
        log_error "${display} is not buildable yet -- it is listed as Coming Soon."
        return 1
    fi

    local name
    name=$(tpl_template_name "$display")

    echo ""
    log_info "Building: ${name}"

    # Every step from here to the import announces itself, including the ones
    # that are quick on a good day.
    #
    # This check and the prep drive below used to run silently, which left a
    # gap between "Building: ..." and "creating the root disk..." with no
    # output at all. `xe template-list` is a round trip to the pool master and
    # can take tens of seconds on a busy pool, so on the second and later
    # templates of a multi-template run that gap reads as a hang -- the first
    # template is not affected, because the connection banner and the storage
    # and network lines print immediately before it.
    #
    # Silence on a slow step is the same failure --progress-bar exists to
    # prevent on the download. An operator who cannot tell a working build from
    # a stuck one kills it, and killing it halfway through leaves a build VM
    # and a multi-gigabyte disk behind.
    TPL_SKIPPED=false
    log_info "  checking whether this template already exists..."
    if tpl_template_exists_dispatch "$name"; then
        log_info "  a template named '${name}' already exists; skipping."
        TPL_SKIPPED=true
        return 0
    fi

    # Shown in XO under the template name. Says what the operator needs to know
    # to actually log in to a VM built from it.
    # A row whose image is BIOS-only (field 8) must not promise UEFI.
    local boots="Boots under BIOS or UEFI."
    [[ "$(tpl_row_firmware "$row")" == "bios" ]] && boots="Boots under BIOS."
    TPL_DESCRIPTION="${display} with cloud-init and XCP-ng guest tools. ${boots} Default login: ${user} / ${user}. Supply an SSH key or your own cloud-config at VM creation."
    TPL_VM_NAME="$name"

    TPL_VM_UUID=""
    TPL_ROOT_VDI=""
    TPL_CIDATA_VDI=""
    TPL_BUILD_STARTED="false"

    # The API path hands the cloud-init document to XO, which builds the drive
    # itself, so there is no ISO to write here -- and no ISO writer needed on
    # this machine. The SSH path builds one locally and attaches it.
    if [[ "$TPL_BUILD_METHOD" == "ssh" ]]; then
        log_info "  building the cloud-init preparation drive..."
        # Checked, because this is what puts the SSH key and the preparation
        # script into the config drive. A build that carries on past a failure
        # here boots a VM with no instructions in it, waits the full fifteen
        # minutes for a preparation that was never going to run, and reports a
        # timeout that says nothing about the real cause.
        if ! tpl_build_prep_drive "$row"; then
            log_error "  could not build the preparation drive for ${name}."
            return 1
        fi
    fi

    if ! tpl_create_build_vm_dispatch "$row" "$name"; then
        # Everything up to the preparation boot is reproducible, so the
        # wreckage -- a VM with a multi-gigabyte disk -- is cleared rather than
        # left for the operator to identify and unpick.
        tpl_cleanup_failed_build_dispatch
        return 1
    fi

    if ! tpl_wait_for_prep 900 "$user"; then
        # Deliberately not cleaned up: the guest holds the prep log that says
        # why it failed, and destroying it would take the evidence with it.
        TPL_BUILD_STARTED="false"
        return 1
    fi

    # Prove the preparation actually happened before sealing.
    #
    # A VM that boots and halts is not evidence the prep ran: a kernel panic,
    # a cloud-init failure or a config drive the guest never read all end the
    # same way. XAPI records the guest agent's version only when the agent has
    # run inside the VM, so its presence is the one signal visible from the
    # host that says the preparation boot did what it was for.
    # The signal is os-version, not PV-drivers-version.
    #
    # Both are written by the guest agent from inside the VM, so either one
    # proves it ran -- but they do not survive shutdown alike. XAPI clears
    # PV-drivers-version when the domain goes away, while os-version and the
    # reported addresses persist. Checked against a live pool: every halted VM
    # there reports PV-drivers-version empty, working ones included, and a
    # correctly prepared build VM shows os-version
    # "Debian GNU/Linux 13 (trixie)" with a kernel string beside it. Guest
    # tools that ship the management agent without versioned PV drivers may
    # also never populate PV-drivers-version at all, even while running.
    #
    # So the check reads os-version off the halted VM, which is exactly the
    # state tpl_wait_for_prep leaves it in. TPL_AGENT_SEEN, recorded during the
    # boot, is accepted as corroboration when it happens to have been caught.
    # Requiring an empty-string test would pass on a VM with no agent at all,
    # so the check is for a distro name -- something only the agent supplies.
    log_info "  confirming the guest agent is installed..."
    local osv
    osv=$(tpl_os_version_dispatch)
    if [[ ! "$osv" =~ [A-Za-z] ]] || [[ "$osv" == "<not in database>" ]]; then
        osv=""
    fi
    if [[ -z "$osv" && ! "${TPL_AGENT_SEEN:-}" =~ [0-9]+\.[0-9]+ ]]; then
        log_error "  the preparation boot finished, but the guest agent is not"
        log_error "  installed -- so XO would never report an IP for VMs built"
        log_error "  from this template."
        log_error "  The build VM is left in place; its log is at"
        log_error "  /var/log/xo-template-prep.log inside it."
        local inspect_key
        inspect_key=$(tpl_save_inspection_key)
        if [[ -n "$inspect_key" ]]; then
            log_error "  find its IP in XO, then:"
            log_error "    ssh -i ${inspect_key} ${user:-<user>}@<vm-ip> 'tail -f /var/log/xo-template-prep.log'"
        else
            log_error "  its SSH key could not be preserved for inspection; use XO's console."
        fi
        TPL_BUILD_STARTED="false"
        return 1
    fi

    log_info "  sealing it as a template..."
    if ! tpl_seal_template_dispatch "$row" "$name"; then
        tpl_cleanup_failed_build_dispatch
        return 1
    fi

    TPL_BUILD_STARTED="false"
    log_success "  ${name} is ready"
    return 0
}

# --- Selection --------------------------------------------------------------

# What the picker's "already on this pool" label is read from.
#
# API path only, and only when it needs no prompt beyond the pool choice: a
# token is set and TEMPLATE_BUILD_METHOD is not ssh. Asked once, before the
# picker opens, because the picker redraws on every key and cannot make a
# round trip per row. The SSH path would need the pool master's password
# before the picker even opened, so it shows no label (TPL_EXISTING_KNOWN
# stays false) and the build still skips what exists. The pool chosen here
# is kept for the build (tpl_api_choose_pool), so labels and build agree.
TPL_EXISTING_NAMES=""
TPL_EXISTING_KNOWN=false
tpl_api_prefetch_existing() {
    TPL_EXISTING_NAMES=""
    TPL_EXISTING_KNOWN=false
    [[ "${TEMPLATE_BUILD_METHOD:-auto}" == "ssh" ]] && return 0
    [[ -n "${XO_API_TOKEN:-}" ]] || return 0

    log_info "Checking Xen Orchestra for templates that are already built..."
    if ! tpl_api_check_auth; then
        # Reported properly once the build method is chosen; here it only
        # means the picker shows no labels.
        return 0
    fi
    local pools resp
    pools=$(tpl_api_get "pools?fields=id,default_SR,name_label" 2>/dev/null) || return 0
    tpl_api_choose_pool "$pools" || return 0
    resp=$(tpl_api_get "vm-templates?fields=name_label,\$pool&limit=10000" 2>/dev/null) || return 0
    resp=$(tpl_json_objects_where "$resp" '$pool' "$TPL_API_POOL_ID")
    TPL_EXISTING_NAMES=$(printf '%s' "$resp" \
        | sed -n 's/.*"name_label"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    TPL_EXISTING_KNOWN=true
    return 0
}

# Whether the picker should label a template name as already built.
tpl_existing_label() {
    [[ "$TPL_EXISTING_KNOWN" == "true" ]] || return 1
    grep -qxF -- "$1" <<<"$TPL_EXISTING_NAMES"
}

# The template library submenu.
#
# Driven by the same keys as the main menu — arrows to move, space to select,
# enter to confirm — rather than a numbered prompt, so the two do not teach
# different habits for the same job. Multi-select: everything ticked is built
# in one run.
#
# It draws its own rows rather than reusing draw_menu, which is bound to the
# main menu's two-column grid and its parallel MENU_* arrays. A catalogue that
# grows one row per distribution wants a plain list.
tpl_prompt_selection() {
    local count=${#TPL_CATALOG[@]}
    local -a picked
    local i
    for ((i = 0; i < count; i++)); do picked[i]=0; done

    # Start on the first row that can actually be built.
    #
    # The catalogue is sorted alphabetically, so whichever distribution sorts
    # first may well be a placeholder -- and opening with the cursor on a row
    # where SPACE does nothing reads as a broken menu rather than an inert
    # entry. Falls back to 0 if every row is a placeholder, which cannot
    # happen today but leaves the cursor somewhere valid if it ever did.
    local cursor=0
    for ((i = 0; i < count; i++)); do
        if ! tpl_is_placeholder "${TPL_CATALOG[$i]}"; then
            cursor=$i
            break
        fi
    done

    # Terminal state is restored on every exit path, including the ones that
    # leave through `return`: a submenu that swallows the cursor or leaves echo
    # off makes the whole script look hung afterwards.
    local saved_tpl_stty
    saved_tpl_stty=$(stty -g 2>/dev/null) || saved_tpl_stty=""
    menu_hide_cursor
    stty -echo 2>/dev/null || true
    _tpl_restore_term() {
        menu_show_cursor
        if [[ -z "$saved_tpl_stty" ]] || ! stty "$saved_tpl_stty" 2>/dev/null; then stty echo 2>/dev/null; fi
    }

    local row display user
    while true; do
        clear
        echo ""
        printf '  %sVM Template Library%s\n' "$M_BOLD" "$M_RESET"
        echo ""
        printf '  %sCloud-init templates built from each distribution'"'"'s own published%s\n' "$M_DIM" "$M_RESET"
        printf '  %simage. Once built they appear in Xen Orchestra under New -> VM.%s\n' "$M_DIM" "$M_RESET"
        echo ""

        for ((i = 0; i < count; i++)); do
            row="${TPL_CATALOG[$i]}"
            display=$(tpl_field "$row" 2)
            user=$(tpl_field "$row" 5)

            # A placeholder is shown, but not as something that can be
            # chosen: no tick box to fill in, the name dimmed to the same
            # weight as the note beside it, and "Coming Soon..." where a real
            # row says what it logs in as.
            #
            # No pointer branch here: tpl_next_selectable skips these, so the
            # cursor cannot come to rest on one and a pointer could never be
            # drawn. Keeping the check would suggest otherwise to the next
            # reader.
            if tpl_is_placeholder "$row"; then
                printf '      %s%s  Coming Soon...%s\n' \
                    "$M_DIM" "$display" "$M_RESET"
                continue
            fi

            local mark="[ ]"
            [[ ${picked[$i]} -eq 1 ]] && mark="[${M_GREEN}✓${M_RESET}]"

            local pointer="  "
            local label="$display"
            if ((i == cursor)); then
                pointer="${M_CYAN}▸${M_RESET} "
                label="${M_BOLD}${display}${M_RESET}"
            fi

            # Say plainly which of these already exist, so a re-run is not a
            # guess about what a build would actually do. Read from the list
            # tpl_api_prefetch_existing fetched: there is no pool connection
            # yet, so a per-row check here could never answer. On the row's
            # own line, so every template is one line and the list stays even.
            local existing=""
            if tpl_existing_label "$(tpl_template_name "$display")"; then
                existing="  already on this pool"
            fi

            printf '  %s%s %s %s(login: %s)%s%s\n' \
                "$pointer" "$mark" "$label" "$M_DIM" "$user" "$existing" "$M_RESET"
        done

        echo ""
        local n_sel=0
        for ((i = 0; i < count; i++)); do ((picked[i] == 1)) && n_sel=$((n_sel + 1)); done
        printf '  %sSelected: %d%s\n' "$M_DIM" "$n_sel" "$M_RESET"
        echo ""
        printf '  %s↑↓ Navigate   SPACE Select/Deselect   ENTER Confirm   Q Back%s\n' "$M_DIM" "$M_RESET"

        menu_read_key
        case "$MENU_KEY" in
            UP)
                cursor=$(tpl_next_selectable "$cursor" -1 "$count")
                ;;
            DOWN)
                cursor=$(tpl_next_selectable "$cursor" 1 "$count")
                ;;
            SPACE)
                # Placeholders cannot be ticked. Silently ignored rather than
                # warned about: the row already says "Coming Soon...", so a
                # message would only repeat what is on screen.
                if ! tpl_is_placeholder "${TPL_CATALOG[$cursor]}"; then
                    picked[cursor]=$((1 - picked[cursor]))
                fi
                ;;
            ENTER)
                break
                ;;
            QUIT)
                # Backing out is a normal outcome, not a failure: returning
                # non-zero here would be caught by the script's ERR trap and
                # printed as an error. The empty selection is the signal.
                #
                # Back to the main menu, as Q in Custom Plugins does (#122):
                # without MENU_REOPEN_MAIN, run_menu's loop ends and so does
                # the script. Ignored when run as --build-templates, where
                # there is no menu to go back to.
                _tpl_restore_term
                clear
                TPL_SELECTED=()
                MENU_REOPEN_MAIN=true
                return 0
                ;;
        esac
    done

    _tpl_restore_term
    clear

    TPL_SELECTED=()
    for ((i = 0; i < count; i++)); do
        ((picked[i] == 1)) && TPL_SELECTED+=("${TPL_CATALOG[$i]}")
    done

    return 0
}

# Clean up after a template build run.
#
# Mirrors deploy_cleanup: closes the shared SSH connection, then removes the
# working directory the prep key and config drive live in.
tpl_cleanup() {
    tpl_cleanup_failed_build_dispatch
    if [[ -n "${DEPLOY_SSH_CTL:-}" && -S "${DEPLOY_SSH_CTL}" ]]; then
        ssh -o ControlPath="$DEPLOY_SSH_CTL" -O exit \
            "${HOST_USERNAME}@${POOL_MASTER_IP}" 2>/dev/null || true
    fi
    if [[ -n "${DEPLOY_WORKDIR:-}" && -d "$DEPLOY_WORKDIR" ]]; then
        if [[ -f "${DEPLOY_WORKDIR}/tpl_key" ]] && command -v shred >/dev/null 2>&1; then
            shred -u "${DEPLOY_WORKDIR}/tpl_key" 2>/dev/null || true
        fi
        rm -rf "$DEPLOY_WORKDIR"
    fi
    # The API path's image staging directory (see tpl_api_import_image). A run
    # stopped mid-download would otherwise leave gigabytes in /var/tmp, which
    # nothing clears at boot.
    if [[ -n "${TPL_API_STAGE_DIR:-}" && -d "$TPL_API_STAGE_DIR" ]]; then
        rm -rf "$TPL_API_STAGE_DIR"
    fi
    TPL_API_STAGE_DIR=""
}

# Resolve the storage and network the build runs on.
#
# Neither is a user-facing choice here, unlike --deploy where the operator is
# picking where a long-lived VM will live. A template's SR holds only the
# template's own disk, and its network is used once, for the preparation boot --
# both are chosen again in New VM every time a VM is created from it. Prompting
# for them asks the operator to make a decision that does not survive the build.
tpl_resolve_storage() {
    local pool
    pool=$(dom0_xe "pool-list params=uuid --minimal" 2>/dev/null | tr -d '\r' | cut -d',' -f1)
    DEPLOY_SR_UUID=$(dom0_xe "pool-param-get uuid=${pool} param-name=default-SR" 2>/dev/null | tr -d '\r')

    if [[ -z "$DEPLOY_SR_UUID" || "$DEPLOY_SR_UUID" == "<not in database>" ]]; then
        # No default set on the pool. Fall back to the user SR with the most
        # free space rather than failing: any of them can hold the template.
        DEPLOY_SR_UUID=$(dom0_exec 'best=""; bestfree=0
            for u in $(xe sr-list content-type=user params=uuid --minimal | tr "," " "); do
                size=$(xe sr-param-get uuid=$u param-name=physical-size 2>/dev/null)
                used=$(xe sr-param-get uuid=$u param-name=physical-utilisation 2>/dev/null)
                free=$(( size - used ))
                if [ "$free" -gt "$bestfree" ]; then bestfree=$free; best=$u; fi
            done
            echo "$best"' | tr -d '\r')
    fi

    if [[ -z "$DEPLOY_SR_UUID" ]]; then
        log_error "No usable storage repository found on this pool."
        return 1
    fi

    local label
    label=$(dom0_xe "sr-param-get uuid=${DEPLOY_SR_UUID} param-name=name-label" 2>/dev/null | tr -d '\r')
    log_info "Storage: ${label:-$DEPLOY_SR_UUID} (the pool default)"
    return 0
}

# Pick the network the preparation boot uses.
#
# XCP-ng has no "default network" flag, so the management network is the
# closest thing: it carries the pool's own traffic, so it is reachable and has
# DHCP wherever the host does. The prep boot needs an address only long enough
# to install the guest tools from the attached ISO.
tpl_resolve_network() {
    DEPLOY_NETWORK_UUID=$(dom0_xe "pif-list management=true params=network-uuid --minimal" 2>/dev/null | tr -d '\r' | cut -d',' -f1)

    if [[ -z "$DEPLOY_NETWORK_UUID" ]]; then
        DEPLOY_NETWORK_UUID=$(dom0_xe "network-list params=uuid --minimal" 2>/dev/null | tr -d '\r' | cut -d',' -f1)
    fi

    if [[ -z "$DEPLOY_NETWORK_UUID" ]]; then
        log_error "No network found on this pool."
        return 1
    fi

    local label
    label=$(dom0_xe "network-param-get uuid=${DEPLOY_NETWORK_UUID} param-name=name-label" 2>/dev/null | tr -d '\r')
    log_info "Network: ${label:-$DEPLOY_NETWORK_UUID} (the management network)"
    return 0
}

# ============================================================================
# Reaching the pool through Xen Orchestra's API
#
# --build-templates has always driven `xe` over SSH on the pool master. That
# still works and is still the fallback, but it needs dom0's root password,
# and everything it does by hand -- creating the VM, importing the disk,
# building the cloud-init drive -- Xen Orchestra now exposes over its own API.
#
# Where this runs from decides which is convenient. Deployed by --deploy, this
# repo lives at /opt/install_xen_orchestra *inside* the XO VM and is where
# --update is run from, so XO is on localhost and the operator already keeps an
# API token in xo-config.cfg for the pre-update running-task check. Run from a
# workstation against a pool that has no XO yet, none of that is true and SSH
# is the only way in.
#
# TEMPLATE_BUILD_METHOD picks between them:
#
#   auto  (default)  API when the preflight passes, SSH otherwise.
#   api              API only; a failed preflight is a hard error.
#   ssh              SSH only; the API is never contacted.
#
# ---------------------------------------------------------------------------
# Why the API path still needs xo-cli
# ---------------------------------------------------------------------------
#
# Not everything has a REST route yet. Verified against a live instance running
# REST API 0.39.0 by reading its own OpenAPI document at
# /rest/v0/docs/swagger.json -- 224 paths, and neither of these among them:
#
#   - Sealing the build VM into a template. /vm-templates is read, delete and
#     tags only, and PATCH /vms/{id} takes 34 properties without an is_template
#     among them. The operation exists in XO's JSON-RPC API as
#     vm.convertToTemplate.
#   - Inserting the guest-tools ISO. Likewise JSON-RPC only, as vm.insertCd.
#
# xo-cli speaks that JSON-RPC API, so the API path is REST for the bulk of the
# work and xo-cli for those two steps. Vates is actively growing the REST API
# -- POST /pools/{id}/actions/create_vm, which this path depends on, is itself
# recent -- so both are expected to arrive there eventually, at which point the
# xo-cli dependency can go.
#
# ---------------------------------------------------------------------------
# The preflight decides once, before any build work
# ---------------------------------------------------------------------------
#
# Everything that can send us down the SSH path is checked up front: XO
# reachable, token accepted, xo-cli present. That ordering is deliberate. A
# fallback partway through a build would ask for dom0's root password ten
# minutes into an image download, with a half-built VM already on the pool --
# so once a build starts the method is fixed, and a failure after that point is
# reported as a failure and cleaned up by tpl_cleanup_failed_build.
#
# "Half-built VM" means the throwaway one the builder boots to install the
# guest agent, which XO shows as "[building template] ...". A sealed template
# is never touched by any of this.
# ============================================================================

# Which method the current run is using: "api" or "ssh". Set by
# tpl_select_build_method and read by the build steps.
TPL_BUILD_METHOD=""
# HTTP status and curl exit of the most recent API call, so a failure can name
# which of several unrelated causes it actually was.
TPL_API_LAST_CODE=""
TPL_API_LAST_CURL_RC=""
# The base URL the last call actually used, so an error names the right one.
TPL_API_BASE_USED=""
# Every base URL the last call tried, for a failure that names them all.
TPL_API_TRIED=""
# Why the last asynchronous action failed, for the caller to report.
TPL_API_TASK_ERROR=""
# The id the last asynchronous action produced, set in the caller's own shell.
TPL_API_TASK_RESULT=""
# Name of the throwaway disk create_vm needs before it will build a cloud-init
# drive. Written by tpl_api_vm_create_body and matched by
# tpl_api_drop_placeholder_disk, so the two must agree exactly.
#
# Deliberately says neither "cloud-init" nor "cidata": tpl_api_seal_template
# finds the drive to detach by matching those words against the VM's disk
# names, and a placeholder named after what it is for would match that pattern
# too.
TPL_API_PLACEHOLDER_DISK="xo-template-build scratch (safe to delete)"

# Base URL for XO's API.
#
# XO_URL wins when set. Falling back to localhost is what makes the in-VM case
# need no configuration at all: deployed by --deploy, this script runs on the
# XO VM itself. HTTPS_PORT is XO's own configured port, so a non-default port
# is picked up without being restated here.
tpl_api_base_url() {
    if [[ -n "${XO_URL:-}" ]]; then
        printf '%s' "${XO_URL%/}"
    elif [[ -n "${PUBLIC_URL:-}" ]]; then
        # See tpl_api_request: PUBLIC_URL already records where this XO is
        # reachable, so it answers this without a second key being set.
        printf '%s' "${PUBLIC_URL%/}"
    else
        printf 'https://localhost:%s' "${HTTPS_PORT:-443}"
    fi
}

# GET a REST path and print the response body. Returns non-zero on any
# non-2xx, with the body still printed so the caller can log XO's own error.
tpl_api_get() {
    local path="$1"
    # Modelled on check_active_xo_tasks, which has been talking to this same
    # REST API from this same script for far longer: try HTTPS on XO's
    # configured port, fall back to HTTP. Only one of the two answers on a
    # given install, and which one depends on how XO was set up -- so a client
    # that tries only HTTPS fails on a plain-HTTP instance and reports it as an
    # unreachable server.
    #
    # The status is returned through TPL_API_LAST_CODE, which the caller reads
    # only when it did not capture this function in $( ) -- see
    # tpl_api_request, which exists so the two cannot be confused.
    tpl_api_request GET "$path" ""
}

# One REST call. Prints the response body; sets TPL_API_LAST_CODE.
#
# Deliberately not a $( ) wrapper around curl: a command substitution runs in a
# subshell, so a status assigned inside it never reaches the caller. Everything
# the caller needs therefore comes back either on stdout (the body, which the
# caller may capture) or in a global set here (the status, which it may not).
tpl_api_request() {
    local method="$1" path="$2" body="$3"
    local proto port base http_code rc resp_file

    resp_file=$(mktemp --tmpdir xo-api-XXXXXX)
    TPL_API_LAST_CODE=""
    TPL_API_LAST_CURL_RC=""
    # Every base tried, so a failure can say what it actually attempted. Only
    # reporting the last one names http://localhost:80 for an XO that serves
    # HTTPS -- which reads as "you configured the wrong port" when the real
    # story is that both were refused.
    TPL_API_TRIED=""

    for proto in https http; do
        # An explicit URL names its own scheme and port, so it is used as given
        # rather than being probed both ways.
        #
        # PUBLIC_URL is honoured when XO_URL is unset. It already means "where
        # this XO is reachable" -- it is what gets written into config.toml as
        # publicUrl -- so an operator who has set it has already answered this
        # question, and asking them to repeat it under a second key is how you
        # end up with two settings that disagree.
        if [[ -n "${XO_URL:-}" ]]; then
            base="${XO_URL%/}"
        elif [[ -n "${PUBLIC_URL:-}" ]]; then
            base="${PUBLIC_URL%/}"
        elif [[ "$proto" == "https" ]]; then
            base="https://localhost:${HTTPS_PORT:-443}"
        else
            base="http://localhost:${HTTP_PORT:-80}"
        fi

        # -L, and --post301/302/303 to keep a POST a POST across the hop.
        #
        # An XO behind a reverse proxy answers 3xx for perfectly ordinary
        # reasons -- a trailing slash, a hostname canonicalisation, an ingress
        # rule -- and without -L that arrives here as "returned HTTP 307",
        # which reads as a broken API rather than a redirect nobody followed.
        # Every other curl in this script already does this; these calls were
        # the exception.
        local args=(-s --max-time 60 -k -L --post301 --post302 --post303
            --output "$resp_file" --write-out '%{http_code}')
        [[ "$method" != "GET" ]] && args+=(-X "$method")
        if [[ -n "$body" ]]; then
            args+=(-H 'Content-Type: application/json' --data-binary "$body")
        fi

        # The token goes in on the curl line itself, not in args: a process
        # substitution's pipe is only guaranteed open for the command it is
        # written on. See xo_cookie_config.
        rc=0
        http_code=$(curl "${args[@]}" -K <(xo_cookie_config XO_API_TOKEN) \
            "${base}/rest/v0/${path#/}" 2>/dev/null) || rc=$?

        TPL_API_LAST_CODE="$http_code"
        TPL_API_LAST_CURL_RC="$rc"
        TPL_API_BASE_USED="$base"
        TPL_API_TRIED="${TPL_API_TRIED:+${TPL_API_TRIED}, }${base}"

        # A reply of any kind settles which protocol this XO speaks; only a
        # failure to get one at all is worth trying the other way.
        if [[ "$http_code" != "000" && -n "$http_code" ]]; then
            break
        fi
        # An explicit URL, from either key, is not second-guessed.
        [[ -n "${XO_URL:-}${PUBLIC_URL:-}" ]] && break
    done

    cat "$resp_file"
    rm -f "$resp_file"

    [[ "$TPL_API_LAST_CODE" =~ ^2 ]] || return 1
    return 0
}

# Check that XO is reachable and the token is accepted.
#
# /rest/v0/users/me is the cheapest authenticated endpoint and, unlike a
# collection, says something useful about *which* account the token belongs to
# -- worth logging, because the REST API requires an admin account and a token
# from a non-admin user fails later in ways that do not mention permissions.
tpl_api_check_auth() {
    # Handles the XO API token or password: no XO_DEBUG trace inside, see the
    # note at the top of this file.
    local -
    set +x
    if [[ -z "${XO_API_TOKEN:-}" ]]; then
        TPL_API_UNAVAILABLE_REASON="no XO_API_TOKEN (or XO_TASK_CHECK_TOKEN) in ${CONFIG_FILE##*/}"
        return 1
    fi

    # Not captured with $( ): that runs in a subshell and the status set inside
    # it would be lost, which is exactly how every failure here came to report
    # as "could not reach XO" -- including a token the server read and
    # rejected, sending the operator to check a URL that was never at fault.
    # The body goes to a file; the status comes back in a global.
    local resp_file
    resp_file=$(mktemp --tmpdir xo-api-me-XXXXXX)
    tpl_api_request GET "users/me" "" >"$resp_file" 2>/dev/null || true
    local resp
    resp=$(<"$resp_file")
    rm -f "$resp_file"

    local base="${TPL_API_BASE_USED:-$(tpl_api_base_url)}"

    if [[ ! "${TPL_API_LAST_CODE:-}" =~ ^2 ]]; then
        case "${TPL_API_LAST_CODE:-000}" in
            401 | 403)
                TPL_API_UNAVAILABLE_REASON="XO at ${base} rejected the token (HTTP ${TPL_API_LAST_CODE}) -- it must belong to an admin account, and tokens expire, so create a fresh one in XO and put it in ${CONFIG_FILE##*/}"
                ;;
            404)
                TPL_API_UNAVAILABLE_REASON="XO at ${base} has no users/me route (HTTP 404), so its REST API predates what this needs"
                ;;
            000 | "")
                TPL_API_UNAVAILABLE_REASON="could not reach XO -- tried ${TPL_API_TRIED:-$base} (curl exit ${TPL_API_LAST_CURL_RC:-?}). If XO is not on this machine, set XO_URL in ${CONFIG_FILE##*/}; if it is, check that xo-server is running and listening on those ports"
                ;;
            3??)
                # Redirects are followed, so one arriving here means the chain
                # did not end anywhere useful -- a proxy loop, or a hop to a
                # host that is not this XO.
                TPL_API_UNAVAILABLE_REASON="XO at ${base} redirected users/me (HTTP ${TPL_API_LAST_CODE}) and following it did not reach the API -- if XO is behind a reverse proxy, set XO_URL to the address the proxy serves it on"
                ;;
            *)
                TPL_API_UNAVAILABLE_REASON="XO at ${base} returned HTTP ${TPL_API_LAST_CODE} for users/me"
                ;;
        esac
        return 1
    fi

    TPL_API_ACCOUNT=$(tpl_json_field "$resp" "email")
    TPL_API_ACCOUNT="${TPL_API_ACCOUNT:-unknown}"
    return 0
}

# Offer to install xo-cli, which the API path needs for the two operations
# with no REST route (see the block above).
#
# Prompted rather than silent: this installs a package globally with sudo, and
# the SSH path is a perfectly good answer for someone who would rather not.
# Under --non-interactive there is nobody to ask, so a missing xo-cli simply
# routes the run to SSH.
tpl_api_ensure_xo_cli() {
    if command -v xo-cli >/dev/null 2>&1; then
        return 0
    fi

    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        TPL_API_UNAVAILABLE_REASON="xo-cli is not installed"
        return 1
    fi

    echo ""
    log_info "The API path needs xo-cli for two steps XO's REST API does not"
    log_info "cover yet: sealing the build VM into a template, and attaching"
    log_info "the guest-tools ISO."
    echo ""

    if ! command -v npm >/dev/null 2>&1; then
        TPL_API_UNAVAILABLE_REASON="xo-cli is not installed and npm was not found to install it"
        return 1
    fi

    if ! prompt_yes_no "Install xo-cli now (npm i -g xo-cli)?"; then
        TPL_API_UNAVAILABLE_REASON="xo-cli is not installed"
        return 1
    fi

    check_sudo
    log_info "Installing xo-cli..."
    if ! run_cmd sudo npm i -g xo-cli; then
        TPL_API_UNAVAILABLE_REASON="xo-cli could not be installed"
        return 1
    fi

    log_success "xo-cli installed"
    return 0
}

# Make sure qemu-img is available for the API path, which converts a qcow2
# image to raw on *this* machine before uploading it (XO's import endpoint
# takes raw and VHD only). The SSH path does the same conversion on the pool
# master, where qemu-img is part of dom0 -- so a missing qemu-img here is a
# reason to use SSH, not a reason to fail.
#
# Only the templates actually chosen decide whether it is needed: an all-Debian
# selection ships raw images and converts nothing.
#
# Offered the same way as xo-cli and xorriso: prompt, then install with the
# detected package manager. The package name is not the same everywhere --
# qemu-utils on Debian/Ubuntu, qemu-tools on openSUSE, qemu-img on the RPM and
# Arch families -- but the binary is always qemu-img.
tpl_api_ensure_qemu_img() {
    local row needs_convert=0
    for row in "${TPL_SELECTED[@]}"; do
        case "$(tpl_field "$row" 4)" in
            *.raw) ;;
            *) needs_convert=1 ;;
        esac
    done
    ((needs_convert)) || return 0

    command -v qemu-img >/dev/null 2>&1 && return 0

    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        TPL_API_UNAVAILABLE_REASON="qemu-img is not installed, and every selected image is a qcow2 that must be converted before upload"
        return 1
    fi

    if ! detect_package_manager_soft; then
        TPL_API_UNAVAILABLE_REASON="qemu-img is not installed and no known package manager was found to install it"
        return 1
    fi

    local pkg
    case "$PKG_MANAGER" in
        apt) pkg="qemu-utils" ;;
        zypper) pkg="qemu-tools" ;;
        *) pkg="qemu-img" ;;
    esac

    echo ""
    log_info "The API path converts each qcow2 image to raw on this machine"
    log_info "before uploading it to XO, which needs qemu-img."
    echo ""

    if ! prompt_yes_no "Install ${pkg} now (${PKG_INSTALL} ${pkg})?"; then
        TPL_API_UNAVAILABLE_REASON="qemu-img is not installed"
        return 1
    fi

    check_sudo
    log_info "Installing ${pkg}..."
    # shellcheck disable=SC2086
    if ! run_cmd $PKG_INSTALL "$pkg" || ! command -v qemu-img >/dev/null 2>&1; then
        TPL_API_UNAVAILABLE_REASON="${pkg} could not be installed"
        return 1
    fi

    log_success "${pkg} installed"
    return 0
}

# Decide how this run will reach the pool, and say so.
#
# Runs before any build work. Sets TPL_BUILD_METHOD to "api" or "ssh"; returns
# non-zero only when TEMPLATE_BUILD_METHOD=api was asked for explicitly and
# cannot be honoured, because silently doing the other thing is exactly what an
# explicit setting is asking us not to do.
tpl_select_build_method() {
    TPL_API_UNAVAILABLE_REASON=""
    TPL_API_ACCOUNT=""

    local want="${TEMPLATE_BUILD_METHOD:-auto}"

    if [[ "$want" == "ssh" ]]; then
        TPL_BUILD_METHOD="ssh"
        log_info "Build method: SSH to the pool master (TEMPLATE_BUILD_METHOD=ssh)."
        return 0
    fi

    log_info "Checking whether Xen Orchestra's API can be used..."

    if tpl_api_check_auth && tpl_api_ensure_xo_cli && tpl_api_ensure_qemu_img; then
        TPL_BUILD_METHOD="api"
        log_success "Build method: Xen Orchestra API at $(tpl_api_base_url) as ${TPL_API_ACCOUNT}."
        return 0
    fi

    if [[ "$want" == "api" ]]; then
        log_error "TEMPLATE_BUILD_METHOD=api, but the API path is unavailable:"
        log_error "  ${TPL_API_UNAVAILABLE_REASON}"
        log_error "Fix that, or set TEMPLATE_BUILD_METHOD=auto to fall back to SSH."
        return 1
    fi

    TPL_BUILD_METHOD="ssh"
    log_info "Using SSH to the pool master: ${TPL_API_UNAVAILABLE_REASON}."
    return 0
}

# Dependencies both build paths need, checked before the method is chosen.
#
# THIS IS A DELIBERATE THIRD DEPENDENCY CHECK, and the reason is the whole
# point of it: check_required_commands covers what the installer needs on the
# XO host, deploy_check_local_deps covers what an SSH-driven pool operation
# needs, and neither describes a run that may take either path and does not yet
# know which. Do not merge them, and do not add a fourth -- if a new path needs
# a different set, extend one of these three with an argument.
#
# Deliberately smaller than deploy_check_local_deps. That function insists on
# an ISO writer and the openssh client suite, which are the SSH path's
# requirements: the API path builds no ISO -- XO builds the config drive from
# the cloud-init document it is handed -- and opens no SSH connection. Making
# the API path install xorriso to do neither would be the sort of unnecessary
# dependency that sends someone to the SSH path for no reason.
#
# What is left is what genuinely serves both: curl for every transfer, and
# ssh-keygen for the throwaway key baked into the preparation config.
tpl_check_local_deps() {
    local missing=()
    for cmd in curl ssh-keygen; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required commands: ${missing[*]}"
        log_error "Install curl and your distribution's openssh-client package."
        exit 1
    fi
}

# --- Entry point ------------------------------------------------------------

build_vm_templates() {
    echo ""
    echo "=============================================="
    echo "  Build cloud-init VM templates"
    echo "=============================================="
    echo ""
    echo "  Builds ready-to-use VM templates on your XCP-ng pool from the"
    echo "  distributions' own published cloud images, so 'New VM' in Xen"
    echo "  Orchestra offers them the way XOA's Hub does."
    echo ""
    echo "  A template on XCP-ng is a VM record with its template flag set, so"
    echo "  each one is built by creating a VM, importing the image into it,"
    echo "  booting it once, and then sealing it. The boot is what installs the"
    echo "  XCP-ng guest agent -- without it XO never reports a VM's IP address"
    echo "  -- and what clears the machine-specific state a clone must not"
    echo "  inherit. A VM named '[building template] ...' will appear in XO"
    echo "  while that happens and disappear when it is sealed."
    echo ""
    echo "  Expect roughly five to ten minutes per template, most of it the"
    echo "  image download."
    echo ""
    echo "  Nothing is installed on this machine and your XO install is not"
    echo "  touched; the work happens on the pool."
    echo ""

    # The build steps talk to the pool and to XO directly (dom0_xe, curl,
    # xo-cli), not through run_cmd, so nothing below honours DRY_RUN. Stop
    # here, as --deploy does, rather than build for real.
    if [[ "$DRY_RUN" == "true" ]]; then
        log_warning "[DRY-RUN] --build-templates creates VMs and templates on the pool and"
        log_warning "[DRY-RUN] cannot be meaningfully simulated. No changes were made."
        return 0
    fi

    # Deliberately not deploy_check_local_deps: that insists on an ISO writer
    # and the openssh client suite, which the API path needs neither of -- it
    # hands the cloud-init document to XO and never opens an SSH connection.
    # The SSH path's dependencies are checked once that path is chosen.
    tpl_check_local_deps

    TPL_API_POOL_ID=""
    tpl_api_prefetch_existing

    tpl_prompt_selection
    if [[ ${#TPL_SELECTED[@]} -eq 0 ]]; then
        log_info "No templates selected."
        return 0
    fi

    # Everything below writes into DEPLOY_WORKDIR -- the SSH control socket, the
    # pinned host key, the generated prep drive -- and the helpers build those
    # paths by interpolation. An unset workdir does not fail loudly: the paths
    # resolve to the filesystem root and the run dies on "Permission denied"
    # from ssh, which reads as a wrong password rather than a missing directory.
    DEPLOY_WORKDIR=$(mktemp -d --tmpdir xo-templates-XXXXXX)
    chmod 700 "$DEPLOY_WORKDIR"
    add_exit_cleanup tpl_cleanup

    # Decided here, before anything is created on the pool, so a fallback to
    # SSH happens while the only cost is a credentials prompt. See the comment
    # block above tpl_select_build_method.
    tpl_select_build_method || return 1

    # The SSH path reuses the deploy path's connection: same pool, same host
    # key pinning, same credentials prompt. Nothing there needs a second way
    # in. The API path talks to XO instead and never asks for dom0's password.
    if [[ "$TPL_BUILD_METHOD" == "ssh" ]]; then
        deploy_check_local_deps
        deploy_connect_pool_master
        tpl_resolve_storage || return 1
        tpl_resolve_network || return 1
    else
        tpl_api_resolve_targets || return 1
    fi

    echo ""
    echo "=============================================="
    echo "  Summary"
    echo "=============================================="
    local row
    for row in "${TPL_SELECTED[@]}"; do
        printf '  %s\n' "$(tpl_template_name "$(tpl_field "$row" 2)")"
    done
    echo ""
    local prompt="Build this template?"
    ((${#TPL_SELECTED[@]} > 1)) && prompt="Build these ${#TPL_SELECTED[@]} templates?"
    prompt_yes_no "$prompt" || {
        log_info "Cancelled."; return 0
    }

    local built=0 failed=0 skipped=0
    for row in "${TPL_SELECTED[@]}"; do
        if tpl_build_one "$row"; then
            # A template that already existed returns success too, but was
            # not built: counted apart so the summary does not claim it.
            if [[ "$TPL_SKIPPED" == "true" ]]; then
                skipped=$((skipped + 1))
            else
                built=$((built + 1))
            fi
        else
            failed=$((failed + 1))
            log_error "  build failed; continuing with the rest."
        fi
    done

    echo ""
    echo "=============================================="
    local skip_note=""
    ((skipped > 0)) && skip_note=", ${skipped} skipped (already on the pool)"
    if ((failed == 0)); then
        log_success "Done. ${built} template(s) built${skip_note}."
    else
        log_warning "Done. ${built} succeeded, ${failed} failed${skip_note}."
    fi
    echo "=============================================="
    echo ""
    echo "  In Xen Orchestra: New -> VM, then pick one of these templates."
    echo "  Set the name, CPU, memory, disk size and network there; the disk"
    echo "  grows to whatever size you ask for on first boot."
    echo ""
    echo "  Log in with the account named in the template's description, or"
    echo "  supply your own cloud-config at creation time to install an SSH"
    echo "  key and any packages you want."
    echo ""
}

# ============================================================================
# Interactive Menu System
# Provides TUI menu rendering and keyboard navigation
# ============================================================================

# Menu terminal control sequences
M_CSI=$'\x1b['
M_BOLD="${M_CSI}1m"
M_DIM="${M_CSI}2m"
M_RESET="${M_CSI}0m"
M_RED="${M_CSI}31m"
M_GREEN="${M_CSI}32m"
M_YELLOW="${M_CSI}33m"
M_BLUE="${M_CSI}34m"
# M_MAGENTA/M_BLINK complete the ANSI palette but aren't used by the current menu.
# shellcheck disable=SC2034
M_MAGENTA="${M_CSI}35m"
M_CYAN="${M_CSI}36m"
# shellcheck disable=SC2034
M_BLINK="${M_CSI}5m"
M_REVERSE="${M_CSI}7m"

# Menu item names, in draw order: the first half fills the left column top to
# bottom, the second half the right column. With an odd number of items the
# left column gets the extra one and the right column ends a row early. The
# split is computed by menu_derive_layout, so adding an item here is all that is
# needed.
MENU_NAMES=(
    "Install Xen Orchestra"
    "Update Xen Orchestra"
    "Rename Sample-xo-config.cfg"
    "Install XO Proxy"
    "Deploy Xen Orchestra to a new VM"
    "VM Template Library"
    "TwinStor"
    "Reconfigure Xen Orchestra"
    "Rebuild Xen Orchestra"
    "Edit xo-config.cfg"
    "Restore Backup"
    "Adjust Xen Orchestra Memory Allocation"
    "Custom Plugins"
    "XOSTOR *"
)
MENU_HINTS=(
    ""
    ""
    ""
    ""
    "(creates the VM for you)"
    "(cloud-init templates for New VM)"
    "(2-host replicated shared storage, tech preview)"
    "(made changes to config)"
    "(wipe & reinstall maintain settings)"
    ""
    ""
    ""
    "(NanoKVM power control, host power manager, ...)"
    "(LINSTOR/DRBD storage, 3+ hosts; * unsupported for XO from sources)"
)

MENU_TITLE="Install Xen Orchestra from Sources Setup and Update"

# Derive the grid from the item list rather than writing the counts down a
# second place to drift from. The layout is always two columns: an odd number
# of items gives the extra one to the left column, leaving the right column one
# row short, rather than dropping it into a centered row of its own. Indices run
# down the left column and then down the right, so MENU_NAMES reads in draw
# order. MENU_CENTER_COUNT stays at 0 — the centered row is retained in the
# navigation and drawing code as a no-op path so the two-column grid is the only
# case that can be reached.
menu_derive_layout() {
    MENU_TOTAL=${#MENU_NAMES[@]}
    MENU_LEFT_COUNT=$(((MENU_TOTAL + 1) / 2))
    MENU_RIGHT_COUNT=$((MENU_TOTAL - MENU_LEFT_COUNT))
    MENU_CENTER_COUNT=0
}
menu_derive_layout

MENU_CURSOR=0
MENU_SELECTED=()
for ((_menu_i = 0; _menu_i < MENU_TOTAL; _menu_i++)); do
    MENU_SELECTED[_menu_i]=0
done
unset _menu_i
MCOL=0
MROW=0
# Last key read by menu_read_key (set as a global so the read can stay out of a
# subshell — see menu_read_key)
MENU_KEY=""

# Set by the SIGWINCH trap; polled by menu_read_key
MENU_RESIZED=0

# When a caller sets this true before menu_interactive_pick, Q backs out of
# that picker instead of quitting the whole script -- see MENU_CANCELLED.
# The top-level menu never sets it, so Q there still exits the script as
# before.
MENU_ALLOW_CANCEL=false

# Set true (by menu_interactive_pick's QUIT handler) when the picker was
# backed out of rather than confirmed with ENTER. Reset to 0 at the top of
# every menu_interactive_pick call; a caller checks it right after that call
# returns.
MENU_CANCELLED=0

# Set true by a submenu (e.g. manage_custom_plugins) to tell run_menu's loop
# to redisplay the top-level menu instead of letting the script end.
MENU_REOPEN_MAIN=false

# How long menu_read_key waits before letting a pending SIGWINCH trap run. Also
# the worst-case delay between resizing the window and seeing the reflow.
MENU_READ_TIMEOUT=0.2

# Blank columns between the two menu columns
MENU_COL_GAP=4

# Layout state, recomputed from the terminal size on every draw by
# menu_compute_layout. Nothing here is a fixed dimension: the menu shrinks by
# dropping detail (hints, branch names, the banner box, spacer rows) rather than
# by letting lines run off the right edge.
ML_TERM_W=80      # terminal width in columns
ML_TERM_H=24      # terminal height in rows
ML_CONTENT_W=84   # width of the drawn block
ML_COL_W=42       # left column width, two-column mode only
ML_TWO_COL=1      # 1 = two columns, 0 = single stacked column
ML_HINTS=1        # 1 = show the dim hint text after an item name
ML_BRANCHES=1     # 1 = show "(Branch: x)" in the header info block
ML_BANNER=1       # 1 = boxed banner, 0 = plain one-line title
ML_LEGEND=1       # 1 = show the key legend
ML_BLANKS=1       # 1 = show blank spacer rows
ML_TOO_SMALL=0    # 1 = terminal cannot fit even the minimal layout
ML_MIN_W=0        # minimum usable width, reported when ML_TOO_SMALL=1
ML_MIN_H=0        # minimum usable height, reported when ML_TOO_SMALL=1
ML_INFO_LABELS=() # header info labels, built by menu_compute_layout
ML_INFO_VALUES=() # header info values, matching ML_INFO_LABELS

# Widest content width any menu screen has drawn at so far this run. A later
# screen (e.g. the Custom Plugins picker, reusing this same code with far
# fewer items) never draws narrower than this -- a box that suddenly shrinks
# reads as a different, freshly loading menu rather than a continuation of
# the one just on screen. Reset to 0 at the top of each run; menu_compute_layout
# raises it and floors ML_CONTENT_W against it on every draw.
MENU_CONTENT_W_FLOOR=0

# Truncated result from menu_truncate
MTRUNC=""

# Truncate a plain (escape-free) string to at most $2 columns, marking the cut
# with an ellipsis. Result goes to $MTRUNC rather than stdout so the draw loop
# does not fork a subshell per item. Bash string length is character-based under
# a UTF-8 locale, which matches display width for every glyph this menu uses.
menu_truncate() {
    local s="$1" max="$2"
    if ((max <= 0)); then
        MTRUNC=""
    elif ((${#s} <= max)); then
        MTRUNC="$s"
    elif ((max == 1)); then
        MTRUNC="…"
    else
        MTRUNC="${s:0:max-1}…"
    fi
}
MENU_SCRIPT_COMMIT="N/A"
MENU_SCRIPT_MASTER="N/A"
MENU_XO_COMMIT="N/A"
MENU_XO_MASTER="N/A"
# Commit count the install trails master by; appended to the Master XO Commit
# line only when non-empty (i.e. only when behind). Not a separate menu row.
MENU_XO_BEHIND=""
MENU_NODE_VERSION="N/A"

# Set once menu_gather_info has run this script invocation, so a second
# picker screen reusing this same code later in the same run (e.g. the
# Custom Plugins picker, opened moments after the main menu) redraws
# instantly instead of repeating its git fetch/ls-remote round trips. That
# network pause was what made the submenu look like a separate, freshly
# loading menu rather than a continuation of the one just shown -- the
# commit/version info it re-fetched hadn't changed in the few seconds since.
MENU_INFO_GATHERED=false

# Hide/show cursor
menu_hide_cursor() { printf '%s' "${M_CSI}?25l"; }
menu_show_cursor() { printf '%s' "${M_CSI}?25h"; }

# Disable/enable terminal autowrap. With autowrap off the terminal clips any
# line that overruns the right edge instead of spilling it onto column 0 of the
# next row, where the in-place (\033[H) redraw would never overwrite it.
menu_disable_wrap() { printf '%s' "${M_CSI}?7l"; }
menu_enable_wrap() { printf '%s' "${M_CSI}?7h"; }

# Gather commit and version info for the menu header. Runs its git
# fetch/ls-remote round trips only once per script invocation -- see
# MENU_INFO_GATHERED.
menu_gather_info() {
    [[ "$MENU_INFO_GATHERED" == "true" ]] && return 0
    MENU_INFO_GATHERED=true

    # Current Script Commit (local HEAD) and branch
    if [[ -d "${SCRIPT_DIR}/.git" ]] && command -v git &>/dev/null; then
        MENU_SCRIPT_COMMIT=$(git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null | cut -c1-5) || MENU_SCRIPT_COMMIT="N/A"
        MENU_SCRIPT_BRANCH=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null) || MENU_SCRIPT_BRANCH=""
    else
        MENU_SCRIPT_COMMIT="N/A"
        MENU_SCRIPT_BRANCH=""
    fi

    # Master (remote) Script Commit — detect default branch of origin
    if [[ -d "${SCRIPT_DIR}/.git" ]] && command -v git &>/dev/null; then
        # Resolve origin's default branch (origin/HEAD -> origin/<branch>)
        local remote_default
        remote_default=$(git -C "$SCRIPT_DIR" symbolic-ref refs/remotes/origin/HEAD 2>/dev/null | sed 's|refs/remotes/origin/||') || remote_default=""
        if [[ -z "$remote_default" ]]; then
            # Fallback: try to resolve via ls-remote
            remote_default=$(git -C "$SCRIPT_DIR" ls-remote --symref origin HEAD 2>/dev/null | awk '/^ref:/ {sub("refs/heads/",""); print $2; exit}') || remote_default="main"
        fi
        MENU_SCRIPT_MASTER_BRANCH="${remote_default:-main}"
        git -C "$SCRIPT_DIR" fetch origin "$MENU_SCRIPT_MASTER_BRANCH" 2>/dev/null || true
        MENU_SCRIPT_MASTER=$(git -C "$SCRIPT_DIR" rev-parse "origin/${MENU_SCRIPT_MASTER_BRANCH}" 2>/dev/null | cut -c1-5) || MENU_SCRIPT_MASTER="N/A"
        [[ -z "$MENU_SCRIPT_MASTER" ]] && MENU_SCRIPT_MASTER="N/A"
    else
        MENU_SCRIPT_MASTER="N/A"
        MENU_SCRIPT_MASTER_BRANCH="main"
    fi

    # Current XO Commit (installed) and branch
    # Use sudo test because INSTALL_DIR may have o-rwx permissions (security hardening)
    local menu_install_dir="${INSTALL_DIR:-/opt/xen-orchestra}"
    if sudo test -d "${menu_install_dir}/.git" 2>/dev/null; then
        local dir_owner
        dir_owner=$(stat -c '%U' "$menu_install_dir" 2>/dev/null) || dir_owner="root"
        MENU_XO_COMMIT=$(sudo -u "$dir_owner" git -C "$menu_install_dir" rev-parse HEAD 2>/dev/null | cut -c1-5) || MENU_XO_COMMIT="N/A"
        [[ -z "$MENU_XO_COMMIT" ]] && MENU_XO_COMMIT="N/A"
        MENU_XO_BRANCH=$(sudo -u "$dir_owner" git -C "$menu_install_dir" rev-parse --abbrev-ref HEAD 2>/dev/null) || MENU_XO_BRANCH=""
        [[ -z "$MENU_XO_BRANCH" ]] && MENU_XO_BRANCH=""
    else
        MENU_XO_COMMIT="N/A"
        MENU_XO_BRANCH=""
    fi

    # Master XO Commit — detect default branch of vatesfr/xen-orchestra
    local xo_default_branch
    xo_default_branch=$(git ls-remote --symref https://github.com/vatesfr/xen-orchestra HEAD 2>/dev/null | awk '/^ref:/ {sub("refs/heads/",""); print $2; exit}') || xo_default_branch="master"
    MENU_XO_MASTER_BRANCH="${xo_default_branch:-master}"
    MENU_XO_MASTER=$(git ls-remote https://github.com/vatesfr/xen-orchestra "refs/heads/${MENU_XO_MASTER_BRANCH}" 2>/dev/null | cut -f1 | cut -c1-5) || MENU_XO_MASTER="N/A"
    [[ -z "$MENU_XO_MASTER" ]] && MENU_XO_MASTER="N/A"

    # How many commits the installed tree trails master by. Only computed when
    # the installed commit differs from master; the clone is full depth
    # (see install_xen_orchestra), so the count is done locally after fetching
    # the master ref. Stays empty on any failure so the line renders as before.
    MENU_XO_BEHIND=""
    if [[ "$MENU_XO_COMMIT" != "N/A" && "$MENU_XO_MASTER" != "N/A" && "$MENU_XO_COMMIT" != "$MENU_XO_MASTER" ]]; then
        local behind_owner behind_count
        behind_owner=$(stat -c '%U' "$menu_install_dir" 2>/dev/null) || behind_owner="root"
        if sudo -u "$behind_owner" git -C "$menu_install_dir" fetch --quiet origin "$MENU_XO_MASTER_BRANCH" 2>/dev/null; then
            # HEAD..FETCH_HEAD = commits on master that the install doesn't have
            behind_count=$(sudo -u "$behind_owner" git -C "$menu_install_dir" rev-list --count HEAD..FETCH_HEAD 2>/dev/null) || behind_count=""
            if [[ "$behind_count" =~ ^[0-9]+$ ]] && ((behind_count > 0)); then
                if ((behind_count == 1)); then
                    MENU_XO_BEHIND="1 commit behind"
                else
                    MENU_XO_BEHIND="${behind_count} commits behind"
                fi
            fi
        fi
    fi

    # Current Node version
    if command -v node &>/dev/null; then
        MENU_NODE_VERSION=$(node -v 2>/dev/null) || MENU_NODE_VERSION="N/A"
    else
        MENU_NODE_VERSION="N/A"
    fi
}

# Work out how the menu should be laid out at the current terminal size.
#
# Widths are measured from the menu data rather than assumed, because the widest
# row ("Rebuild Xen Orchestra (wipe & reinstall maintain settings)" in the right
# column) is far wider than the nominal column width. The layout then steps down
# through progressively more compact forms until one fits.
menu_compute_layout() {
    ML_TERM_W=$(tput cols 2>/dev/null) || ML_TERM_W=80
    ML_TERM_H=$(tput lines 2>/dev/null) || ML_TERM_H=24
    [[ "$ML_TERM_W" =~ ^[0-9]+$ ]] || ML_TERM_W=80
    [[ "$ML_TERM_H" =~ ^[0-9]+$ ]] || ML_TERM_H=24

    # Natural width of each item: "▸ " (2) + "[ ]" (3) + " " (1) + name, plus
    # " " + hint when hints are shown. Tracked per column group, with (w) and
    # without (nh) hints.
    local i w wh
    local left_w=0 right_w=0 center_w=0
    local left_nh=0 right_nh=0 center_nh=0
    for ((i = 0; i < MENU_TOTAL; i++)); do
        w=$((6 + ${#MENU_NAMES[i]}))
        wh=$w
        [[ -n "${MENU_HINTS[i]}" ]] && wh=$((w + 1 + ${#MENU_HINTS[i]}))
        if ((i < MENU_LEFT_COUNT)); then
            ((wh > left_w)) && left_w=$wh
            ((w > left_nh)) && left_nh=$w
        elif ((i < MENU_LEFT_COUNT + MENU_RIGHT_COUNT)); then
            ((wh > right_w)) && right_w=$wh
            ((w > right_nh)) && right_nh=$w
        else
            ((wh > center_w)) && center_w=$wh
            ((w > center_nh)) && center_nh=$w
        fi
    done
    local single_w=$left_w single_nh=$left_nh
    ((right_w > single_w)) && single_w=$right_w
    ((center_w > single_w)) && single_w=$center_w
    ((right_nh > single_nh)) && single_nh=$right_nh
    ((center_nh > single_nh)) && single_nh=$center_nh

    # Keep a column of breathing room on each side where there is room to spare
    local avail=$((ML_TERM_W - 2))
    ((avail < 20)) && avail=$ML_TERM_W

    # Width ladder. Two columns are preferred over one even when that costs the
    # hints, because the stacked form is four rows taller and height is the
    # scarcer resource on a default 80x24 terminal.
    local body_w
    if ((left_w + MENU_COL_GAP + right_w <= avail)); then
        ML_TWO_COL=1
        ML_HINTS=1
        ML_COL_W=$((left_w + MENU_COL_GAP))
        body_w=$((left_w + MENU_COL_GAP + right_w))
        ((center_w > body_w)) && body_w=$center_w
    elif ((left_nh + MENU_COL_GAP + right_nh <= avail)); then
        ML_TWO_COL=1
        ML_HINTS=0
        ML_COL_W=$((left_nh + MENU_COL_GAP))
        body_w=$((left_nh + MENU_COL_GAP + right_nh))
        ((center_nh > body_w)) && body_w=$center_nh
    elif ((single_w <= avail)); then
        ML_TWO_COL=0
        ML_HINTS=1
        ML_COL_W=$single_w
        body_w=$single_w
    else
        ML_TWO_COL=0
        ML_HINTS=0
        ML_COL_W=$single_nh
        body_w=$single_nh
    fi

    # Header info block. The "(Branch: x)" suffixes are the first detail dropped
    # when a line no longer fits; the "N commits behind" suffix is kept because
    # it is the actionable part of the line.
    ML_BRANCHES=1
    local pass info_w=0
    for pass in 1 2; do
        local script_b="" script_mb="" xo_b="" xo_mb=""
        if ((ML_BRANCHES)); then
            [[ -n "$MENU_SCRIPT_BRANCH" ]] && script_b=" (Branch: ${MENU_SCRIPT_BRANCH})"
            [[ -n "$MENU_SCRIPT_MASTER_BRANCH" ]] && script_mb=" (Branch: ${MENU_SCRIPT_MASTER_BRANCH})"
            [[ -n "$MENU_XO_BRANCH" ]] && xo_b=" (Branch: ${MENU_XO_BRANCH})"
            [[ -n "$MENU_XO_MASTER_BRANCH" ]] && xo_mb=" (Branch: ${MENU_XO_MASTER_BRANCH})"
        fi
        [[ -n "$MENU_XO_BEHIND" ]] && xo_mb+=" - ${MENU_XO_BEHIND}"

        ML_INFO_LABELS=(
            "Current Script Commit :"
            "Master Script Commit  :"
            "Current XO Commit     :"
            "Master XO Commit      :"
            "Current Node          :"
        )
        ML_INFO_VALUES=(
            "${MENU_SCRIPT_COMMIT}${script_b}"
            "${MENU_SCRIPT_MASTER}${script_mb}"
            "${MENU_XO_COMMIT}${xo_b}"
            "${MENU_XO_MASTER}${xo_mb}"
            "$MENU_NODE_VERSION"
        )

        # +2 for the "⚠ " that hangs off the Master XO Commit line
        info_w=0
        for ((i = 0; i < ${#ML_INFO_LABELS[@]}; i++)); do
            w=$((${#ML_INFO_LABELS[i]} + 1 + ${#ML_INFO_VALUES[i]} + 2))
            ((w > info_w)) && info_w=$w
        done

        ((info_w <= avail)) && break
        ((pass == 1)) && ML_BRANCHES=0
    done

    ML_CONTENT_W=$body_w
    ((info_w > ML_CONTENT_W)) && ML_CONTENT_W=$info_w
    ((ML_CONTENT_W > avail)) && ML_CONTENT_W=$avail
    # Widen to fit the title box where there is spare room, so the title is not
    # clipped merely because the item rows happen to be narrow
    local title_w=$((${#MENU_TITLE} + 2))
    ((title_w > ML_CONTENT_W && title_w <= avail)) && ML_CONTENT_W=$title_w
    ((ML_CONTENT_W < 1)) && ML_CONTENT_W=1

    # Never draw narrower than a menu already has this run (see
    # MENU_CONTENT_W_FLOOR) unless the terminal itself can't take it.
    ((ML_CONTENT_W < MENU_CONTENT_W_FLOOR && MENU_CONTENT_W_FLOOR <= avail)) && ML_CONTENT_W=$MENU_CONTENT_W_FLOOR
    ((ML_CONTENT_W > MENU_CONTENT_W_FLOOR)) && MENU_CONTENT_W_FLOOR=$ML_CONTENT_W

    # Height ladder: shed decoration in order of how little it costs to lose.
    # Row budget = top blank + banner(3) + blank + info(5) + blank + rule +
    # blank + items + blank + rule + blank + selected + blank + legend(2).
    local item_rows=$((MENU_LEFT_COUNT + MENU_CENTER_COUNT))
    ((ML_TWO_COL == 0)) && item_rows=$MENU_TOTAL
    local fixed=$((5 + 1 + 1 + item_rows + 1 + 1)) # info, 2 rules, items, selected
    local base=$((fixed + 3 + 2))                  # + banner box + legend, no blanks
    ML_BLANKS=2
    ML_BANNER=1
    ML_LEGEND=1
    local needed=$((base + 7)) # all seven spacer rows
    if ((needed > ML_TERM_H)); then
        # Give up the outermost spacers first — the ones between sections do
        # more for legibility than the ones at the very top and bottom
        ML_BLANKS=1
        needed=$((base + 5))
    fi
    if ((needed > ML_TERM_H)); then
        ML_BLANKS=0
        needed=$base
    fi
    if ((needed > ML_TERM_H)); then
        ML_BANNER=0
        needed=$((needed - 2)) # box becomes one plain line
    fi
    if ((needed > ML_TERM_H)); then
        ML_LEGEND=0
        needed=$((needed - 2))
    fi

    # Nothing left to shed. Report the floor instead of drawing a broken screen.
    ML_MIN_W=$((single_nh + 2))
    ML_MIN_H=$((fixed + 1))
    ML_TOO_SMALL=0
    if ((needed > ML_TERM_H || ML_TERM_W < single_nh)); then
        ML_TOO_SMALL=1
    fi
}

# Render one menu item into $MITEM (colorized) given its index and the width it
# must fit in. Returns the visible width in $MITEM_W so callers can pad.
MITEM=""
MITEM_W=0
menu_render_item() {
    local idx=$1 max_w=$2
    local name="${MENU_NAMES[$idx]}"
    local hint=""
    ((ML_HINTS)) && hint="${MENU_HINTS[$idx]}"

    # "▸ " (2) + "[ ]" (3) + " " (1) leaves max_w - 6 for the name and hint
    local text="$name"
    [[ -n "$hint" ]] && text="${name} ${hint}"
    local avail=$((max_w - 6))
    if ((${#text} > avail)); then
        # Drop the hint before truncating the name — a clipped name is harder to
        # act on than a missing parenthetical
        if [[ -n "$hint" ]] && ((${#name} <= avail)); then
            hint=""
            text="$name"
        else
            menu_truncate "$name" "$avail"
            name="$MTRUNC"
            hint=""
            text="$name"
        fi
    fi

    local prefix="  "
    [[ $idx -eq $MENU_CURSOR ]] && prefix="${M_BOLD}${M_BLUE}▸ ${M_RESET}"

    local checkbox="[ ]"
    [[ ${MENU_SELECTED[$idx]} -eq 1 ]] && checkbox="${M_GREEN}[✓]${M_RESET}"

    if [[ $idx -eq $MENU_CURSOR ]]; then
        MITEM="${prefix}${checkbox} ${M_BOLD}${name}${M_RESET}"
    else
        MITEM="${prefix}${checkbox} ${name}"
    fi
    [[ -n "$hint" ]] && MITEM="${MITEM} ${M_DIM}${hint}${M_RESET}"

    MITEM_W=$((6 + ${#text}))
}

# Draw the full menu screen
draw_menu() {
    menu_compute_layout

    local eol=$'\033[K'
    local _buf=""

    # Move cursor to home position (overwrite in place, no flicker)
    _buf+=$'\033[H'

    if ((ML_TOO_SMALL)); then
        # Kept short and clipped to the terminal: a wrapped "too small" notice
        # would be its own instance of the problem it is reporting
        menu_truncate "Terminal too small" "$ML_TERM_W"
        _buf+="${M_BOLD}${M_YELLOW}${MTRUNC}${M_RESET}${eol}"$'\n'
        menu_truncate "Need ${ML_MIN_W}x${ML_MIN_H}, have ${ML_TERM_W}x${ML_TERM_H}" "$ML_TERM_W"
        _buf+="${MTRUNC}${eol}"$'\n'
        _buf+=$'\033[J'
        printf '%s' "$_buf"
        return
    fi

    local content_width=$ML_CONTENT_W
    local margin=0
    ((ML_TERM_W > content_width)) && margin=$(((ML_TERM_W - content_width) / 2))
    local pad=""
    ((margin > 0)) && printf -v pad '%*s' "$margin" ''

    # blank_hi are the outermost spacers, dropped one tier before the rest
    local blank="" blank_hi=""
    ((ML_BLANKS >= 1)) && blank="${pad}${eol}"$'\n'
    ((ML_BLANKS >= 2)) && blank_hi="$blank"

    # Banner
    local banner_text="$MENU_TITLE"
    if ((ML_BANNER)); then
        local inner_width=$((content_width - 2))
        local border_fill
        printf -v border_fill '%*s' "$inner_width" ''
        border_fill="${border_fill// /═}"

        menu_truncate "$banner_text" "$inner_width"
        local btext="$MTRUNC"
        local blpad=$(((inner_width - ${#btext}) / 2))
        local brpad=$((inner_width - ${#btext} - blpad))
        local blspaces="" brspaces=""
        ((blpad > 0)) && printf -v blspaces '%*s' "$blpad" ''
        ((brpad > 0)) && printf -v brspaces '%*s' "$brpad" ''

        _buf+="$blank_hi"
        _buf+="${pad}${M_BOLD}${M_CYAN}╔${border_fill}╗${M_RESET}${eol}"$'\n'
        _buf+="${pad}${M_BOLD}${M_CYAN}║${blspaces}${btext}${brspaces}║${M_RESET}${eol}"$'\n'
        _buf+="${pad}${M_BOLD}${M_CYAN}╚${border_fill}╝${M_RESET}${eol}"$'\n'
    else
        # No room for the box: keep the title as a single centered line
        menu_truncate "$banner_text" "$content_width"
        local btext="$MTRUNC"
        local blpad=$(((content_width - ${#btext}) / 2))
        local blspaces=""
        ((blpad > 0)) && printf -v blspaces '%*s' "$blpad" ''
        _buf+="${pad}${blspaces}${M_BOLD}${M_CYAN}${btext}${M_RESET}${eol}"$'\n'
    fi
    _buf+="$blank"

    # Commit and version info (centered as a block). Labels and values come from
    # menu_compute_layout, which has already decided whether branch names fit.
    local il info_max_len=0
    for ((il = 0; il < ${#ML_INFO_LABELS[@]}; il++)); do
        local full_len=$((${#ML_INFO_LABELS[il]} + 1 + ${#ML_INFO_VALUES[il]}))
        ((full_len > info_max_len)) && info_max_len=$full_len
    done
    local info_lpad=$(((content_width - info_max_len) / 2))
    local info_pad=""
    ((info_lpad > 0)) && printf -v info_pad '%*s' "$info_lpad" ''
    # The warning line carries a leading "⚠ " (2 columns). Hang it in the left
    # margin by starting that line up to 2 columns earlier, so its label — and
    # the colon that follows — stays aligned with the unmarked lines. Whatever
    # cannot be hung there makes the line that much wider, so it comes off the
    # room available to the value.
    local warn_shift=$info_lpad
    ((warn_shift > 2)) && warn_shift=2
    local info_warn_pad="${info_pad:warn_shift}"
    local warn_extra=$((2 - warn_shift))
    for ((il = 0; il < ${#ML_INFO_LABELS[@]}; il++)); do
        local info_color="${M_YELLOW}"
        local label_color="${M_BOLD}"
        [[ $il -eq 4 ]] && info_color="${M_GREEN}"

        # Clip the value to whatever is left of the terminal on this line
        local label="${ML_INFO_LABELS[il]}"
        local value_room=$((ML_TERM_W - margin - info_lpad - ${#label} - 1))
        [[ $il -eq 3 ]] && value_room=$((value_room - warn_extra))
        menu_truncate "${ML_INFO_VALUES[il]}" "$value_room"
        local value="$MTRUNC"

        # Highlight the entire Master XO Commit line when an update is available
        if [[ $il -eq 3 && "$MENU_XO_COMMIT" != "N/A" && "$MENU_XO_MASTER" != "N/A" && "$MENU_XO_COMMIT" != "$MENU_XO_MASTER" ]]; then
            local xo_style="${M_BOLD}${M_REVERSE}${M_RED}"
            _buf+="${pad}${info_warn_pad}${xo_style}⚠ ${label} ${value}${M_RESET}${eol}"$'\n'
        else
            _buf+="${pad}${info_pad}${label_color}${label}${M_RESET} ${info_color}${value}${M_RESET}${eol}"$'\n'
        fi
    done
    _buf+="$blank"

    # Separator
    local sep_fill
    printf -v sep_fill '%*s' "$content_width" ''
    sep_fill="${sep_fill// /─}"
    _buf+="${pad}${M_DIM}${sep_fill}${M_RESET}${eol}"$'\n'
    _buf+="$blank"

    local idx
    if ((ML_TWO_COL)); then
        # Two equal columns, then the odd item (if any) centered beneath them
        local row col right_w=$((content_width - ML_COL_W))
        for ((row = 0; row < MENU_LEFT_COUNT; row++)); do
            local line=""
            for ((col = 0; col < 2; col++)); do
                if ((col == 0)); then
                    idx=$row
                else
                    idx=$((MENU_LEFT_COUNT + row))
                fi
                ((idx >= MENU_LEFT_COUNT + MENU_RIGHT_COUNT)) && continue

                if ((col == 0)); then
                    menu_render_item "$idx" "$ML_COL_W"
                    local padding=$((ML_COL_W - MITEM_W))
                    ((padding < 1)) && padding=1
                    local gap_str
                    printf -v gap_str '%*s' "$padding" ''
                    line="${line}${MITEM}${gap_str}"
                else
                    menu_render_item "$idx" "$right_w"
                    line="${line}${MITEM}"
                fi
            done
            _buf+="${pad}${line}${eol}"$'\n'
        done

        local center_start=$((MENU_LEFT_COUNT + MENU_RIGHT_COUNT))
        for ((idx = center_start; idx < MENU_TOTAL; idx++)); do
            menu_render_item "$idx" "$content_width"
            local clpad=$(((content_width - MITEM_W) / 2))
            local cpad=""
            ((clpad > 0)) && printf -v cpad '%*s' "$clpad" ''
            _buf+="${pad}${cpad}${MITEM}${eol}"$'\n'
        done
    else
        # Single stacked column, left-aligned: centering each row on its own
        # width reads as ragged once the rows differ in length
        for ((idx = 0; idx < MENU_TOTAL; idx++)); do
            menu_render_item "$idx" "$content_width"
            _buf+="${pad}${MITEM}${eol}"$'\n'
        done
    fi

    _buf+="$blank"
    _buf+="${pad}${M_DIM}${sep_fill}${M_RESET}${eol}"$'\n'
    _buf+="$blank"

    # Count selections
    local sel_count=0
    local i
    for ((i = 0; i < MENU_TOTAL; i++)); do
        [[ ${MENU_SELECTED[$i]} -eq 1 ]] && sel_count=$((sel_count + 1))
    done
    _buf+="${pad}${M_CYAN}Selected: ${M_GREEN}${sel_count}${M_RESET}${eol}"$'\n'

    # Key legend. The long form names every key; the short form keeps the same
    # information in roughly half the width. A cancellable picker (see
    # MENU_ALLOW_CANCEL) labels Q "Back" instead of "Quit" -- it returns to
    # the main menu here rather than exiting the script.
    if ((ML_LEGEND)); then
        _buf+="$blank_hi"
        local quit_label="Quit"
        [[ "$MENU_ALLOW_CANCEL" == "true" ]] && quit_label="Back"
        local keys="↑↓←→ Navigate   SPACE Select/Deselect   ENTER Confirm   Q ${quit_label}"
        ((ML_TWO_COL == 0)) && keys="↑↓ Move  SPACE Select  ENTER Go  Q ${quit_label}"
        menu_truncate "$keys" "$content_width"
        _buf+="${pad}${M_YELLOW}${MTRUNC}${M_RESET}${eol}"$'\n'
        if ((content_width >= 38)); then
            _buf+="${pad}${M_DIM}Legend: ${M_GREEN}[✓]${M_RESET}${M_DIM} selected  ${M_RESET}${M_DIM}[ ] not selected${M_RESET}${eol}"$'\n'
        else
            _buf+="${pad}${eol}"$'\n'
        fi
    fi

    # Drop the final newline: emitting one on the bottom row scrolls the screen,
    # which would push the top of the menu out of view whenever the layout
    # happens to fill the terminal exactly. \033[J still clears anything below.
    _buf="${_buf%$'\n'}"

    # Erase any leftover lines from previous render
    _buf+=$'\033[J'
    printf '%s' "$_buf"
}

# Read a single keypress into MENU_KEY.
#
# Sets a global rather than echoing a value: the caller must not run this in a
# command substitution, because bash resets caught traps in a subshell and
# SIGWINCH defaults to "ignore", so a resize would be swallowed entirely.
#
# Even called directly, bash restarts the read syscall across a trapped signal
# and defers the handler until the read returns — so a blocking read would still
# sit on a stale screen until the next keypress. The short timeout below bounds
# that: the read gives up, the pending WINCH trap runs, and the loop sees
# MENU_RESIZED. A read timeout costs no process, so idling here is cheap.
menu_read_key() {
    local key rc
    MENU_KEY=""

    while true; do
        rc=0
        # rc must be captured via || so a non-zero read (timeout, EOF) is not
        # fatal under set -e
        IFS= read -rsn1 -t "$MENU_READ_TIMEOUT" key 2>/dev/null || rc=$?
        ((rc == 0)) && break

        if ((MENU_RESIZED)); then
            MENU_RESIZED=0
            MENU_KEY="REDRAW"
            return
        fi

        # rc > 128 is the timeout; anything else is EOF, which ends the menu the
        # same way Enter does
        if ((rc <= 128)); then
            MENU_KEY="ENTER"
            return
        fi
    done

    # Escape sequence (arrow keys, etc.)
    if [[ "$key" == $'\x1b' ]]; then
        local seq
        IFS= read -rsn1 -t 0.5 seq 2>/dev/null || true
        if [[ "$seq" == "[" ]] || [[ "$seq" == "O" ]]; then
            local code
            IFS= read -rsn1 -t 0.5 code 2>/dev/null || true
            case "$code" in
                A)
                    MENU_KEY="UP"; return
                    ;;
                B)
                    MENU_KEY="DOWN"; return
                    ;;
                C)
                    MENU_KEY="RIGHT"; return
                    ;;
                D)
                    MENU_KEY="LEFT"; return
                    ;;
            esac
        fi
        MENU_KEY="ESCAPE"
        return
    fi

    case "$key" in
        ' ') MENU_KEY="SPACE" ;;
        '') MENU_KEY="ENTER" ;;
        q | Q) MENU_KEY="QUIT" ;;
        *) MENU_KEY="OTHER" ;;
    esac
}

# Get the column (0=left, 1=right, 2=center) and row for a cursor index
menu_get_pos() {
    local idx=$1
    if [[ $idx -lt $MENU_LEFT_COUNT ]]; then
        MCOL=0
        MROW=$idx
    elif [[ $idx -lt $((MENU_LEFT_COUNT + MENU_RIGHT_COUNT)) ]]; then
        MCOL=1
        MROW=$((idx - MENU_LEFT_COUNT))
    else
        MCOL=2
        MROW=$((idx - MENU_LEFT_COUNT - MENU_RIGHT_COUNT))
    fi
}

# Convert column/row to cursor index
menu_set_cursor() {
    local col=$1 row=$2
    local target
    if [[ $col -eq 0 ]]; then
        target=$row
    elif [[ $col -eq 1 ]]; then
        target=$((MENU_LEFT_COUNT + row))
    else
        target=$((MENU_LEFT_COUNT + MENU_RIGHT_COUNT + row))
    fi
    # A row that does not exist leaves the cursor where it was rather than
    # moving it off the end of the list in either direction.
    if [[ $target -ge 0 && $target -lt $MENU_TOTAL ]]; then
        MENU_CURSOR=$target
    fi
}

# Rename sample-xo-config.cfg to xo-config.cfg
menu_rename_config() {
    echo ""
    if [[ -f "$CONFIG_FILE" ]]; then
        log_warning "xo-config.cfg already exists!"
        if ! prompt_yes_no "Overwrite with sample?"; then
            log_info "Skipping rename."
            # Nothing changed, so no reload is offered for it.
            return 1
        fi
    fi
    if [[ ! -f "$SAMPLE_CONFIG" ]]; then
        log_error "sample-xo-config.cfg not found in ${SCRIPT_DIR}"
        return 1
    fi
    cp "$SAMPLE_CONFIG" "$CONFIG_FILE"
    log_success "Copied sample-xo-config.cfg to xo-config.cfg"
}

# Edit xo-config.cfg using the preferred editor from config
menu_edit_config() {
    echo ""

    # Ensure config exists. Creating it from the sample is itself a change.
    local created=false
    if [[ ! -f "$CONFIG_FILE" ]]; then
        if [[ -f "$SAMPLE_CONFIG" ]]; then
            log_info "xo-config.cfg not found. Creating from sample..."
            cp "$SAMPLE_CONFIG" "$CONFIG_FILE"
            log_success "Created xo-config.cfg from sample."
            created=true
        else
            log_error "Neither xo-config.cfg nor sample-xo-config.cfg found!"
            return 1
        fi
    fi

    # Read preferred editor from config
    local editor="${PREFERRED_EDITOR:-nano}"

    # Read PREFERRED_EDITOR from the file as it is now. deploy_config_value
    # strips quotes and a trailing comment, so PREFERRED_EDITOR="vim" works
    # the same as PREFERRED_EDITOR=vim.
    local cfg_editor
    cfg_editor=$(deploy_config_value "$CONFIG_FILE" PREFERRED_EDITOR)
    [[ -n "$cfg_editor" ]] && editor="$cfg_editor"

    # Validate editor choice
    if [[ "$editor" != "nano" ]] && [[ "$editor" != "vim" ]]; then
        log_warning "PREFERRED_EDITOR must be 'nano' or 'vim'. Got: $editor"
        log_info "Falling back to nano."
        editor="nano"
    fi

    # Check if editor is installed
    if ! command -v "$editor" &>/dev/null; then
        log_warning "${editor} is not installed."
        if prompt_yes_no "Install ${editor}?"; then
            # Detect package manager if not already done
            if [[ -z "${PKG_INSTALL:-}" ]]; then
                if command -v apt-get &>/dev/null; then
                    PKG_INSTALL="sudo apt-get install -y"
                elif command -v dnf &>/dev/null; then
                    PKG_INSTALL="sudo dnf install -y"
                elif command -v yum &>/dev/null; then
                    PKG_INSTALL="sudo yum install -y"
                else
                    log_error "No supported package manager found."
                    return 1
                fi
            fi
            log_info "Installing ${editor}..."
            # shellcheck disable=SC2086
            run_cmd $PKG_INSTALL "$editor"
            if ! command -v "$editor" &>/dev/null; then
                log_error "Failed to install ${editor}."
                return 1
            fi
            log_success "${editor} installed."
        else
            log_error "Cannot edit without an editor. Please install ${editor} manually."
            return 1
        fi
    fi

    log_info "Opening ${CONFIG_FILE} with ${editor}..."
    local sum_before sum_after
    sum_before=$(cksum <"$CONFIG_FILE")
    "$editor" "$CONFIG_FILE" </dev/tty
    sum_after=$(cksum <"$CONFIG_FILE")
    if [[ "$created" != "true" && "$sum_before" == "$sum_after" ]]; then
        # Closed without saving a change: nothing to reload for.
        log_info "No changes made to xo-config.cfg."
        return 1
    fi
    log_success "Configuration editing complete."
}

# ============================================================================
# Custom Plugins
#
# These are separate xo-server plugins (packages/xo-server-*, discovered by
# xo-server itself -- not by this script) shipped in plugins/ next to this
# script. They are not installed by --install; a user opts in after XO is
# already running, from this menu or --custom-plugins.
#
# Catalogue of what's available. Each entry is
# "directory-name|display-label|description". The directory name must match
# a folder under plugins/ and keep its xo-server- prefix -- that prefix is
# how xo-server's own plugin loader recognizes it as a plugin at all, the
# same as xo-server-auth-ldap or xo-server-load-balancer. The display label
# is what this menu shows instead (XO's own Settings > Plugins page already
# drops that prefix on its own, e.g. "xo-server-nanokvm" shows there as just
# "nanokvm" -- this label matches that). Add a line here when a new plugin
# ships.
# ============================================================================
CUSTOM_PLUGIN_CATALOG=(
    "xo-server-nanokvm|nanokvm|NanoKVM device connections (power control) -- used by other custom plugins"
    "xo-server-host-power-manager|host-power-manager|Powers an extra pool host on/off from CPU/memory thresholds"
)

# Copies one plugin's folder from plugins/ into xo-server's global plugin
# lookup path (/usr/local/lib/node_modules, unaffected by --update's git
# pull/rebuild). Replaces any existing copy, so this also serves as
# "reinstall/update this plugin from a newer checkout of this repo".
install_custom_plugin() {
    local plugin_name="$1"
    local src="${SCRIPT_DIR}/plugins/${plugin_name}"
    local dest="/usr/local/lib/node_modules/${plugin_name}"

    if [[ ! -d "$src" ]]; then
        log_error "Unknown plugin: ${plugin_name} (expected ${src})"
        return 1
    fi

    log_info "Installing ${plugin_name} to ${dest}..."
    run_cmd sudo mkdir -p /usr/local/lib/node_modules
    run_cmd sudo rm -rf "$dest"
    run_cmd sudo cp -r "$src" "$dest"
    run_cmd sudo chown -R root:root "$dest"
    log_success "${plugin_name} installed."
}

# True (exit 0) if an already-installed plugin's on-disk copy differs from
# this repo's checkout -- lets manage_custom_plugins() refresh a plugin left
# checked in the picker (an unchanged selection) instead of requiring an
# uncheck-then-recheck round trip to pick up a newer checkout. Read-only, so
# it runs outside run_cmd/DRY_RUN like the script's other sudo-gated checks.
custom_plugin_needs_update() {
    local plugin_name="$1"
    local src="${SCRIPT_DIR}/plugins/${plugin_name}"
    local dest="/usr/local/lib/node_modules/${plugin_name}"

    sudo test -d "$dest" || return 0
    ! sudo diff -rq "$src" "$dest" >/dev/null 2>&1
}

# Removes one plugin's folder from xo-server's plugin lookup path. Its
# configuration (credentials, thresholds, ...) is not touched here -- that
# lives in XO's own Redis-backed plugin metadata, not on disk, so it stays
# until also removed from XO: Settings > Plugins.
uninstall_custom_plugin() {
    local plugin_name="$1"
    local dest="/usr/local/lib/node_modules/${plugin_name}"

    if [[ ! -d "$dest" ]]; then
        log_warning "${plugin_name} is not installed (${dest} not found)."
        return 0
    fi

    log_info "Uninstalling ${plugin_name} from ${dest}..."
    run_cmd sudo rm -rf "$dest"
    log_success "${plugin_name} uninstalled."
}

# Interactive/CLI entry point: the "Custom Plugins" menu item and the
# --custom-plugins flag both call this. In the menu, already-installed
# plugins show up pre-checked -- same convention as linux_util's own
# install/uninstall picker: checking a new box installs it, unchecking an
# already-checked one uninstalls it. Configuration itself happens afterwards
# in XO: Settings > Plugins -- this only gets the code onto disk and loaded
# (or removed).
manage_custom_plugins() {
    if [[ ! -d "${SCRIPT_DIR}/plugins" ]]; then
        log_error "No plugins/ directory found next to this script."
        return 1
    fi

    local names=()
    local entry dir label desc
    for entry in "${CUSTOM_PLUGIN_CATALOG[@]}"; do
        IFS='|' read -r dir label desc <<<"$entry"
        names+=("$dir")
    done

    local to_install=()
    local to_uninstall=()
    local to_update=()
    if [[ "$NON_INTERACTIVE" == "true" ]]; then
        log_info "Non-interactive: installing all custom plugins."
        to_install=("${names[@]}")
    else
        # The exact same arrow-key/checkbox picker as the main menu, just
        # pointed at the plugin catalogue instead of the top-level
        # operations, so this looks and behaves like one menu system rather
        # than a different UI grafted onto one corner of it.
        local saved_menu_names=("${MENU_NAMES[@]}")
        local saved_menu_hints=("${MENU_HINTS[@]}")
        local saved_menu_title="$MENU_TITLE"

        MENU_NAMES=()
        MENU_HINTS=()
        MENU_PRESELECTED=()
        local i=0
        for entry in "${CUSTOM_PLUGIN_CATALOG[@]}"; do
            IFS='|' read -r dir label desc <<<"$entry"
            MENU_NAMES+=("$label")
            if [[ -d "/usr/local/lib/node_modules/${dir}" ]]; then
                MENU_HINTS+=("($desc) [installed -- uncheck to remove, leave checked to refresh]")
                MENU_PRESELECTED[i]=1
            else
                MENU_HINTS+=("($desc)")
                MENU_PRESELECTED[i]=0
            fi
            i=$((i + 1))
        done
        MENU_TITLE="Custom Plugins"

        # Q here backs out to the main menu instead of quitting the whole
        # script -- this is a submenu reached from a choice on that menu, not
        # a fresh operation the user committed to, so cancelling it should
        # feel like backing out of it, not aborting the run.
        MENU_ALLOW_CANCEL=true
        menu_interactive_pick
        MENU_ALLOW_CANCEL=false

        # Snapshot the plugin picker's own preselection before restoring the
        # main menu's state below, which clears MENU_PRESELECTED (the main
        # menu doesn't use preselection) -- the diff against it has to happen
        # first, or every index read here is unbound under `set -u`.
        local plugin_preselected=("${MENU_PRESELECTED[@]}")

        MENU_NAMES=("${saved_menu_names[@]}")
        MENU_HINTS=("${saved_menu_hints[@]}")
        MENU_TITLE="$saved_menu_title"
        MENU_PRESELECTED=()
        menu_derive_layout

        if [[ "$MENU_CANCELLED" == "1" ]]; then
            MENU_REOPEN_MAIN=true
            return 0
        fi

        for ((i = 0; i < ${#names[@]}; i++)); do
            if [[ ${MENU_SELECTED[$i]} -eq 1 && ${plugin_preselected[$i]:-0} -eq 0 ]]; then
                to_install+=("${names[$i]}")
            elif [[ ${MENU_SELECTED[$i]} -eq 0 && ${plugin_preselected[$i]:-0} -eq 1 ]]; then
                to_uninstall+=("${names[$i]}")
            elif [[ ${MENU_SELECTED[$i]} -eq 1 && ${plugin_preselected[$i]:-0} -eq 1 ]]; then
                # Left checked and already installed: refresh it if this
                # repo's checkout no longer matches what's on disk, so
                # re-running the picker with nothing toggled is how an
                # already-live plugin picks up newer code.
                if custom_plugin_needs_update "${names[$i]}"; then
                    to_update+=("${names[$i]}")
                fi
            fi
        done
    fi

    if [[ ${#to_install[@]} -eq 0 && ${#to_uninstall[@]} -eq 0 && ${#to_update[@]} -eq 0 ]]; then
        log_info "Nothing changed."
        return 0
    fi

    local plugin_name
    for plugin_name in "${to_install[@]}"; do
        install_custom_plugin "$plugin_name"
    done
    for plugin_name in "${to_update[@]}"; do
        log_info "${plugin_name} is already installed but out of date -- refreshing it."
        install_custom_plugin "$plugin_name"
    done
    for plugin_name in "${to_uninstall[@]}"; do
        uninstall_custom_plugin "$plugin_name"
    done

    log_info "Restarting xo-server to apply the change(s)..."
    run_cmd sudo systemctl restart xo-server
    sleep 2
    if [[ "$DRY_RUN" != "true" ]]; then
        if systemctl is-active --quiet xo-server; then
            log_success "xo-server is running."
        else
            log_warning "xo-server may have failed to restart. Check: sudo systemctl status xo-server"
        fi
    fi

    echo ""
    if [[ ${#to_install[@]} -gt 0 ]]; then
        log_success "Done. Configure the plugin(s) in XO: Settings > Plugins."
    else
        log_success "Done."
    fi
}

# Process selected menu items after user confirms
process_menu_selections() {
    local has_selection=false
    for ((i = 0; i < MENU_TOTAL; i++)); do
        [[ ${MENU_SELECTED[$i]} -eq 1 ]] && has_selection=true
    done

    if [[ "$has_selection" == "false" ]]; then
        echo "No items selected."
        return 0
    fi

    # Preparatory operations first (rename, then edit). Each returns 0 only
    # when it really changed xo-config.cfg.
    local config_changed=false
    if [[ ${MENU_SELECTED[2]} -eq 1 ]]; then
        menu_rename_config && config_changed=true
    fi

    if [[ ${MENU_SELECTED[9]} -eq 1 ]]; then
        menu_edit_config && config_changed=true
    fi

    # Anything else ticked runs in this same pass, after the config change:
    # the reload below used to come first, and either answer to it dropped
    # the other ticked items. Re-read the config before they run, so they use
    # the new settings (Deploy, Adjust Memory and Custom Plugins don't call
    # load_config themselves, and the menu loaded the old file at start).
    if [[ "$config_changed" == "true" ]] && menu_other_items_selected; then
        log_info "Configuration changed. Reading the new xo-config.cfg before running the other selected items."
        load_config
    fi

    process_menu_operations

    # If the config file was renamed or edited, offer to reload the script so
    # the new settings take effect everywhere (the menu header included).
    # Reloading re-runs load_config from scratch, which also drops any
    # setting deleted from the file -- re-reading it above can't unset those.
    if [[ "$config_changed" == "true" ]]; then
        echo ""
        if prompt_yes_no "Configuration changed. Do you want to reload the script?"; then
            log_info "Reloading script..."
            release_lock
            exec bash "$SCRIPT_PATH" "${ORIGINAL_ARGS[@]}"
        else
            log_info "Exiting without reload."
            exit 0
        fi
    fi
}

# True when any menu item other than Rename Sample (2) and Edit xo-config.cfg
# (8) is ticked.
menu_other_items_selected() {
    local i
    for ((i = 0; i < MENU_TOTAL; i++)); do
        [[ $i -eq 2 || $i -eq 9 ]] && continue
        [[ ${MENU_SELECTED[$i]} -eq 1 ]] && return 0
    done
    return 1
}

# Run the ticked menu operations (everything except Rename Sample and Edit
# xo-config.cfg, which process_menu_selections handles first).
process_menu_operations() {
    # Install Xen Orchestra (full installation with all checks)
    if [[ ${MENU_SELECTED[0]} -eq 1 ]]; then
        install_xo
    fi

    # Update Xen Orchestra
    if [[ ${MENU_SELECTED[1]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        load_config
        detect_package_manager
        check_git
        update_xo
    fi

    # Reconfigure Xen Orchestra
    if [[ ${MENU_SELECTED[7]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        load_config
        reconfigure_xo
    fi

    # Rebuild Xen Orchestra
    if [[ ${MENU_SELECTED[8]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        load_config
        detect_package_manager
        check_git
        rebuild_xo
    fi

    # Install XO Proxy
    if [[ ${MENU_SELECTED[3]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        detect_package_manager
        load_config
        install_xo_proxy
    fi

    # Restore Backup
    if [[ ${MENU_SELECTED[10]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        load_config
        restore_xo
    fi

    # Deploy Xen Orchestra to a new VM
    # No check_sudo: nothing is installed on this machine unless an ISO writer
    # is missing, and deploy_check_local_deps asks for sudo then.
    if [[ ${MENU_SELECTED[4]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        deploy_xo_vm
    fi

    # Adjust Xen Orchestra Memory Allocation
    if [[ ${MENU_SELECTED[11]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        adjust_xo_memory
    fi

    # VM Template Library
    # Same minimal preflight as --deploy: this targets the pool and changes
    # nothing on this machine. sudo is asked for only if the SSH path has to
    # install an ISO writer. It does read xo-config.cfg, for the build method
    # and the API token -- see the load_config note on the flag path below.
    if [[ ${MENU_SELECTED[5]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        # See the --build-templates flag above: the build method and the API
        # token come from xo-config.cfg, so it has to be read here too.
        load_config
        build_vm_templates
    fi

    # TwinStor
    # Targets the pool's hosts, not this machine: no sudo, no systemd.
    if [[ ${MENU_SELECTED[6]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        load_config
        twinstor_menu
    fi

    # Custom Plugins
    if [[ ${MENU_SELECTED[12]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        check_sudo
        check_systemctl
        manage_custom_plugins
    fi

    # XOSTOR
    # Targets the pool's hosts, not this machine: no sudo, no systemd.
    if [[ ${MENU_SELECTED[13]} -eq 1 ]]; then
        check_required_commands
        check_not_root
        load_config
        xostor_menu
    fi
}

# The arrow-key/checkbox picker itself, driven entirely by the current
# MENU_NAMES/MENU_HINTS/MENU_TITLE globals. Extracted out of run_menu so any
# other screen (e.g. the Custom Plugins submenu) gets the exact same look and
# navigation instead of inventing a different UI for one corner of the menu
# system. Recomputes the grid layout for whatever MENU_NAMES currently holds,
# resets the selection, runs the picker until ENTER (selections left in
# MENU_SELECTED for the caller) or 'q' -- which exits the whole script, same
# as the top-level menu, unless the caller set MENU_ALLOW_CANCEL=true first,
# in which case 'q' instead backs out and leaves MENU_CANCELLED=1 for the
# caller to check. Callers that set MENU_NAMES/MENU_HINTS/MENU_TITLE
# themselves are responsible for saving and restoring them if needed
# afterwards.
menu_interactive_pick() {
    menu_derive_layout
    MENU_CANCELLED=0

    # Reset selection state. Sized from MENU_TOTAL rather than written out:
    # a literal list silently drifts when a menu item is added, and every
    # index past its end is an unbound-variable crash under `set -u`.
    #
    # A caller can pre-check items (e.g. "already installed") by setting
    # MENU_PRESELECTED[i]=1 before calling this; anything it doesn't set
    # defaults to unchecked, same as before this existed.
    MENU_CURSOR=0
    MENU_SELECTED=()
    local i
    for ((i = 0; i < MENU_TOTAL; i++)); do
        MENU_SELECTED[i]=${MENU_PRESELECTED[i]:-0}
    done

    # Gather version/commit info for header display
    menu_gather_info

    # Save terminal state (global so cleanup_menu trap can access it)
    saved_stty=$(stty -g 2>/dev/null) || saved_stty=""
    menu_hide_cursor
    menu_disable_wrap
    stty -echo 2>/dev/null || true

    # Restore terminal on exit
    cleanup_menu() {
        menu_show_cursor
        menu_enable_wrap
        if [[ -z "$saved_stty" ]] || ! stty "$saved_stty" 2>/dev/null; then stty echo 2>/dev/null; fi
    }
    # Chain onto any EXIT trap already set rather than replacing it. An earlier
    # menu item may have one: the Template Library's tpl_cleanup shreds its
    # private build key. Replacing it, then clearing it with `trap - EXIT`,
    # left that key in /tmp whenever Custom Plugins ran in the same pass.
    # `trap -p EXIT` prints "trap -- '<command>' EXIT"; stripping the ends
    # leaves the command still shell-quoted, which the eval undoes.
    local prev_exit_trap prev_exit_cmd=""
    prev_exit_trap=$(trap -p EXIT)
    if [[ -n "$prev_exit_trap" ]]; then
        prev_exit_trap=${prev_exit_trap#trap -- }
        eval "prev_exit_cmd=${prev_exit_trap% EXIT}"
    fi
    # Puts back the EXIT trap the picker found, or none if there was none.
    menu_restore_exit_trap() {
        if [[ -n "$prev_exit_cmd" ]]; then
            trap -- "$prev_exit_cmd" EXIT
        else
            trap - EXIT
        fi
    }
    trap -- "cleanup_menu${prev_exit_cmd:+; ${prev_exit_cmd}}" EXIT
    # Only raise a flag here — drawing from inside the handler could interleave
    # with a draw already in progress. menu_read_key turns this into a REDRAW.
    trap 'MENU_RESIZED=1' WINCH

    clear
    draw_menu

    while true; do
        local key
        # Direct call, not $(...) — see menu_read_key for why the subshell
        # would break live resize handling.
        menu_read_key
        key="$MENU_KEY"

        case "$key" in
            UP)
                # Single-column layout has no grid to navigate — walk the list
                if ((ML_TWO_COL == 0)); then
                    if ((MENU_CURSOR == 0)); then
                        MENU_CURSOR=$((MENU_TOTAL - 1))
                    else
                        MENU_CURSOR=$((MENU_CURSOR - 1))
                    fi
                    draw_menu
                    continue
                fi
                menu_get_pos "$MENU_CURSOR"
                if [[ $MCOL -eq 2 ]]; then
                    # From the centered row, go up into the last row of the left column
                    menu_set_cursor 0 $((MENU_LEFT_COUNT - 1))
                else
                    local col_size
                    if [[ $MCOL -eq 0 ]]; then
                        col_size=$MENU_LEFT_COUNT
                    else
                        col_size=$MENU_RIGHT_COUNT
                    fi
                    if [[ $MROW -eq 0 ]]; then
                        # Wrap from the top of a column down to the centered
                        # row, or to the column's own bottom when the item
                        # count is even and there is no centered row
                        if ((MENU_CENTER_COUNT > 0)); then
                            menu_set_cursor 2 0
                        else
                            menu_set_cursor $MCOL $((col_size - 1))
                        fi
                    else
                        menu_set_cursor $MCOL $((MROW - 1))
                    fi
                fi
                ;;
            DOWN)
                if ((ML_TWO_COL == 0)); then
                    MENU_CURSOR=$(((MENU_CURSOR + 1) % MENU_TOTAL))
                    draw_menu
                    continue
                fi
                menu_get_pos "$MENU_CURSOR"
                if [[ $MCOL -eq 2 ]]; then
                    # From the centered row, wrap to the top of the left column
                    menu_set_cursor 0 0
                else
                    local col_size
                    if [[ $MCOL -eq 0 ]]; then
                        col_size=$MENU_LEFT_COUNT
                    else
                        col_size=$MENU_RIGHT_COUNT
                    fi
                    if [[ $MROW -ge $((col_size - 1)) ]]; then
                        # Wrap from the bottom of a column down to the centered
                        # row, or back to the column's own top when there is
                        # no centered row
                        if ((MENU_CENTER_COUNT > 0)); then
                            menu_set_cursor 2 0
                        else
                            menu_set_cursor $MCOL 0
                        fi
                    else
                        menu_set_cursor $MCOL $((MROW + 1))
                    fi
                fi
                ;;
            LEFT)
                # No second column to move to in the stacked layout
                ((ML_TWO_COL == 0)) && continue
                menu_get_pos "$MENU_CURSOR"
                if [[ $MCOL -eq 1 ]]; then
                    local target_row=$MROW
                    [[ $target_row -ge $MENU_LEFT_COUNT ]] && target_row=$((MENU_LEFT_COUNT - 1))
                    menu_set_cursor 0 "$target_row"
                fi
                ;;
            RIGHT)
                ((ML_TWO_COL == 0)) && continue
                menu_get_pos "$MENU_CURSOR"
                if [[ $MCOL -eq 0 ]]; then
                    local target_row=$MROW
                    [[ $target_row -ge $MENU_RIGHT_COUNT ]] && target_row=$((MENU_RIGHT_COUNT - 1))
                    menu_set_cursor 1 "$target_row"
                fi
                ;;
            SPACE)
                if [[ ${MENU_SELECTED[$MENU_CURSOR]} -eq 1 ]]; then
                    MENU_SELECTED[MENU_CURSOR]=0
                else
                    MENU_SELECTED[MENU_CURSOR]=1
                fi
                ;;
            ENTER)
                break
                ;;
            REDRAW)
                # Terminal resized. The draw_menu at the foot of the loop
                # recomputes the layout, so there is nothing to do here.
                ;;
            QUIT)
                if [[ "$MENU_ALLOW_CANCEL" == "true" ]]; then
                    MENU_CANCELLED=1
                    break
                fi
                cleanup_menu
                menu_restore_exit_trap
                trap - WINCH
                clear
                echo "Cancelled."
                exit 0
                ;;
        esac

        draw_menu
    done

    # Restore terminal before returning control to the caller
    cleanup_menu
    menu_restore_exit_trap
    trap - WINCH
    clear

    # Re-assert the script's top-level ERR trap, same as before this was
    # split out of run_menu
    trap 'on_script_error "$LINENO" "$BASH_COMMAND"' ERR
}

# Run the interactive menu
run_menu() {
    # Run the same load_config() every operation runs, so an existing
    # xo-config.cfg is migrated to the latest schema just from opening the
    # menu -- not only once an operation is picked from it. This is a no-op
    # (source and default-fill only) when there is no config file yet, so a
    # first-time user with neither xo-config.cfg nor sample-xo-config.cfg
    # still gets the menu, from which "Rename Sample-xo-config.cfg" and
    # "Edit xo-config.cfg" are reachable.
    if [[ -f "$CONFIG_FILE" ]]; then
        load_config
    elif [[ -f "$SAMPLE_CONFIG" ]]; then
        source "$SAMPLE_CONFIG" 2>/dev/null || true
    fi
    INSTALL_DIR=${INSTALL_DIR:-/opt/xen-orchestra}
    PREFERRED_EDITOR=${PREFERRED_EDITOR:-nano}

    # Backing out of a submenu (e.g. Q in the Custom Plugins picker) sets
    # MENU_REOPEN_MAIN instead of exiting, which redisplays this same menu
    # rather than letting the script end -- reset it each pass so only that
    # signals another round, never a leftover from the previous one.
    while true; do
        MENU_REOPEN_MAIN=false
        menu_interactive_pick

        # Execute selected operations
        process_menu_selections

        [[ "$MENU_REOPEN_MAIN" == "true" ]] || break
    done
}

# A flag that takes a value (--backup-file NAME, --log-file PATH) must be
# followed by one. Without this check a value flag at the end of the line
# failed on the second shift with no message, and one followed by another
# flag swallowed it (--log-file --update logged to a file named "--update"
# and opened the menu instead of updating).
require_flag_value() {
    local flag="$1" value="$2"
    if [[ -z "$value" || "$value" == --* ]]; then
        log_error "$flag needs a value."
        log_error "Run with --help for usage information."
        exit 1
    fi
}

# Main entry point
main() {
    # Pre-parse global flags before dispatching to operations.
    # This allows flags like --non-interactive and --dry-run to appear in any order.
    local OPERATION=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --non-interactive | --yes)
                NON_INTERACTIVE=true
                ;;
            --dry-run | --check)
                DRY_RUN=true
                ;;
            --backup-file)
                require_flag_value "$1" "${2-}"
                shift
                RESTORE_BACKUP_FILE="$1"
                ;;
            --list-backups)
                LIST_BACKUPS_ONLY=true
                ;;
            --log-file)
                require_flag_value "$1" "${2-}"
                shift
                LOG_FILE="$1"
                ;;
            --json-logs)
                JSON_LOGS=true
                ;;
            --allow-eol-distro)
                ALLOW_EOL_DISTRO=true
                ;;
            --version)
                # Informational: print revision and exit before self-update/lock.
                show_version
                exit 0
                ;;
            --install | --update | --restore | --rebuild | --reconfigure | --proxy | --deploy | --build-templates | --twinstor | --twinstor-upgrade | --adjust-memory | --flush-tokens | --uninstall | --status | --custom-plugins | --help)
                OPERATION="$1"
                ;;
            *)
                log_error "Unknown option: $1"
                log_error "Run with --help for usage information."
                exit 1
                ;;
        esac
        shift
    done

    # Validate --json-logs requires --log-file
    if [[ "$JSON_LOGS" == "true" ]] && [[ -z "$LOG_FILE" ]]; then
        log_error "--json-logs requires --log-file PATH"
        exit 1
    fi

    # Refuse root before self-update: self_update_script runs git fetch/pull
    # in this checkout, and doing that as root leaves root-owned files in
    # .git (FETCH_HEAD) that make every later normal run's fetch fail, so
    # self-update silently stops working. Every operation refuses root
    # anyway; this only moves the refusal ahead of the first git command.
    # Self-update before doing anything (skip for --help to avoid delays)
    if [[ "$OPERATION" != "--help" ]]; then
        check_not_root
        self_update_script
    fi

    if [[ "$NON_INTERACTIVE" == "true" ]] && [[ -z "$OPERATION" ]]; then
        log_error "--non-interactive requires an explicit operation flag (--install, --update, --restore, --rebuild, --reconfigure, --proxy, --adjust-memory, --flush-tokens, --uninstall, --status, --custom-plugins)"
        exit 1
    fi

    # --build-templates chooses what to build in a full-screen picker. With
    # no terminal that picker reads EOF as Enter and quits with nothing
    # selected, which looked like a successful run that did nothing. There is
    # no other way to name the templates, so it is refused like --deploy.
    if [[ "$NON_INTERACTIVE" == "true" ]] && [[ "$OPERATION" == "--build-templates" ]]; then
        log_error "--build-templates cannot be combined with --non-interactive."
        log_error "The templates to build are chosen in an interactive picker."
        exit 1
    fi

    # --deploy is a guided, prompt-driven operation: there is no config file to
    # read the pool master address, credentials, or guest network out of, so
    # there is nothing sensible to fall back to without a terminal.
    if [[ "$NON_INTERACTIVE" == "true" ]] && [[ "$OPERATION" == "--deploy" ]]; then
        log_error "--deploy cannot be combined with --non-interactive."
        log_error "It needs connection details that only exist as answers to its prompts."
        exit 1
    fi

    # TwinStor erases disks on the pool's hosts and asks for typed confirmations,
    # so it needs a terminal.
    if [[ "$NON_INTERACTIVE" == "true" ]] && [[ "$OPERATION" == "--twinstor" || "$OPERATION" == "--twinstor-upgrade" ]]; then
        log_error "${OPERATION} cannot be combined with --non-interactive."
        log_error "It erases disks on the pool's hosts and needs typed confirmations."
        exit 1
    fi

    # Acquire exclusive lock for all mutating operations (not --help).
    # --deploy is excluded: it changes nothing on this machine, and holding the
    # install lock for the length of a remote deploy would block unrelated
    # local operations for no reason. --status is excluded for the same
    # reason: it only reads state to report it, so it should never have to
    # wait on -- or block -- a real install/update/rebuild in progress.
    if [[ "$OPERATION" != "--help" ]] && [[ "$OPERATION" != "--deploy" ]] && [[ "$OPERATION" != "--status" ]] \
        && [[ "$OPERATION" != "--twinstor" ]] && [[ "$OPERATION" != "--twinstor-upgrade" ]]; then
        acquire_lock
    fi

    case "$OPERATION" in
        --update)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            load_config
            detect_package_manager
            check_git
            update_xo
            ;;
        --restore)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            load_config
            restore_xo
            ;;
        --rebuild)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            load_config
            detect_package_manager
            check_git
            rebuild_xo
            ;;
        --reconfigure)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            load_config
            reconfigure_xo
            ;;
        --proxy)
            check_required_commands
            check_not_root
            check_sudo
            detect_package_manager
            load_config
            install_xo_proxy
            ;;
        --deploy)
            # Deliberately minimal: this operation targets a VM that does not
            # exist yet, reads nothing from the local install, and changes
            # nothing on this machine. No check_systemctl, no load_config, and
            # no check_sudo — deploy_check_local_deps asks for sudo only if an
            # ISO writer actually has to be installed.
            check_required_commands
            check_not_root
            deploy_xo_vm
            ;;
        --build-templates)
            # Same reasoning as --deploy: targets the pool, not this machine.
            #
            # load_config, though, because this path does now read local
            # config: TEMPLATE_BUILD_METHOD, XO_URL and the API token decide
            # whether the build talks to XO or to the pool master over SSH.
            # Without it those keys are never read, the token appears unset
            # however carefully it was filled in, and every run silently takes
            # the SSH path.
            check_required_commands
            check_not_root
            load_config
            build_vm_templates
            ;;
        --twinstor | --twinstor-upgrade)
            # Targets the pool's hosts, not this machine: no sudo, no systemd.
            # load_config for TWINSTOR_VERSION and TWINSTOR_SHA256.
            check_required_commands
            check_not_root
            load_config
            if [[ "$OPERATION" == "--twinstor-upgrade" ]]; then
                twinstor_menu update
            else
                twinstor_menu
            fi
            ;;
        --adjust-memory)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            adjust_xo_memory
            ;;
        --flush-tokens)
            check_required_commands
            check_not_root
            check_sudo
            flush_tokens_standalone
            ;;
        --install)
            install_xo
            ;;
        --uninstall)
            cleanup_xo
            ;;
        --status)
            check_required_commands
            check_not_root
            load_config
            show_status
            ;;
        --custom-plugins)
            check_required_commands
            check_not_root
            check_sudo
            check_systemctl
            manage_custom_plugins
            ;;
        --help)
            show_help
            ;;
        *)
            run_menu
            ;;
    esac
}

# Allow test harnesses to source the script without executing main()
if [[ "${_XO_SOURCE_ONLY:-0}" != "1" ]]; then
    main "$@"
fi
