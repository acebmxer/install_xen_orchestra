#!/usr/bin/env bats
# Tests for the 4 GB RAM requirement Vates states for building Xen Orchestra
# from source (#133): require_build_memory, and that every action that builds
# XO (install, update, rebuild, restore) refuses before anything is changed.
#
# /proc/meminfo is replaced by a file through XO_MEMINFO_FILE. The functions
# each action calls first to change something are stubbed to print CHANGED,
# so a refusal is proven by CHANGED never appearing, and the same stubs with
# enough RAM prove the action really gets that far.

setup() {
    load '../helpers/mock_helpers'
    load_script

    TMPDIR_TEST=$(mktemp -d)
    export XO_MEMINFO_FILE="$TMPDIR_TEST/meminfo"
    DRY_RUN=false
}

teardown() {
    rm -rf "$TMPDIR_TEST"
}

# Write a meminfo file reporting the given MemTotal in kB.
_mem_kb() {
    printf 'MemTotal:       %s kB\nMemFree:         100000 kB\n' "$1" >"$XO_MEMINFO_FILE"
}

_low_ram() { _mem_kb 2015232; } # a 2 GB machine: about 1.9 GB reported
_four_gb() { _mem_kb 3995000; } # a 4 GB VM: about 3.8 GB reported
_plenty() { _mem_kb 8152000; }

# --- require_build_memory --------------------------------------------------

@test "under 4 GB the build is refused with Vates' requirement and both figures" {
    _low_ram
    run require_build_memory
    [ "$status" -eq 1 ]
    [[ "$output" == *'Vates: "In order to build xen-orchestra from sources, you will need at least 4GB of RAM."'* ]]
    [[ "$output" == *"Required:  4 GB RAM"* ]]
    [[ "$output" == *"Installed: 1.9 GB RAM"* ]]
    [[ "$output" == *"Nothing was changed"* ]]
}

@test "a 4 GB VM, which reports a little under 4 GB, is accepted" {
    _four_gb
    run require_build_memory
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "3.4 GB reported is refused" {
    _mem_kb 3565158
    run require_build_memory
    [ "$status" -eq 1 ]
    [[ "$output" == *"Installed: 3.4 GB RAM"* ]]
}

@test "an unreadable memory figure warns and does not block" {
    rm -f "$XO_MEMINFO_FILE"
    run require_build_memory
    [ "$status" -eq 0 ]
    [[ "$output" == *"Could not read this machine's RAM"* ]]
}

@test "swap does not count towards the requirement" {
    printf 'MemTotal:       2015232 kB\nSwapTotal:      8388604 kB\n' >"$XO_MEMINFO_FILE"
    run require_build_memory
    [ "$status" -eq 1 ]
}

# --- install ---------------------------------------------------------------

_stub_install() {
    check_required_commands() { :; }
    check_not_root() { :; }
    check_sudo() { :; }
    check_systemctl() { :; }
    load_config() { :; }
    detect_package_manager() { :; }
    detect_os() { :; }
    install_dependencies() {
        echo CHANGED; exit 0
    }
}

@test "install refuses under 4 GB before installing anything" {
    _stub_install
    _low_ram
    run install_xo
    [ "$status" -eq 1 ]
    [[ "$output" != *CHANGED* ]]
    [[ "$output" == *"Required:  4 GB RAM"* ]]
}

@test "install goes ahead with enough RAM" {
    _stub_install
    _plenty
    run install_xo
    [[ "$output" == *CHANGED* ]]
}

# --- update ----------------------------------------------------------------

_stub_update() {
    INSTALL_DIR="$TMPDIR_TEST/xo"
    mkdir -p "$INSTALL_DIR"
    require_remote_branch() { :; }
    get_installed_commit() { echo aaaaaaaaaaaa; }
    get_remote_commit() { echo bbbbbbbbbbbb; }
    check_active_xo_tasks() {
        echo CHANGED; exit 0
    }
}

@test "update refuses under 4 GB before stopping anything" {
    _stub_update
    _low_ram
    run update_xo
    [ "$status" -eq 1 ]
    [[ "$output" != *CHANGED* ]]
    [[ "$output" == *"Installed: 1.9 GB RAM"* ]]
}

@test "update goes ahead with enough RAM" {
    _stub_update
    _plenty
    run update_xo
    [[ "$output" == *CHANGED* ]]
}

@test "update with nothing to do is not refused" {
    _stub_update
    get_remote_commit() { echo aaaaaaaaaaaa; }
    check_orphaned_tokens() { :; }
    _low_ram
    run update_xo
    [ "$status" -eq 0 ]
    [[ "$output" == *"Already up to date"* ]]
}

# --- rebuild ---------------------------------------------------------------

_stub_rebuild() {
    INSTALL_DIR="$TMPDIR_TEST/xo"
    BACKUP_DIR="$TMPDIR_TEST/backups"
    mkdir -p "$INSTALL_DIR"
    install_dir_git() { echo master; }
    require_remote_branch() { :; }
    get_installed_commit() { echo aaaaaaaaaaaa; }
    prompt_yes_no() {
        echo CHANGED; exit 0
    }
}

@test "rebuild refuses under 4 GB before asking or removing anything" {
    _stub_rebuild
    _low_ram
    run rebuild_xo
    [ "$status" -eq 1 ]
    [[ "$output" != *CHANGED* ]]
    [[ "$output" == *"Required:  4 GB RAM"* ]]
}

@test "rebuild goes ahead with enough RAM" {
    _stub_rebuild
    _plenty
    run rebuild_xo
    [[ "$output" == *CHANGED* ]]
}

# --- restore ---------------------------------------------------------------

_stub_restore() {
    BACKUP_DIR="$TMPDIR_TEST/backups"
    mkdir -p "$BACKUP_DIR"
    # find runs inside a process substitution, so it leaves a marker file
    # rather than printing.
    find() { touch "$TMPDIR_TEST/listed"; }
}

@test "restore refuses under 4 GB before touching the install" {
    _stub_restore
    _low_ram
    run restore_xo
    [ "$status" -eq 1 ]
    [ ! -e "$TMPDIR_TEST/listed" ]
    [[ "$output" == *"Installed: 1.9 GB RAM"* ]]
}

@test "restore goes ahead with enough RAM" {
    _stub_restore
    _plenty
    run restore_xo
    [ -e "$TMPDIR_TEST/listed" ]
}
