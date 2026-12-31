#!/usr/bin/env bats
# explain_pool_master_ssh_failure(): --proxy and --deploy used to answer every
# failed ssh login to the pool master with "check your credentials", even when
# ssh had stopped on a changed host key before the password was asked for. The
# helper reads what ssh wrote to stderr and names the real cause. (#129)

setup() {
    load '../helpers/mock_helpers'
    load_script
    POOL_MASTER_IP=10.0.0.5
    ERR="${BATS_TEST_TMPDIR}/ssh-err"
}

@test "a changed host key is named, with the fingerprint check and ssh-keygen -R" {
    cat >"$ERR" <<'TXT'
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
Host key for 10.0.0.5 has changed and you have requested strict checking.
Host key verification failed.
TXT
    run explain_pool_master_ssh_failure "$ERR"
    [ "$status" -eq 0 ]
    [[ "$output" == *"host key of 10.0.0.5"* ]]
    [[ "$output" == *"password was not tried"* ]]
    [[ "$output" == *"ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"* ]]
    [[ "$output" == *"ssh-keygen -R 10.0.0.5"* ]]
    [[ "$output" != *"credentials"* ]]
    [[ "$output" == *"ssh said: Host key verification failed."* ]]
}

@test "a refused password says to check the user name and password" {
    printf 'Permission denied, please try again.\nroot@10.0.0.5: Permission denied (publickey,password).\n' >"$ERR"
    run explain_pool_master_ssh_failure "$ERR"
    [[ "$output" == *"refused the login"* ]]
    [[ "$output" == *"user name and password"* ]]
    [[ "$output" != *"ssh-keygen -R"* ]]
}

@test "an unreachable host says so instead of blaming the credentials" {
    for text in \
        'ssh: connect to host 10.0.0.5 port 22: Connection timed out' \
        'ssh: connect to host 10.0.0.5 port 22: Connection refused' \
        'ssh: connect to host 10.0.0.5 port 22: No route to host' \
        'ssh: Could not resolve hostname pool-master: Name or service not known'; do
        printf '%s\n' "$text" >"$ERR"
        run explain_pool_master_ssh_failure "$ERR"
        [[ "$output" == *"Could not reach 10.0.0.5 on port 22"* ]]
        [[ "$output" != *"user name and password"* ]]
    done
}

@test "an unknown failure still shows ssh's own last line" {
    printf 'something unexpected\n\n' >"$ERR"
    run explain_pool_master_ssh_failure "$ERR"
    [[ "$output" == *"Could not log in to the pool master"* ]]
    [[ "$output" == *"ssh said: something unexpected"* ]]
}

@test "an empty or missing error file does not break the helper" {
    : >"$ERR"
    run explain_pool_master_ssh_failure "$ERR"
    [ "$status" -eq 0 ]
    run explain_pool_master_ssh_failure "${BATS_TEST_TMPDIR}/no-such-file"
    [ "$status" -eq 0 ]
}

@test "--proxy and --deploy no longer answer every failure with the credentials message" {
    script="${BATS_TEST_DIRNAME}/../../install-xen-orchestra.sh"
    ! grep -q "Please check your credentials" "$script" || false
    ! grep -q "Check the address and credentials" "$script" || false
    [ "$(grep -c 'explain_pool_master_ssh_failure "\$ssh_err"' "$script")" -eq 2 ]
}
