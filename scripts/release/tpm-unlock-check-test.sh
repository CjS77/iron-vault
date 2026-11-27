#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Tests that tpm-unlock-check.sh refuses to start before it changes anything: with no opt-in, as an ordinary user, with the package
# missing, and on the allowed release, Ubuntu 24.04; and that on a release neither supported nor allowed it runs item 14 alone. It
# also checks that part 1 refuses a host already holding an age secret key, and that item 6 reads the service's environment when its
# disk scan fails.
# Every tool is a stub in a mktemp dir ahead of PATH, and each stub that could change a host leaves a marker, so it needs no root,
# TPM or VM. The script only defines functions when sourced, so each case sources it and calls main.
# The stub scripts are single-quoted on purpose; the overrides are called by the sourced script.
# shellcheck disable=SC2016,SC2317,SC2034
set -uo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
stubs=$(mktemp -d)
trap 'rm -rf "$stubs"' EXIT
status=0
marker=$stubs/host-changed

# Tools that would change the host leave a marker. systemctl does so for anything but a read.
for tool in mount umount install losetup cryptsetup tpm2_pcrextend kill dpkg; do
    printf '#!/bin/sh\ntouch "%s"\nexit 1\n' "$marker" >"$stubs/$tool"
done
printf '#!/bin/sh\ncase $1 in --version|show|is-active) echo "systemd 255";; *) touch "%s";; esac\nexit 0\n' "$marker" >"$stubs/systemctl"
printf '#!/bin/sh\nexit 0\n' >"$stubs/systemd-creds"
# The helper, as it behaves on a release neither supported nor allowed.
printf '#!/bin/sh\necho "error: TPM unlock is supported on Ubuntu 26.04 LTS and allowed on Ubuntu 24.04 LTS; %s" >&2\nexit 1\n' \
    "this machine runs Debian." >"$stubs/helper"
chmod +x "$stubs"/*
printf 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n' >"$stubs/os-release-debian"
printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n' >"$stubs/os-release-ubuntu-24.04"

# run UID PACKAGE_STATUS ARGS...: runs main with the host paths pointed at the stubs; prints its output. RELEASE names the
# os-release fixture, Debian by default.
run() {
    local uid=$1 installed=$2
    shift 2
    rm -f "$marker"
    (
        PATH="$stubs:$PATH"
        # shellcheck source=/dev/null
        source "$dir/tpm-unlock-check.sh"
        id() { echo "$uid"; }
        dpkg-query() { echo -n "$installed"; }
        OS_RELEASE=$stubs/os-release-${RELEASE:-debian} PROVISION=$stubs/helper CRED=$stubs/none/cred STATE_DIR=$stubs/none/state
        main "$@"
    ) 2>&1
}

# expect NAME WANT-EXIT GOT-EXIT OUTPUT FRAGMENT: the exit status, a fragment of the message, and no host change.
expect() {
    local seen=no
    [ ! -e "$marker" ] || seen=yes
    if [ "$2" = "$3" ] && [ "$seen" = no ] && grep -q "$5" <<<"$4"; then
        echo "ok   $1"
    else
        echo "FAIL $1 (exit $3, host changed: $seen): $4"
        status=1
    fi
}

out=$(run 0 "install ok installed"); expect "no opt-in refuses with exit 2" 2 $? "$out" "disposable-vm"
out=$(run 1000 "install ok installed" --i-know-this-is-a-disposable-vm); expect "an ordinary user is refused" 2 $? "$out" "run as root"
out=$(run 0 "" --i-know-this-is-a-disposable-vm); expect "a missing package is refused" 2 $? "$out" "package is not installed"
out=$(run 0 "install ok installed" --i-know-this-is-a-disposable-vm); expect "Debian runs item 14 alone and it passes" 0 $? "$out" "PASS item 14"
! grep -q 'item 1:' <<<"$out" || { echo "FAIL Debian ran an item other than 14"; status=1; }
out=$(RELEASE=ubuntu-24.04 run 0 "install ok installed" --i-know-this-is-a-disposable-vm)
expect "the allowed release is refused: it has no release check" 2 $? "$out" "allowed but has none"
out=$(run 0 "install ok installed" --i-know-this-is-a-disposable-vm --bogus); expect "an unknown argument is refused" 2 $? "$out" "unknown argument"

# with_strays FUNCTION: calls one of the script's functions with a key scan that finds a stray file beside the planted control key,
# and the test's own shell standing in for the service, whose environment holds no key.
with_strays() {
    rm -f "$marker"
    (
        # shellcheck source=/dev/null
        source "$dir/tpm-unlock-check.sh"
        STATE_DIR=$stubs
        tree_strays() { printf '      1 %s\n      1 /var/lib/stray\n' "$STATE_DIR/control-key"; }
        main_pid() { echo $$; }
        "$1"
    ) 2>&1
}

out=$(with_strays no_stray_keys_yet); expect "part 1 refuses a host that already holds a key" 2 $? "$out" "/var/lib/stray"
out=$(with_strays no_key_on_disk_or_in_environment)
expect "item 6 fails on a stray file and still reads the environment" 1 $? "$out" "environment holds no age secret key"
exit $status
