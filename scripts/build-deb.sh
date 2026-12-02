#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Builds the Linux package (.deb) and checks it against design/linux-package.md.
#
# Build on the oldest allowed release, Ubuntu 24.04. cargo-deb's $auto takes each dependency's minimum version, glibc's among
# them, from the build host, so a package built on a newer release may not install on 24.04; one built on 24.04 installs on
# 26.04 too. The release workflow builds on 24.04.
#
# Build tools (not workspace dependencies):
#   cargo install cargo-deb --locked
#   sudo apt install dpkg lintian        # both are required
#
# Usage: scripts/build-deb.sh [extra cargo-deb arguments]
# The build uses the release profile and default features. Extra arguments exist so the check can be seen to fail:
# `scripts/build-deb.sh --features dev-mode` (or `--features container`) must be refused, because the packaged binary
# reports the feature.
#
# The checks, each of which fails the script:
#  - the package version is the crate version with the first `-` turned into `~`, plus the revision `-1`
#    (`0.2.0-alpha` becomes `0.2.0~alpha-1`), so a pre-release sorts below the final release; no `-` may precede the revision;
#  - the changelog's newest entry is that package version;
#  - the packaged binary's `--version` lists no feature, so neither `dev-mode` nor `container` is packaged;
#  - /usr/bin/iron-vault does not link libtss2: only the TPM signing helper does (design/tpm-approval-signer.md);
#  - every file's owner and mode match the design's ownership table, and nothing is owned by a non-root account;
#  - iron-vault.service wants and follows the host unlock handoff unit, keeps PrivateDevices=yes and has no DeviceAllow=;
#    the handoff unit has no [Install] section, and postinst never names it;
#  - nothing is shipped under the service's own directories, and the only conffile is the logrotate rule;
#  - the TPM signer's socket unit and instance unit carry the settings that confine the helper to the service account and
#    /dev/tpmrm0 (design/tpm-approval-signer.md, "The helper process");
#  - the maintainer scripts are present and executable;
#  - lintian reports no error. A missing lintian fails the script; IRON_VAULT_SKIP_LINTIAN=1 opts out explicitly.
# A package that passes every check, lintian included, is copied to target/debian/<package>_<version>_<arch>.deb.

fail() { echo "error: $*" >&2; exit 1; }

# Takes the binary's `--version` output; fails unless it lists no feature, so neither `dev-mode` nor `container` is packaged.
require_no_features() {
    case "$1" in
        *" (features: none)") ;;
        *) fail "the packaged binary lists features; a package must be built with default features only" ;;
    esac
}

# Sourced (by scripts/build-deb-test.sh), the script only defines the functions above.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

command -v dpkg-deb >/dev/null 2>&1 || { echo "error: dpkg-deb is not installed; install dpkg" >&2; exit 2; }
cargo deb --version >/dev/null 2>&1 || { echo "error: cargo-deb is not installed; run: cargo install cargo-deb --locked" >&2; exit 2; }

crate_version=$(cargo metadata --no-deps --locked --format-version 1 \
    | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "iron-vault"))')
# dpkg sorts `0.2.0-alpha-1` above `0.2.0-1`; Debian writes a pre-release with `~`.
deb_version="${crate_version/-/\~}-1"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# cargo-deb cannot build the helper: it links libtss2-esys, so it builds only with its `tpm` feature, which cargo-deb has no way
# to enable for a second package. Both binaries are built here and cargo-deb packages them as they are. The extra arguments
# select iron-vault's features, so a `--features dev-mode` package is still built, and still refused below.
echo "== cargo build -p iron-vault $*"
cargo build --release --locked -p iron-vault "$@"
echo "== cargo build -p iron-vault-tpm-signer --features tpm"
cargo build --release --locked -p iron-vault-tpm-signer --features tpm

echo "== cargo deb -p iron-vault --no-build"
cargo deb -p iron-vault --no-build --locked --deb-version "$deb_version" -o "$work/pkg.deb"
deb="$work/pkg.deb"

echo "== package version"
built_version=$(dpkg-deb -f "$deb" Version)
echo "$built_version"
[ "$built_version" = "$deb_version" ] || fail "package version is $built_version, expected $deb_version"
case "${built_version%-1}" in
    *-*) fail "package version $built_version has a '-' before the revision; a pre-release must use '~'" ;;
esac

echo "== changelog version"
# The newest entry's heading is `iron-vault (<version>) <distribution>; urgency=<urgency>`.
changelog_version=$(dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/share/doc/iron-vault/changelog.Debian.gz | gzip -dc \
    | sed -n '1s/^iron-vault (\([^)]*\)).*/\1/p')
echo "$changelog_version"
[ "$changelog_version" = "$deb_version" ] \
    || fail "the changelog's newest entry is ${changelog_version:-missing}, expected $deb_version; add an entry to packaging/linux/debian/changelog"

echo "== packaged binary reports no features"
dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/bin/iron-vault >"$work/iron-vault"
chmod +x "$work/iron-vault"
version=$("$work/iron-vault" --version)
echo "$version"
require_no_features "$version"

echo "== no libtss2 in the service binary"
# The helper is its own binary so the service, which holds the vault, never links the TPM library.
if ldd "$work/iron-vault" | grep -q libtss2; then fail "/usr/bin/iron-vault links libtss2"; fi
dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/libexec/iron-vault/iron-vault-tpm-signer >"$work/signer"
ldd "$work/signer" | grep -q libtss2 || fail "the TPM signing helper does not link libtss2; was it built without its tpm feature?"
echo ok

echo "== file owners and modes"
contents=$(dpkg-deb -c "$deb")
expected=$(cat <<'TABLE'
./usr/bin/iron-vault -rwxr-xr-x
./usr/lib/systemd/system/iron-vault.service -rw-r--r--
./usr/lib/systemd/system/iron-vault-listener@.socket -rw-r--r--
./usr/lib/systemd/system/iron-vault-host-unlock.service -rw-r--r--
./usr/lib/systemd/system/iron-vault-tpm-signer.socket -rw-r--r--
./usr/lib/systemd/system/iron-vault-tpm-signer@.service -rw-r--r--
./usr/libexec/iron-vault/iron-vault-tpm-signer -rwxr-xr-x
./usr/sbin/iron-vault-provision-host-unlock -rwxr-xr-x
./usr/lib/sysusers.d/iron-vault.conf -rw-r--r--
./usr/lib/tmpfiles.d/iron-vault.conf -rw-r--r--
./etc/logrotate.d/iron-vault -rw-r--r--
./usr/share/doc/iron-vault/copyright -rw-r--r--
./usr/share/doc/iron-vault/changelog.Debian.gz -rw-r--r--
./usr/share/man/man1/iron-vault.1.gz -rw-r--r--
./usr/share/man/man5/iron-vault-config.5.gz -rw-r--r--
./usr/share/man/man8/iron-vault-provision-host-unlock.8.gz -rw-r--r--
./usr/share/lintian/overrides/iron-vault -rw-r--r--
TABLE
)
# Fields of `dpkg-deb -c`: mode, owner/group, size, date, time, path (symlinks add ` -> target`).
echo "$contents" | awk '{ print $1, $2, $6 }' | while read -r mode owner path; do
    # cargo-deb writes numeric ids, which dpkg reads as root.
    [ "$owner" = "root/root" ] || [ "$owner" = "0/0" ] || fail "$path is owned by $owner, not root/root"
    case "$path" in
        ./etc/iron-vault* | ./var/lib/iron-vault* | ./var/log/iron-vault* | ./run/iron-vault*)
            fail "$path: the service's directories are created by tmpfiles.d, not shipped" ;;
    esac
    # Characters 6 and 9 of the mode string are the group and others write bits.
    [ "${mode:5:1}" = "-" ] && [ "${mode:8:1}" = "-" ] || fail "$path has mode $mode, which the group or others can write"
done
echo "$expected" | while read -r path mode; do
    got=$(echo "$contents" | awk -v p="$path" '$6 == p { print $1 }')
    [ "$got" = "$mode" ] || fail "$path: expected mode $mode, found '${got:-missing}'"
    echo "ok $mode $path"
done

echo "== host unlock units"
# The service never opens the TPM: the handoff unit unseals as root, and the service only wants it
# (design/tpm-unlock.md, "At boot"). The handoff unit has no [Install] section and no generated snippet names it,
# so an install or upgrade never starts it and never unseals again. prerm stops it by hand on remove only.
unit_text() { dpkg-deb --fsys-tarfile "$deb" | tar -xO "./usr/lib/systemd/system/$1"; }
service_unit=$(unit_text iron-vault.service)
handoff_unit=$(unit_text iron-vault-host-unlock.service)
grep -qx 'Wants=iron-vault-host-unlock.service' <<<"$service_unit" || fail "iron-vault.service has no Wants=iron-vault-host-unlock.service"
grep -qx 'After=iron-vault-host-unlock.service' <<<"$service_unit" || fail "iron-vault.service has no After=iron-vault-host-unlock.service"
grep -qx 'PrivateDevices=yes' <<<"$service_unit" || fail "iron-vault.service has lost PrivateDevices=yes"
! grep -q '^DeviceAllow=' <<<"$service_unit" || fail "iron-vault.service has a DeviceAllow= line"
! grep -qx '\[Install\]' <<<"$handoff_unit" || fail "iron-vault-host-unlock.service has an [Install] section"
echo ok

echo "== TPM signing helper units"
# Each line is one setting of the design; a unit that loses one widens who can reach the TPM or the helper.
socket_unit=$(unit_text iron-vault-tpm-signer.socket)
signer_unit=$(unit_text iron-vault-tpm-signer@.service)
for line in ListenStream=/run/iron-vault-tpm/signer.sock Accept=yes MaxConnections=1 SocketUser=iron-vault SocketGroup=root SocketMode=0600; do
    grep -qx "$line" <<<"$socket_unit" || fail "iron-vault-tpm-signer.socket has no $line"
done
for line in User=iron-vault-tpm SupplementaryGroups=tss StandardInput=socket StandardOutput=journal DevicePolicy=closed \
    'DeviceAllow=/dev/tpmrm0 rw' RuntimeMaxSec=30 ProtectSystem=strict ProtectHome=yes PrivateTmp=yes PrivateNetwork=yes \
    NoNewPrivileges=yes CapabilityBoundingSet= RestrictAddressFamilies=AF_UNIX SystemCallFilter=@system-service \
    MemoryDenyWriteExecute=yes LimitCORE=0 UMask=0077; do
    grep -qx "$line" <<<"$signer_unit" || fail "iron-vault-tpm-signer@.service has no $line"
done
[ "$(grep -c '^DeviceAllow=' <<<"$signer_unit")" = 1 ] || fail "iron-vault-tpm-signer@.service allows more than /dev/tpmrm0"
echo ok

echo "== conffiles and maintainer scripts"
dpkg-deb -e "$deb" "$work/control"
conffiles=$(cat "$work/control/conffiles" 2>/dev/null || true)
[ "$conffiles" = "/etc/logrotate.d/iron-vault" ] || fail "conffiles must be only /etc/logrotate.d/iron-vault, found: ${conffiles:-none}"
for script in postinst prerm postrm templates; do
    [ -f "$work/control/$script" ] || fail "the package has no $script"
done
for script in postinst prerm postrm; do
    [ -x "$work/control/$script" ] || fail "$script is not executable"
    grep -q '#DEBHELPER#' "$work/control/$script" && fail "$script still has its #DEBHELPER# token"
done
for script in postinst prerm postrm; do
    grep -qE 'deb-systemd-(helper|invoke)[^#]*iron-vault-host-unlock' "$work/control/$script" \
        && fail "a generated $script snippet names the handoff unit, so an install or upgrade could unseal again"
done
echo ok

echo "== lintian"
if command -v lintian >/dev/null 2>&1; then
    lintian --fail-on error "$deb"
else
    [ "${IRON_VAULT_SKIP_LINTIAN:-}" = 1 ] || {
        echo "error: lintian is not installed; run: sudo apt install lintian (or set IRON_VAULT_SKIP_LINTIAN=1)" >&2
        exit 2
    }
    echo "package checks passed WITHOUT lintian"
fi
command -v lintian >/dev/null 2>&1 && echo "package checks passed"
# Debian's file name, <package>_<version>_<architecture>.deb, from the package's own fields.
deb_name="$(dpkg-deb -f "$deb" Package)_${built_version}_$(dpkg-deb -f "$deb" Architecture).deb"
mkdir -p "$root/target/debian"
cp "$deb" "$root/target/debian/$deb_name"
echo "$root/target/debian/$deb_name"
