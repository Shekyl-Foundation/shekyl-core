#!/bin/sh
# Run by the .deb and the .rpm after install and after upgrade (fpm
# --after-install / --after-upgrade), once pre-install.sh has refused any
# shekyl account that is a login.
#
# It applies what the package declares: the daemon's and the tunnel's
# accounts (shekyl.sysusers) and /etc/shekyl and /etc/shekyl-tunnel
# (shekyl.tmpfiles); places each network's settings file when
# none is there; then reloads systemd so the units it ships (shekyld@.service,
# shekyl.slice and the tunnel's) are known. The wallet server's user unit,
# shekyl-wallet-rpc@.service in /usr/lib/systemd/user, needs no reload here:
# an account's own manager reads it when that account enables it. It neither
# enables, starts nor restarts the daemon: the operator runs `systemctl enable --now
# shekyld@<network>` and, after an upgrade, `systemctl restart
# shekyld@<network>`. It enrolls no one: a package script has no
# installing user to read a key from (RT-W14 D4), so it prints the one
# command an administrator runs once the node answers.
set -e

systemd-sysusers shekyl.conf
systemd-tmpfiles --create shekyl.conf

# Each public network's settings file, when the operator has none: the
# shipped rendering, every option commented out, root:shekyl 0640
# (INPUT_GRAMMAR.md IG-Q64). An upgrade never overwrites a file that is
# there, so this is a copy, not a dpkg conffile, and a release that adds
# rows prompts no one. The unit's ExecStartPre checks the file before each
# start; this script does not, because the directories the check reads do
# not exist yet.
for shipped in /usr/share/shekyl/shekyld-*.toml; do
    target="/etc/shekyl/${shipped##*/}"
    if [ ! -e "$target" ]; then
        install -m 0640 -o root -g shekyl "$shipped" "$target"
    fi
done

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

echo "shekyl: start a network's node with: sudo systemctl enable --now shekyld@<network>"
echo "shekyl: as the wallet's account, print its fingerprint with:" \
    "shekyl-cli [--network <network>] rpc key show" \
    "(shekyl-cli [--network <network>] rpc key create makes the key if there is none)"
echo "shekyl: once the node runs, enroll it with:" \
    "sudo shekyl-cli [--network <network>] rpc client add <fingerprint> wallet"
echo "shekyl: leave --network out on mainnet, the default; name any other network"
