#!/bin/sh
# Installs or upgrades Caph on a Debian/Ubuntu server over SSH:
#   deploy/install.sh HOST BINARY CAPHFILE
# e.g. deploy/install.sh deploy@203.0.113.10 \
#        target/aarch64-unknown-linux-gnu/release/caph examples/production.Caphfile
# The remote user needs sudo. The Caphfile is staged in a private temporary
# directory and checked as the `caph` service user before anything is replaced;
# a failed check leaves the running service alone.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 HOST BINARY CAPHFILE" >&2
    exit 2
fi
host=$1 binary=$2 caphfile=$3
here=$(dirname "$0")

tmp=$(ssh "$host" 'mktemp -d /tmp/caph-deploy.XXXXXXXXXX')
cleanup() {
    ssh "$host" "rm -rf -- '$tmp'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ssh "$host" "chmod 700 -- '$tmp'"
scp -q "$binary" "$host:$tmp/caph.new"
scp -q "$caphfile" "$host:$tmp/Caphfile.new"
scp -q "$here/caph.service" "$host:$tmp/caph.service"

ssh "$host" "set -eu
    tmp='$tmp'
    chmod 755 \"\$tmp/caph.new\"
    chmod 640 \"\$tmp/Caphfile.new\"
    id caph >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/caph --no-create-home --shell /usr/sbin/nologin caph
    sudo chgrp caph \"\$tmp/Caphfile.new\"
    sudo chmod 711 \"\$tmp\"
    sudo -u caph \"\$tmp/caph.new\" check --offline --config \"\$tmp/Caphfile.new\"
    if sudo systemctl is-active --quiet caph && sudo test -f /etc/systemd/system/caph.service && sudo cmp -s \"\$tmp/caph.service\" /etc/systemd/system/caph.service; then
        handover=1
    else
        handover=0
    fi
    sudo install -d -m 755 /etc/caph
    sudo install -o root -g caph -m 640 \"\$tmp/Caphfile.new\" /etc/caph/Caphfile
    sudo install -m 755 \"\$tmp/caph.new\" /usr/local/bin/caph
    sudo install -m 644 \"\$tmp/caph.service\" /etc/systemd/system/caph.service
    sudo systemctl daemon-reload
    sudo systemctl enable --quiet caph
    if [ \"\$handover\" -eq 1 ]; then
        echo 'Caph: live binary upgrade'
        sudo /usr/local/bin/caph upgrade --config /etc/caph/Caphfile
    else
        echo 'Caph: systemd restart (service inactive or unit changed)'
        sudo systemctl restart caph
    fi
    sleep 1
    systemctl is-active caph
    /usr/local/bin/caph version
    # Completion belongs to the SSH login user, not the service account.
    if ! /usr/local/bin/caph completion install; then
        echo 'Caph: Bash completion could not be installed for this user' >&2
    fi"
