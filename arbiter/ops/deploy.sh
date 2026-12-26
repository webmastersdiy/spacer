#!/bin/sh
# Install or update an arbiter: copy the code from this clone of the repo
# into the arbiter's own directory. Usage: arbiter/ops/deploy.sh ~/arbiter
#
# Replaces src/, ops/ and the launchers in bin/. Never touches the
# operator's files in config/, nor state/, bitcoin/, lnd/ and ecash/.

set -e
umask 077

from="$(cd "$(dirname "$0")/.." && pwd)"
if [ $# -ne 1 ]; then
    echo "usage: deploy.sh <arbiter directory>" >&2
    exit 2
fi
# src/ and ops/ are deleted below, and the snapshots take in everything.
# So this must not be, say, somebody's home directory.
if [ -n "$(ls -A "$1" 2>/dev/null)" ] && [ ! -e "$1/src/arbiter.py" ] && [ ! -e "$1/ops/snapshot.sh" ]; then
    echo "deploy: $1 has something else in it; choose a directory of its own" >&2
    exit 1
fi
mkdir -p "$1/bin" "$1/config"
to="$(cd "$1" && pwd)"
if [ -n "$(cd "$to" && git remote 2>/dev/null)" ]; then
    echo "deploy: $to is inside a clone with a remote; choose a directory of its own" >&2
    exit 1
fi
# A running arbiter would load some of its modules in the new version.
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$from/src" python3 - "$to/state/state.db" <<'EOF' || exit 1
import sys, state
state.configure(sys.argv[1])
try:
    state.claim()
except OSError as e:
    sys.exit(f"deploy: stop the arbiter first: {e}")
EOF

# An update must be possible with a damaged history, too. And the timer
# may be making a snapshot at this moment, hence the second try.
snapshot() {
    ARBITER_ROOT="$to" "$from/ops/snapshot.sh" 2>/dev/null && return
    sleep 3
    ARBITER_ROOT="$to" "$from/ops/snapshot.sh" ||
        echo "deploy: this was not recorded. Look at $to/ops/audit/arb-status" >&2
}

# Whatever is there now stays in the history.
[ ! -e "$to/.git" ] || snapshot

for part in src ops; do
    rm -rf "$to/$part.new"
    cp -R "$from/$part" "$to/$part.new"
    rm -rf "$to/$part"
    mv "$to/$part.new" "$to/$part"
done
cp "$from"/bin/* "$to/bin/"
cp "$from/.gitignore" "$to/"
# The timer and service units name this directory and this account.
for unit in "$to"/ops/*.service "$to"/ops/*.plist; do
    sed -e "s|/opt/arbiter|$to|" -e "s|/Users/operator/arbiter|$to|" \
        -e "s|^User=arbiter|User=$(id -un)|" "$from/ops/${unit##*/}" > "$unit"
done
version="$(git -C "$from" describe --always --dirty 2>/dev/null || echo unknown)"
echo "$version" > "$to/src/VERSION"

[ -e "$to/.git" ] || git init -q "$to"
snapshot

# A snapshot of its own, so that no commit mixes code and config/.
cp "$from"/config/README.md "$from"/config/cashu-pin.yaml "$from"/config/*.example "$to/config/"
snapshot
sync  # a power cut now must not leave empty files
echo "deployed $version to $to. Next: $to/bin/check"
