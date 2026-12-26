#!/bin/sh
# Continuous git snapshot loop body. Per design-docs/origin/06--2026-05-24-0623-arb-auditability.md §4.
#
# Run every minute (launchd / systemd / crontab - the substrate is a
# deployment detail, not a design choice). It commits every change in the
# arbiter tree that .gitignore does not exclude; quiescent minutes produce
# no commit. The commit message is a UTC timestamp so git log reads
# chronologically even without committer-date rewriting.
#
# That is the entire job. The design rests on there being nothing
# clever here - a non-AI reviewer reads this in five seconds.
#
# Configuration:
#   ARBITER_ROOT  Path to the arbiter tree (the directory containing
#                 src/, config/, bin/, .gitignore). Defaults to the
#                 parent of this script's directory.

set -e
umask 077

here="$(cd "$(dirname "$0")" && pwd)"
cd "${ARBITER_ROOT:-$here/..}"

# config/ holds real addresses. They belong into a repository of their
# own that is never pushed, not into a clone of the public one.
if [ ! -e .git ] || [ -n "$(git remote)" ]; then
    echo "snapshot: $(pwd) must be a git repository of its own, without a remote (see ops/README.md)" >&2
    exit 1
fi

# Left behind by a power cut, one of these would stop every snapshot from
# now on.
find .git -name '*.lock' -mmin +5 -delete 2>/dev/null || true

# core.fsync: git does not wait by itself until new files are on the disk.
# After a power cut the newest commit can then consist of empty files, and
# git makes no further one. gc.autoDetach: systemd stops whatever goes on
# in the background when this script ends, so git tidies up before that.
# The others: the operator's own git settings do not apply here.
git() {
    command git -c core.fsync=all -c gc.autoDetach=false \
        -c commit.gpgsign=false -c core.hooksPath=/dev/null \
        -c user.name=snapshot -c user.email=snapshot@localhost "$@"
}
git add -A
git diff --cached --quiet || git commit -q -m "snapshot: $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# arb-status looks at this: a minute without a change makes no commit.
mkdir -p state
touch state/snapshot-ran
