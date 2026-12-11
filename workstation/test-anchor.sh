#!/bin/bash
# Checks def0-anchor.sh against a local bare repository (SPEC 18.4, D-041).
# Usage: workstation/test-anchor.sh [DEF0] [ANCHOR_SCRIPT]
# No network: the remote is a bare repository in a temporary directory.
set -u
here=$(cd "$(dirname "$0")" && pwd)
DEF0=${1:-$HOME/.cargo/bin/def0}
case $DEF0 in /*) ;; *) DEF0=$PWD/$DEF0 ;; esac
SCRIPT=${2:-$here/def0-anchor.sh}
FIX=$here/../tests/fixtures/malicious/D0-BYTE-003/homoglyph-ident/tree
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fails=0

git init -q --bare -b main "$W/remote.git"
git clone -q "$W/remote.git" "$W/seed" 2>/dev/null
echo anchors >"$W/seed/README.md"
git -C "$W/seed" add README.md
git -C "$W/seed" -c user.name=t -c user.email=t@t commit -qm init
git -C "$W/seed" push -q origin main
git clone -q "$W/remote.git" "$W/clone"
git -C "$W/clone" config user.name t
git -C "$W/clone" config user.email t@t
mkdir "$W/state"
journal() { "$DEF0" scan "$FIX" --journal "$W/state/$1" >/dev/null 2>&1; }
journal a.jsonl
journal a.jsonl
journal b.jsonl

run() {
    DEF0_BIN=$DEF0 DEF0_STATE=$W/state DEF0_ANCHOR_REPO=$W/clone DEF0_ANCHOR_NOTIFY=0 \
        bash "$SCRIPT" >"$W/out" 2>&1
}
expect() {
    local want=$1 what=$2
    run
    local got=$?
    if [ "$got" -eq "$want" ]; then
        echo "ok    $what (exit $got)"
    else
        echo "FAIL  $what: exit $got, want $want"
        sed 's/^/      /' "$W/out"
        fails=$((fails + 1))
    fi
}
anchors() { git -C "$W/remote.git" show main:anchors.tsv 2>/dev/null | wc -l | tr -d ' '; }

expect 0 "first run anchors both journals"
[ "$(anchors)" = 2 ] || { echo "FAIL  expected 2 anchors, got $(anchors)"; fails=$((fails + 1)); }
expect 0 "rerun without change"
[ "$(anchors)" = 2 ] || { echo "FAIL  a rerun added an anchor"; fails=$((fails + 1)); }
journal a.jsonl
expect 0 "a grown journal is anchored again"
[ "$(anchors)" = 3 ] || { echo "FAIL  expected 3 anchors, got $(anchors)"; fails=$((fails + 1)); }
cp "$W/state/a.jsonl" "$W/a.bak"
head_before=$(git -C "$W/remote.git" rev-parse main)
sed -i.x '$d' "$W/state/a.jsonl"
expect 3 "a truncated tail"
[ "$head_before" = "$(git -C "$W/remote.git" rev-parse main)" ] || { echo "FAIL  pushed after a failure"; fails=$((fails + 1)); }
rm "$W/state/a.jsonl"
journal a.jsonl
journal a.jsonl
journal a.jsonl
expect 3 "a rewritten journal"
: >"$W/clone/anchors.tsv"
git -C "$W/clone" add anchors.tsv
git -C "$W/clone" commit -qm wipe
expect 3 "a wiped local anchors file does not hide the rewrite"
cp "$W/a.bak" "$W/state/a.jsonl"
expect 0 "the original journal is back"
mv "$W/state/b.jsonl" "$W/b.moved"
expect 3 "a deleted journal"
mv "$W/b.moved" "$W/state/b.jsonl"
expect 0 "the deleted journal is back"

if [ "$fails" -eq 0 ]; then echo "all passed"; else echo "$fails failed"; fi
[ "$fails" -eq 0 ]
