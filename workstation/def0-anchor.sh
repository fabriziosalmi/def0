#!/bin/bash
# def0 journal anchoring (SPEC 18.4, D-006).
#
# For every journal in the state directory, checks that each head hash already
# anchored in the remote repository is still in the journal's chain, then
# appends the journal's current head to that repository and pushes it without
# force. The remote's main branch refuses force-push, so a local attacker who
# rewrites or truncates a journal cannot also rewrite its anchors.
#
# Exit 0: anchored (or nothing new). Exit 3: a journal fails its chain or an
# anchor; nothing is pushed for it. Exit 1: anything else (git, network).
#
# The anchor repository is a clone made once at install time; the remote is
# whatever that clone's origin is. Anchors are read from origin/main as
# fetched, never from the local working tree.
set -u
umask 077

DEF0=${DEF0_BIN:-$HOME/.cargo/bin/def0}
STATE=${DEF0_STATE:-$HOME/.local/state/def0}
REPO=${DEF0_ANCHOR_REPO:-$HOME/.local/share/def0-anchor}
FILE=anchors.tsv

log() { printf '%s def0-anchor: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
notify() {
    [ "${DEF0_ANCHOR_NOTIFY:-1}" = 1 ] || return 0
    /usr/bin/osascript -e "display notification \"$1\" with title \"def0 anchor\"" >/dev/null 2>&1 || true
}
fail() { log "$2"; notify "$2"; exit "$1"; }

[ -x "$DEF0" ] || fail 1 "def0 binary not found at $DEF0"
[ -d "$REPO/.git" ] || fail 1 "anchor repository not cloned at $REPO"
cd "$REPO" || fail 1 "cannot enter $REPO"
git fetch --quiet origin main || fail 1 "git fetch failed"
git checkout --quiet -B main origin/main || fail 1 "git checkout failed"

anchored=$(git show origin/main:"$FILE" 2>/dev/null || true)
status=0
changed=0
for journal in "$STATE"/*.jsonl; do
    [ -f "$journal" ] || continue
    name=$(basename "$journal")
    case $name in
        *[!A-Za-z0-9._-]*) log "skipping a journal with an unexpected name"; status=3; continue ;;
    esac
    if ! out=$("$DEF0" journal verify "$journal" 2>&1); then
        log "$name: chain broken: $out"
        notify "$name: the journal chain is broken"
        status=3
        continue
    fi
    head=$(printf '%s\n' "$out" | sed -n 's/.*head \([0-9a-f]\{64\}\).*/\1/p')
    entries=$(printf '%s\n' "$out" | sed -n 's/.*(\([0-9]*\) entries.*/\1/p')
    [ -n "$head" ] || { log "$name: no head hash in verify output"; status=3; continue; }
    # Every hash anchored before must still be in the chain.
    ok=1
    last=
    while IFS="$(printf '\t')" read -r _when jname jhead _n; do
        [ "$jname" = "$name" ] || continue
        if ! "$DEF0" journal verify "$journal" --anchor "$jhead" >/dev/null 2>&1; then
            log "$name: anchored head $jhead is no longer in the chain"
            notify "$name: an anchored entry is gone from the journal"
            ok=0
            break
        fi
        last=$jhead
    done <<EOF
$anchored
EOF
    if [ $ok -eq 0 ]; then status=3; continue; fi
    if [ "$head" = "$last" ]; then
        log "$name: unchanged ($entries entries)"
        continue
    fi
    printf '%s\t%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$name" "$head" "$entries" >>"$FILE"
    changed=1
    log "$name: anchoring $head ($entries entries)"
done

# A journal that was anchored and is gone was deleted: that is tampering too.
for jname in $(printf '%s\n' "$anchored" | cut -f2 | sort -u); do
    case $jname in
        *[!A-Za-z0-9._-]*) continue ;;
    esac
    if [ ! -f "$STATE/$jname" ]; then
        log "$jname: anchored before, now missing"
        notify "$jname: an anchored journal is missing"
        status=3
    fi
done

if [ $changed -eq 1 ]; then
    git add "$FILE" || fail 1 "git add failed"
    git commit --quiet -m "chore(anchor): journal heads $(date -u +%Y-%m-%d)" || fail 1 "git commit failed"
    git push --quiet origin main || fail 1 "git push failed (main refuses anything but a fast-forward)"
    log "pushed"
fi
exit $status
