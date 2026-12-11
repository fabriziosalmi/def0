#!/bin/zsh
# Checks gclone's folder-name guard in def0.zsh (SPEC 18.4, D-047).
# Usage: zsh workstation/test-gclone.zsh [DEF0_ZSH]
# A stand-in def0 prints its arguments: nothing is cloned, no network.
here=${0:A:h}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
print '#!/bin/sh\necho "CALLED $*"' >"$W/def0"
chmod +x "$W/def0"
DEF0_BIN=$W/def0
DEF0_SHELL_JOURNAL=/dev/null
source "${1:-$here/def0.zsh}"
fails=0
t() {
    local want=$1
    shift
    local out rc got=refused
    out=$(gclone "$@" 2>&1)
    rc=$?
    [[ $out == CALLED* ]] && got=called
    if [[ $got == $want ]]; then
        print "ok    $want: $*"
    else
        print "FAIL  $want: $* (exit $rc: $out)"
        fails=$((fails + 1))
    fi
}
# A name that starts with `.` would configure the folder the clone lands in.
t refused https://github.com/o/.claude
t refused https://github.com/o/.git
t refused https://github.com/o/.vscode.git
t refused https://github.com/o/r .claude
t refused https://github.com/o/r sub/.vscode
t refused https://github.com/o/r sub/.vscode/
t refused https://github.com/o/r .
t refused https://github.com/o/r ..
# Ordinary names, and paths that only start with `.`.
t called https://github.com/o/repo
t called https://github.com/o/repo.git
t called https://github.com/o/repo/
t called https://github.com/o/r ./repo
t called https://github.com/o/r ../repo
t called https://github.com/o/r sub/x.y/
t called --accept-flag https://github.com/o/r x
if [[ $fails -eq 0 ]]; then print "all passed"; else print "$fails failed"; fi
[[ $fails -eq 0 ]]
