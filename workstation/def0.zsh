# def0 shell integration (SPEC 18.4). Source it from ~/.zshrc:
#   source /path/to/def0.zsh
# It adds two commands and overrides nothing: `git` and `code` stay as they are.
#
#   gclone [OPTION...] URL [DIR]   def0 safe-clone; DIR defaults to the URL's
#                                  last path part without .git
#   codesafe [OPTION...] DIR       def0 code-safe: scan, then open in the editor
#
# Options are def0's (--accept-flag, --policy=FILE, --editor=PATH, ...); one
# that takes a value is written with `=`.
#
# Results that are not CLEAN go to their own journal, anchored with the
# others by def0-anchor (D-006).

: "${DEF0_BIN:=$HOME/.cargo/bin/def0}"
: "${DEF0_SHELL_JOURNAL:=$HOME/.local/state/def0/shell.jsonl}"

gclone() {
    local -a opts
    while [[ $1 == --?* ]]; do
        opts+=("$1")
        shift
    done
    [[ $1 == -- ]] && shift
    if (( $# < 1 || $# > 2 )); then
        print -u2 "usage: gclone [OPTION...] URL [DIR]"
        return 2
    fi
    local url=$1 dir=$2
    if [[ -z $dir ]]; then
        dir=${url%/}
        dir=${dir##*/}
        dir=${dir%.git}
    fi
    # The folder's own name, as def0 safe-clone judges it: `./repo` is fine.
    local name=$dir
    while [[ $name == */ ]]; do name=${name%/}; done
    name=${name##*/}
    if [[ -z $name || $name == .* ]]; then
        # A name such as `.git`, `.claude` or `.vscode` would make the clone
        # configure the folder it lands in (D-047); def0 safe-clone refuses
        # it too.
        print -u2 "gclone: the folder name is empty or starts with '.'; give another DIR"
        return 2
    fi
    "$DEF0_BIN" safe-clone "${opts[@]}" --journal "$DEF0_SHELL_JOURNAL" -- "$url" "$dir"
}

codesafe() {
    local -a opts
    while [[ $1 == --?* ]]; do
        opts+=("$1")
        shift
    done
    [[ $1 == -- ]] && shift
    if (( $# != 1 )); then
        print -u2 "usage: codesafe [OPTION...] DIR"
        return 2
    fi
    "$DEF0_BIN" code-safe "${opts[@]}" --journal "$DEF0_SHELL_JOURNAL" -- "$1"
}
