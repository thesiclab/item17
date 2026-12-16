# Bash helpers for an approve-to-run script. Source this file; do not execute it.

if [[ ${PHASE-} != plan && ${PHASE-} != apply ]] ||
   [[ ! ${RUN-} =~ ^r[0-9]{14}-[0-9a-f]{8}$ ]] || [[ ${BUNDLE_DIR-} != /* ]]; then
    printf '%s\n' 'approve-to-run: missing or invalid run environment' >&2
    return 126
fi

readonly __run_contract_dir=${BASH_SOURCE[0]%/*}
__run_stage=checks
__run_failed=0
__run_waited=0

say() {
    printf '%s\n' "$*"
}

__run_stop() {
    printf '%s\n' 'Stopped. Nothing was changed.' 'RESULT - refused test=skip undo=none'
    exit 126
}

__run_error() {
    if [[ $__run_stage == confirmed ]]; then
        printf 'approve-to-run: %s\n' "$*" >&2
        result failed skip none
    fi
    printf 'fail %s\n' "$*"
    __run_failed=1
    return 1
}

check() {
    [[ $# -ge 2 && $__run_stage == checks && $1 != *[[:cntrl:]]* ]] || {
        __run_error 'invalid check call'; return 1;
    }
    local description=$1
    shift
    if "$@" </dev/null >/dev/null 2>&1; then
        printf 'ok %s\n' "$description"
    else
        printf 'fail %s\n' "$description"
        __run_failed=1
    fi
}

deferred() {
    [[ $# -ge 2 && $__run_stage == checks && $1 != *[[:cntrl:]]* ]] || {
        __run_error 'invalid deferred check call'; return 1;
    }
    if [[ $PHASE == plan ]]; then
        printf 'deferred %s\n' "$1"
    else
        check "$@"
    fi
}

plan_begin() {
    [[ $__run_stage == checks && $# == 0 ]] || { __run_error 'invalid plan_begin call'; return 1; }
    __run_stage=plan
    printf '%s\n' '=== PLAN v1'
}

plan_end() {
    [[ $__run_stage == plan && $# == 0 ]] || { __run_error 'invalid plan_end call'; return 1; }
    __run_stage=planned
    printf '%s\n' '=== END PLAN'
}

# Plan output preserves the exact text bytes. The watcher also checks the
# declared paths and total size before presenting the plan for approval.
__run_plan_text() {
    local label=$1 content=$2
    case $'\n'"$content" in
        *$'\n--- end file\n'*|*$'\n=== PLAN v1\n'*|*$'\n=== END PLAN\n'*|*'Go ahead? [y/N] '*)
            __run_error 'plan file contains a reserved marker'; return 1;;
    esac
    printf '%s\n%s%s\n' "--- file $label" "$content" '--- end file'
}

# EOF is the expected end; a NUL, a full bound, or an fd error is a refusal.
__run_read_text() {
    local fd status=0
    if [[ $1 == - ]]; then
        exec {fd}<&0 || return 1
    else
        exec {fd}< "$1" || return 1
    fi
    IFS= read -r -d '' -n "$2" "$3" <&"$fd" || status=$?
    exec {fd}<&-
    [[ $status == 1 ]]
}

plan_file() {
    [[ $__run_stage == plan && $# -ge 1 && $# -le 2 && $1 =~ ^/[a-zA-Z0-9._@+:/-]+$ ]] || {
        __run_error 'expected plan_file ABSOLUTE_TARGET [PREVIEW_FILE]'; return 1;
    }
    local content='' reader=${2:-$1} LC_ALL=C
    if [[ $reader != - && ( ! -f $reader || ! -r $reader ) ]]; then
        __run_error 'plan file is unreadable'; return 1
    fi
    if ! __run_read_text "$reader" 32769 content ||
       [[ $content == *$'\r'* || ( -n $content && $content != *$'\n' ) ]]; then
        __run_error 'plan file must be at most 32 KiB of NUL-free text ending in a newline'
        return 1
    fi
    __run_plan_text "$1" "$content"
}

plan_env() {
    [[ $__run_stage == plan && $# == 0 && ${UNDO_ENV-} == "$BUNDLE_DIR/undo.env" &&
       -f $UNDO_ENV && ! -L $UNDO_ENV && -r $UNDO_ENV ]] || {
        __run_error 'saved undo environment is unavailable'; return 1;
    }
    local content='' line key count=0 LC_ALL=C
    local -A seen=()
    if ! __run_read_text "$UNDO_ENV" 19201 content ||
       [[ -n $content && $content != *$'\n' ]]; then
        __run_error 'invalid saved undo environment'; return 1
    fi
    if [[ -n $content ]]; then
        while IFS= read -r line; do
            [[ $line =~ ^UNDO_[A-Z0-9_]{1,32}=[a-zA-Z0-9._:/@+-]{0,256}$ ]] || {
                __run_error 'invalid saved undo environment'; return 1;
            }
            key=${line%%=*}
            if [[ ${seen[$key]+set} ]] || (( ++count > 64 )); then
                __run_error 'invalid saved undo environment'; return 1
            fi
            seen[$key]=${line#*=}
        done <<< "${content%$'\n'}"
    fi
    for key in "${!seen[@]}"; do
        printf -v "$key" '%s' "${seen[$key]}" || { __run_error 'cannot load saved undo value'; return 1; }
    done
    __run_plan_text undo.env "$content"
}

confirm() {
    [[ $__run_stage == planned && $# == 0 ]] || { __run_error 'invalid confirm call'; __run_stop; }
    local answer
    printf '%s' 'Go ahead? [y/N] '
    if [[ $PHASE == apply ]] && IFS= read -r answer && [[ $answer == y && $__run_failed == 0 ]]; then
        printf '\n'
        __run_stage=confirmed
        return 0
    fi
    __run_stop
}

install_undo() {
    [[ $__run_stage == confirmed && $PHASE == apply && $# -ge 1 && $# -le 65 &&
       $1 =~ ^[a-z0-9][a-z0-9_.-]{0,63}$ && ${RUN_UNDO_DIR-} == /* && -d $RUN_UNDO_DIR &&
       -f $BUNDLE_DIR/undo.sh && ! -L $BUNDLE_DIR/undo.sh ]] || {
        __run_error 'cannot install the reviewed undo script'; return 1;
    }
    local dest=$RUN_UNDO_DIR/undo-$1-$RUN key value record='' LC_ALL=C
    local -A seen=()
    shift
    for key in "$@"; do
        if [[ ! $key =~ ^UNDO_[A-Z0-9_]{1,32}$ || ${seen[$key]+set} ]]; then
            __run_error 'invalid or duplicate undo variable'; return 1
        fi
        value=${!key-}
        if [[ ! ${!key+x} || ! $value =~ ^[a-zA-Z0-9._:/@+-]{0,256}$ ]]; then
            __run_error 'undo variable must be set to a plain value'; return 1
        fi
        seen[$key]=1
        record+="$key=$value"$'\n'
    done
    if ! (
        umask 077
        set -o noclobber
        /bin/bash -n "$BUNDLE_DIR/undo.sh" &&
        /bin/cat -- "$BUNDLE_DIR/undo.sh" > "$dest.sh" &&
        /bin/chmod 0700 -- "$dest.sh" &&
        printf '%s' "$record" > "$dest.env"
    ); then
        __run_error 'could not write the undo pair'; return 1
    fi
}

wait_human() {
    [[ $__run_stage == confirmed && $# -ge 2 && $1 =~ ^[1-9][0-9]{0,3}$ ]] || {
        __run_error 'expected wait_human SECONDS MESSAGE after approval'; return 1;
    }
    local seconds=$1
    shift
    local message="$*" limit=${RUN_WAIT_HUMAN_S:-900}
    if [[ ! $limit =~ ^(0|[1-9][0-9]{0,2})$ || $limit -gt 900 ||
          ${#message} == 0 || ${#message} -gt 200 || $message == *[[:cntrl:]]* ]] ||
       (( __run_waited + seconds > limit )); then
        __run_error 'human wait exceeds its budget or has an invalid message'; return 1
    fi
    __run_waited=$((__run_waited + seconds))
    printf 'WAIT_HUMAN %s %s\n' "$seconds" "$message"
    /bin/sleep "$seconds"
}

run_test() {
    [[ $__run_stage == confirmed && $PHASE == apply && $# == 1 &&
       $1 =~ ^inputs/tests/[a-zA-Z0-9._-]+\.json$ ]] || {
        __run_error 'expected run_test inputs/tests/NAME.json after approval'; return 1;
    }
    "$__run_contract_dir/../tools/script-ctl" run-test "$1"
}

result() {
    local status
    if [[ $# != 3 || ( ${2-} != pass && ${2-} != fail && ${2-} != skip ) ||
          ( ${3-} != auto && ${3-} != none && ${3-} != manual ) ]]; then
        printf '%s\n' 'approve-to-run: invalid result arguments' >&2
        exit 2
    fi
    if [[ $__run_stage != confirmed ]]; then
        __run_stop
    fi
    case $1 in
        ok) status=0;;
        failed) status=2;;
        test-failed-undone) status=3;;
        test-failed-undo-failed) status=4;;
        test-failed-stopped) status=5;;
        *) printf '%s\n' 'approve-to-run: invalid result outcome' >&2; exit 2;;
    esac
    printf 'RESULT %s %s test=%s undo=%s\n' "$RUN" "$1" "$2" "$3"
    exit "$status"
}
