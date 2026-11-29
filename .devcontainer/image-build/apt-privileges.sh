#!/usr/bin/env bash
# Run only during image construction. Keep the pre-toolkit privilege baseline.
set -euo pipefail
export LC_ALL=C
mode=$1 state=$2
shift 2
(( $# > 0 ))

inventory() {
    local prefix=$1
    shift
    find "$@" -xdev -type f -perm /6000 -printf '%p\t%m\t%U:%G\n' | sort > "$prefix.setid"
    getcap -r "$@" | sort > "$prefix.caps"
}

case "$mode" in
    snapshot) inventory "$state/before" "$@" ;;
    restrict)
        inventory "$state/after" "$@"
        # The final comparisons also fail closed on changed pre-existing entries.
        comm -13 "$state/before.setid" "$state/after.setid" > "$state/new.setid"
        while IFS=$'\t' read -r path mode_bits owner; do
            printf 'Dropping toolkit set-ID bits (%s, %s): %s\n' "$mode_bits" "$owner" "$path"
            chmod a-s -- "$path"
        done < "$state/new.setid"
        comm -13 "$state/before.caps" "$state/after.caps" > "$state/new.caps"
        while IFS= read -r entry; do
            path=${entry% *}
            printf 'Dropping toolkit file capability: %s\n' "$entry"
            setcap -r "$path"
        done < "$state/new.caps"
        inventory "$state/final" "$@"
        cmp "$state/before.setid" "$state/final.setid"
        cmp "$state/before.caps" "$state/final.caps"
        ;;
    *) exit 2 ;;
esac
