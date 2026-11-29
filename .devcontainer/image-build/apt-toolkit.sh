#!/usr/bin/env bash
# Build input and offline probe. Never source the package manifest as shell code.
set -euo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")"

die() { printf '%s\n' "$*" >&2; exit 1; }
packages() {
    awk -v mode="${1:-packages}" -F '\t' '
        NF != 3 || $3 !~ /^[0-9][0-9A-Za-z.+:~-]*$/ || $1 !~ /^(agent|human)$/ || $2 !~ /^[a-z0-9][a-z0-9-]*[a-z0-9]$/ || seen[$2]++ { bad=1; exit }
        { count[$1]++; pkg[NR]=(mode == "specs" ? $2 "=" $3 : $2) }
        END {
            if (bad || count["agent"] != 56 || count["human"] != 41) {
                print "invalid APT toolkit manifest" > "/dev/stderr"; exit 1
            }
            for (i=1; i<=NR; i++) print pkg[i]
        }
    ' apt-toolkit.tsv
}

status() {
    local names records specs
    local -a requested
    names=$(packages)
    mapfile -t requested <<< "$names"
    records=$(dpkg-query -W -f='${Package}\t${db:Status-Eflag}\t${db:Status-Status}\t${Version}\n' "${requested[@]}")
    specs=$(packages specs)
    diff -u <(sort <<< "$specs") <(awk -F '\t' '$2 == "ok" && $3 == "installed" {print $1 "=" $4}' <<< "$records" | sort)
    printf 'All %s toolkit packages installed\n' "${#requested[@]}"
}

case "${1:-}" in
    packages|specs) packages "$1" ;;
    status) status ;;
    verify)
        # Use the distro Python for the APT tools, never the separately pinned mise Python.
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        status
        [[ $(dpkg-divert --truename /usr/bin/parallel) == /usr/bin/parallel.moreutils ]] || die "missing GNU parallel / moreutils diversion"
        [[ ! -L /etc/systemd/system/multi-user.target.wants/iperf3.service ]] || die "iperf3 service enabled"
        for cmd in parallel parallel.moreutils iperf3 nvtop smartctl nvme tcpdump mtr nvim mlr; do
            command -v "$cmd" >/dev/null || die "missing executable: $cmd"
        done
        [[ $(printf 'toolkit\n' | rg -x toolkit) == toolkit ]]
        [[ $(printf 'one\ntwo\n' | fzf --no-sort --filter=two) == two ]]
        [[ $(sqlite3 :memory: 'SELECT 42') == 42 ]]
        /usr/bin/python3 -I -B -c 'import pytest, coverage'
        printf 'Toolkit smoke passed (offline; no device, capture, server or database connection)\n'
        ;;
    *) die "usage: bash apt-toolkit.sh {packages|specs|status|verify}" ;;
esac
