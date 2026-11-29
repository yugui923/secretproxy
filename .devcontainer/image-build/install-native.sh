#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C TZ=UTC
root=/usr/local/share/yg-devcontainer
mode=${1:?mode required}
arch=${2:?BuildKit TARGETARCH required}
fail() { printf '%s\n' "$*" >&2; exit 1; }
case "$arch" in
    amd64) triple=x86_64; short=x64; sfw_arch=x86_64 ;;
    arm64) triple=aarch64; short=arm64; sfw_arch=arm64 ;;
    *) fail "Unsupported architecture: $arch" ;;
esac
case "$mode" in --check-release|--acquire|--configure) ;; *) fail "Unknown mode: $mode" ;; esac

# Treat the rendered pin file as data, not a shell program.
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^(PYTHON|NODE|NPM|UV|MISE|TYPESCRIPT|TSX|PRETTIER|ESLINT|RUFF|BLACK|MYPY|PYTEST)_VERSION=[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid toolchain.env pin'
    declare -r "$line"
done < "$root/toolchain.env"

now=$(date -u +%s)
check_age() {
    local name=$1 published=$2 days=$3 epoch eligible
    [[ $published =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || fail "Invalid UTC release time for $name"
    epoch=$(date -u -d "$published" +%s)
    eligible=$((epoch + days * 86400))
    (( now >= eligible )) || fail "$name: $days-day gate opens $(date -u -d "@$eligible" +%FT%TZ) (published $published)"
}

# Construct the only permitted origin paths, including the publisher namespace.
# These two packaging versions are independent of the CPython and npm versions.
origin() {
    local github=https://github.com pybuild=20261110 sfw=1.16.0
    case $1 in
        python) printf '%s' "$github/astral-sh/python-build-standalone/releases/download/$pybuild/cpython-$PYTHON_VERSION%2B$pybuild-$triple-unknown-linux-gnu-install_only_stripped.tar.gz" ;;
        mise) printf '%s' "$github/jdx/mise/releases/download/v$MISE_VERSION/mise-v$MISE_VERSION-linux-$short.tar.gz" ;;
        uv) printf '%s' "$github/astral-sh/uv/releases/download/$UV_VERSION/uv-$triple-unknown-linux-gnu.tar.gz" ;;
        sfw) printf '%s' "$github/SocketDev/sfw-free/releases/download/v$sfw/sfw-free-linux-$sfw_arch" ;;
        node) printf '%s' "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$short.tar.xz" ;;
        *) fail "Unknown native artifact: $1" ;;
    esac
}

roles=(mise uv python sfw node)
declare -A digests=()
while IFS=$'\t' read -r platform name published digest url || [[ -n $platform ]]; do
    [[ $platform == "$arch" ]] || continue
    expected=$(origin "$name")
    [[ $url == "$expected" ]] || fail "Unapproved publisher URL for $arch/$name"
    [[ ! ${digests[$name]+present} && $digest =~ ^[0-9a-f]{64}$ ]] || fail "Invalid or duplicate digest for $arch/$name"
    digests[$name]=$digest
    # Release-specific security fixes; each match is bound to these publisher
    # bytes on exactly one architecture. Unlisted artifacts retain the full gate.
    days=14
    key=${name^^}_VERSION
    case "$name:${!key-}:$arch:$digest" in
        mise:2026.11.14:amd64:42a3ff51c24b4315d679a07bbc598e299dda12fea0dfc0d6f90a543495834831|\
        mise:2026.11.14:arm64:6afd537b39e2b1fe6594d4448318293d7e8c85469cbb51a6a01b28a6f26fbaf5|\
        uv:0.13.10:amd64:bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c|\
        uv:0.13.10:arm64:14590f644805a6234ffe071154340669e38137f38e60aa9629690119704107d2)
            days=0 ;;
    esac
    check_age "$name" "$published" "$days"
done < "$root/image-build/native-assets.tsv"
for name in "${roles[@]}"; do [[ ${digests[$name]+present} ]] || fail "Missing $arch/$name"; done

# The receipts bind the maintainer's release-time review to the exact lock
# bytes; do not use a lock's mtime, Git timestamp, or a resolver's current time.
locks=$root/image-build/locks/$arch
for file in package-lock.json requirements.txt; do
    lock=$locks/$file
    [[ -s $lock && ! -L $lock ]] || fail "Missing reviewed $arch/$file"
    receipt=$(awk -F '\t' -v arch="$arch" -v file="$file" '
        $1 == arch && $2 == file { if (NF != 6) exit 1; print $3 "\t" $4 "\t" $5 "\t" $6; n++ }
        END { if (n != 1) exit 1 }' "$root/image-build/lock-ages.tsv") || fail "Missing or invalid age receipt for $arch/$file"
    IFS=$'\t' read -r sha direct transitive remaining <<< "$receipt"
    [[ $sha =~ ^[0-9a-f]{64}$ && ! $direct > $transitive && ! $remaining > $direct ]] || fail "Invalid age receipt for $arch/$file"
    printf '%s  %s\n' "$sha" "$lock" | sha256sum --check --strict --status || fail "Changed $arch/$file; repeat release review"
    # Only the named direct tool in these reviewed closures receives relief
    # from the image cooldown. All packages still receive the seven-day check.
    case "$arch:$file:$sha" in
        amd64:requirements.txt:aa70e4ace51e1e099ed178a9a5173f5b9ffb5dce815edc8576aff99421357ada|\
        arm64:requirements.txt:78a10c99b768ee1d5e0d8909049dff10e0097afcc24e835a9caeec40c127145d)
            [[ $RUFF_VERSION == 0.17.6 ]] || fail 'Ruff approval does not match pin'
            direct=$remaining ;;
        amd64:package-lock.json:24f0c7fc6f5346c04666ec290e874d040a75ae625a420389390b42112b1fd0b5|\
        arm64:package-lock.json:24f0c7fc6f5346c04666ec290e874d040a75ae625a420389390b42112b1fd0b5)
            [[ $NPM_VERSION == 12.2.3 ]] || fail 'npm approval does not match pin'
            direct=$remaining ;;
    esac
    check_age "$file direct tools" "$direct" 14
    check_age "$file complete closure" "$transitive" 7
done

jq -e --arg npm "$NPM_VERSION" --arg typescript "$TYPESCRIPT_VERSION" --arg tsx "$TSX_VERSION" \
    --arg prettier "$PRETTIER_VERSION" --arg eslint "$ESLINT_VERSION" '
    {$npm,$typescript,$tsx,$prettier,$eslint} as $pins | .packages as $p |
    .lockfileVersion == 3 and $p[""].dependencies == $pins and
    all($pins | to_entries[]; $p["node_modules/" + .key].version == .value) and
    all($p | to_entries[] | select(.key != "");
        (.key | startswith("node_modules/")) and (.value.link != true) and
        (if .value.inBundle == true then (.value.resolved == null) else
            (.value.resolved | test("^https://registry\\.npmjs\\.org/[^?#]+[.]tgz$")) and
            (.value.integrity | test("^sha512-[A-Za-z0-9+/]{86}==$")) end))
' "$locks/package-lock.json" >/dev/null || fail "Invalid reviewed $arch/package-lock.json"

declare -A wheels=()
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^([a-z0-9][a-z0-9._-]*)==([A-Za-z0-9.+!-]+)(\ --hash=sha256:[a-f0-9]{64})+$ ]] || fail 'Invalid requirements.txt entry'
    name=${BASH_REMATCH[1]}; version=${BASH_REMATCH[2]}
    [[ ! ${wheels[$name]+present} ]] || fail "Duplicate wheel requirement: $name"
    wheels[$name]=$version
done < "$locks/requirements.txt"
for name in ruff black mypy pytest; do
    key=${name^^}_VERSION
    [[ ${wheels[$name]-} == "${!key}" ]] || fail "Missing wheel pin $name==${!key}"
done
[[ $mode != --check-release ]] || exit 0

# Never follow an unchecked redirect. GitHub release origins may delegate once
# to their release-asset CDN; other publishers must serve the pinned path directly.
fetch() {
    local name=$1 dest=$2 url reply status location hop
    url=$(origin "$name")
    for hop in 0 1; do
        reply=$(curl --disable --globoff --proto '=https' --silent --show-error --fail \
            --connect-timeout 20 --max-time 600 --max-filesize 1073741824 \
            --output "$dest" --write-out '%{http_code} %{redirect_url}' -- "$url")
        status=${reply%% *}; location=${reply#* }
        case $status in
            200) return 0 ;;
            301|302|303|307|308)
                [[ $hop == 0 && $url == https://github.com/* && $location == https://release-assets.githubusercontent.com/github-production-release-asset/* ]] || fail "Unapproved redirect for $name"
                url=$location ;;
            *) fail "Unexpected HTTP $status for $name" ;;
        esac
    done
    fail "Too many redirects for $name"
}

bin=$HOME/.local/bin
installs=$HOME/.local/share/yg-runtimes
python=$installs/python/$PYTHON_VERSION
node=$installs/node/$NODE_VERSION
if [[ $mode == --acquire ]]; then
    # Only distribution tools run while network is available. The private
    # directory is removed on success or failure, before this layer is saved.
    export PATH=/usr/bin:/bin
    inputs=$(mktemp -d /tmp/yg-native.XXXXXXXX)
    trap 'rm -rf -- "$inputs"' EXIT
    for name in "${roles[@]}"; do
        fetch "$name" "$inputs/$name"
        printf '%s  %s\n' "${digests[$name]}" "$inputs/$name" | sha256sum --check --strict || fail "SHA-256 mismatch for $name"
    done
    mkdir -p "$bin" "$python" "$node" "$HOME/.config/mise" "$HOME/.config/uv"
    tar -xzf "$inputs/python" --strip-components=1 -C "$python"
    [[ -e $python/bin/python ]] || ln -s python3 "$python/bin/python"
    tar -xJf "$inputs/node" --strip-components=1 -C "$node"
    tar -xzf "$inputs/mise" --strip-components=2 -C "$bin" mise/bin/mise
    member=uv-$triple-unknown-linux-gnu
    tar -xzf "$inputs/uv" --strip-components=1 -C "$bin" "$member/uv" "$member/uvx"
    install -m 0755 "$inputs/sfw" "$bin/sfw"
    exit 0
fi

printf '[tools]\npython = "%s"\nnode = "%s"\n' "$PYTHON_VERSION" "$NODE_VERSION" > "$HOME/.config/mise/config.toml"
printf 'exclude-newer = "7 days"\n' > "$HOME/.config/uv/uv.toml"
export MISE_OFFLINE=1
mise link "python@$PYTHON_VERSION" "$python"
mise link "node@$NODE_VERSION" "$node"
mise reshim
[[ $(realpath "$(mise which python)") == "$(realpath "$python/bin/python")" ]]
[[ $(realpath "$(mise which node)") == "$(realpath "$node/bin/node")" ]]
[[ $(python --version) == "Python $PYTHON_VERSION" && $(node --version) == "v$NODE_VERSION" ]]
mise_info=$(mise --version)
uv_info=$(uv --version)
[[ ${mise_info%% *} == "$MISE_VERSION" && " $uv_info " == " uv $UV_VERSION "* ]]
