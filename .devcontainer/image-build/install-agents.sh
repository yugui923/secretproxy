#!/usr/bin/env bash
# Inspect the publishers' floating selections before bootstrapping either agent.
set -euo pipefail
export LC_ALL=C TZ=UTC
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $(id -un) == vscode ]] || fail 'Agent setup must run as vscode'
mode=${1:?mode required}
case $mode in --check|--install) ;; *) fail 'Unknown agent setup mode' ;; esac
case ${2:?architecture required} in
    amd64) platform=linux-x64; triple=x86_64 ;;
    arm64) platform=linux-arm64; triple=aarch64 ;;
    *) fail 'Unsupported architecture' ;;
esac
claude_base=https://downloads.claude.ai/claude-code-releases
codex_base=https://releases.openai.com/codex
http=(curl --disable --globoff --proto '=https' --silent --show-error --fail --connect-timeout 15 --max-time 90 --max-filesize 4194304)
private=$(mktemp -d /tmp/yg-agent-bootstrap.XXXXXXXX)
trap 'rm -rf -- "$private"' EXIT

# curl's --fail treats a redirect as success. Metadata and script bytes must
# be HTTP 200 at the specified origin, not an error page or unchecked redirect.
get() {
    local url=$1 file=$2 status
    status=$("${http[@]}" --dump-header "$private/response-headers" --output "$file" --write-out '%{http_code}' -- "$url")
    [[ $status == 200 && -s $file ]] || fail "No valid response from $url ($status)"
}
now=$(date +%s)
# Exception keys never select a version. They apply only after reading the
# publisher channel, for these exact bytes on the named platform.
age() {
    local name=$1 timestamp=$2 key=$3 epoch
    [[ -n $timestamp ]] || fail "Missing publisher date for $name"
    epoch=$(date -u -d "$timestamp" +%s)
    (( epoch <= now )) || fail "Publisher date in future for $name"
    (( now - epoch < 7 * 86400 )) || return 0
    case $key in
        claude:2.1.332:linux-x64:a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026|\
        claude:2.1.332:linux-arm64:50c305fcb8912851ce774429131d94ed6f84edbe3d8d0ed7a59dade5d893acc0|\
        claude-script:2.1.332:2c5506d110560bf618bbe88f678f2c2a0047c86a9c6585fc84976120b1de0b44|\
        codex:0.172.0:linux-x64:63e3b00065ed7f62166d0522e17f663cb866a31d80d03e63365482ed34a1d991|\
        codex:0.172.0:linux-arm64:faf17b8071927f33346a805dc8cb45de4e08c0d75cf0e5e68cecddca28b8861e|\
        codex-script:0.172.0:b698d8eb50c0fbe0214ea57b5bf2af439054108404c6d2b872989db02f4bd574|\
        codex-checksums:0.172.0:a8ec955bfa912219452807052e2e590f86f794a2969741cba7b479f9cafb7b3e) return 0 ;;
    esac
    fail "$name: floating release is too new; eligible $(date -u -d "@$((epoch+604800))" +%FT%TZ)"
}
last_modified() {
    awk 'tolower($1)=="last-modified:" {sub(/^[^:]+: */, ""); sub(/\r$/, ""); print}' "$1"
}
object_age() {
    local url=$1 key=$2 status modified
    status=$("${http[@]}" --head --max-filesize 0 -o /dev/null -D "$private/headers" -w '%{http_code}' -- "$url")
    [[ $status == 200 ]] || fail "Missing object: $url"
    modified=$(last_modified "$private/headers")
    age "$url" "$modified" "$key"
}
sha() { sha256sum "$1" | cut -d' ' -f1; }
# The public key is a trust anchor, not a release selector. Validate its
# identity even if the CDN returns a different key, and use an empty keyring.
get https://downloads.claude.ai/keys/claude-code.asc "$private/claude.asc"
export GNUPGHOME="$private/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$private/claude.asc"
for channel in latest stable; do
    get "$claude_base/$channel" "$private/$channel"
    version=$(<"$private/$channel")
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Invalid Claude $channel release"
    get "$claude_base/$version/manifest.json" "$private/manifest-$channel"
    get "$claude_base/$version/manifest.json.sig" "$private/manifest.sig"
    gpg --batch --quiet --no-auto-key-retrieve --assert-signer 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE \
        --verify "$private/manifest.sig" "$private/manifest-$channel"
    jq -e --arg v "$version" '.version == $v' "$private/manifest-$channel" >/dev/null
    digest=$(jq -er --arg p "$platform" '.platforms[$p].checksum | select(test("^[a-f0-9]{64}$"))' "$private/manifest-$channel")
    object_age "$claude_base/$version/$platform/claude" "claude:$version:$platform:$digest"
    if [[ $channel == latest ]]; then bootstrap=$version; bootstrap_sha=$digest; else stable_sha=$digest; fi
done
get "$codex_base/channels/latest" "$private/openai.json"
get https://api.github.com/repos/openai/codex/releases/latest "$private/github.json"
version=$(jq -er '.tag_name | select(test("^rust-v[0-9]+[.][0-9]+[.][0-9]+$")) | ltrimstr("rust-v")' "$private/openai.json")
jq -e --arg tag "rust-v$version" '.tag_name == $tag and .draft == false and .prerelease == false' "$private/github.json" >/dev/null
asset="codex-package-$triple-unknown-linux-musl.tar.gz"
for name in "$asset" codex-package_SHA256SUMS; do
    url="$codex_base/releases/$version/$name"
    query='[.assets[] | select(.name == $n)] | select(length == 1) | first'
    digest=$(jq -er --arg n "$name" --arg url "$url" "$query"' | select(.browser_download_url == $url) | .digest | select(test("^sha256:[a-f0-9]{64}$")) | ltrimstr("sha256:")' "$private/openai.json")
    modified=$(jq -er --arg n "$name" --arg d "sha256:$digest" "$query"' | select(.digest == $d) | .updated_at' "$private/github.json")
    if [[ $name == "$asset" ]]; then
        key="codex:$version:$platform:$digest"; package_sha=$digest
        age "Codex $version" "$(jq -er '.published_at' "$private/github.json")" "$key"
    else key="codex-checksums:$version:$digest"; checksums_sha=$digest; fi
    age "$name (GitHub)" "$modified" "$key"
    object_age "$url" "$key"
done
fetch_installer() {
    local url=$1 canonical=$2 path=$3 response
    # Only fetch the install script from its official alias or its exact
    # publisher CDN target. Never pass an HTTP response straight to a shell.
    response=$("${http[@]}" --output "$path" --write-out '%{http_code} %{redirect_url}' -- "$url")
    case $response in
        '200 ') [[ -s $path ]] || fail "Empty installer from $url" ;;
        "301 $canonical"|"302 $canonical"|"303 $canonical"|"307 $canonical"|"308 $canonical") get "$canonical" "$path" ;;
        *) fail "Unapproved installer response from $url" ;;
    esac
    [[ $(head -c 2 "$path") == '#!' ]] || fail "Not a shell installer: $url"
}
claude_alias=https://claude.ai/install.sh
codex_alias=https://chatgpt.com/codex/install.sh
if [[ $mode == --install ]]; then
    [[ ${3-} == "$claude_alias" && ${4-} == "$codex_alias" ]] || fail 'Unexpected installer origin'
fi
for tool in claude codex; do
    if [[ $tool == claude ]]; then alias=$claude_alias; canonical=$claude_base/bootstrap.sh; else alias=$codex_alias; canonical=$codex_base/install.sh; fi
    get "$canonical" "$private/$tool.canonical"
    digest=$(sha "$private/$tool.canonical")
    if [[ $tool == codex ]]; then
        script_version=$version
        jq -e --arg d "sha256:$digest" 'any(.assets[]; .name == "install.sh" and .digest == $d)' "$private/github.json" >/dev/null
    else script_version=$bootstrap; fi
    age "$canonical" "$(last_modified "$private/response-headers")" "$tool-script:$script_version:$digest"
    if [[ $mode == --install ]]; then
        fetch_installer "$alias" "$canonical" "$private/$tool.sh"
        cmp "$private/$tool.canonical" "$private/$tool.sh"
    fi
done
[[ $mode == --install ]] || exit 0
bash -n "$private/claude.sh"
sh -n "$private/codex.sh"

# Supply the unchanged shell installers with the exact official responses
# inspected above. Do not let their second channel lookup race preflight.
# Requests outside this finite set fail, including optional zstd/fallback URLs.
cache_response() { printf '%s\t%s\n' "$1" "$2" >> "$private/responses"; }
acquire() {
    local url=$1 digest=$2 dest=$3 status
    status=$("${http[@]}" --max-time 600 --max-filesize 1073741824 -o "$dest" -w '%{http_code}' -- "$url")
    [[ $status == 200 && $(sha "$dest") == "$digest" ]] || fail "Invalid publisher bytes: $url"
    cache_response "$url" "$dest"
}
cache_response "$claude_base/latest" "$private/latest"
cache_response "$claude_base/$bootstrap/manifest.json" "$private/manifest-latest"
cache_response "$codex_base/channels/latest" "$private/openai.json"
acquire "$claude_base/$bootstrap/$platform/claude" "$bootstrap_sha" "$private/bootstrap"
acquire "$codex_base/releases/$version/$asset" "$package_sha" "$private/package"
acquire "$codex_base/releases/$version/codex-package_SHA256SUMS" "$checksums_sha" "$private/checksums"
mkdir "$private/bin"
cat > "$private/bin/curl" <<'CACHED_CURL'
#!/bin/bash
set -eu
url= dest=
while (($#)); do
    case $1 in
        -fsSL) ;;
        --connect-timeout|--max-time) shift ;;
        -o) shift; dest=$1 ;;
        https://*) [[ -z $url ]]; url=$1 ;;
        *) exit 2 ;;
    esac
    shift
done
while IFS=$'\t' read -r source file; do
    [[ $url == "$source" ]] || continue
    if [[ -n $dest ]]; then cp -- "$file" "$dest"; else cat -- "$file"; fi
    exit 0
done < "$CACHED_CURL"
exit 22
CACHED_CURL
chmod 755 "$private/bin/curl"
export CACHED_CURL="$private/responses" PATH="$private/bin:$PATH"
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1 bash "$private/claude.sh" stable
[[ $(sha "$HOME/.local/bin/claude") == "$stable_sha" ]] || fail 'Claude stable selection changed during installation'
unset CODEX_RELEASE
CODEX_NON_INTERACTIVE=1 sh "$private/codex.sh"
