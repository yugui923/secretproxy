#!/usr/bin/env bash
set -euo pipefail
root=/usr/local/share/yg-devcontainer
source "$root/toolchain.env"
locks=$root/image-build/locks/${1:?architecture required}
tools=$HOME/.local/share/yg-tools
bin=$HOME/.local/bin
export MISE_OFFLINE=1 UV_PYTHON_DOWNLOADS=never SFW_VERBOSE=true
node=$(mise where "node@$NODE_VERSION")
python=$(mise which python)
export PATH="$node/bin:$PATH"
mkdir -p "$tools/js"
cd "$tools/js"

# npm comes from the same reviewed graph as the other JS tools. Use the npm
# bundled in the verified Node tarball only to perform this one locked install.
jq -n --arg npm "$NPM_VERSION" --arg typescript "$TYPESCRIPT_VERSION" --arg tsx "$TSX_VERSION" \
    --arg prettier "$PRETTIER_VERSION" --arg eslint "$ESLINT_VERSION" \
    '{name:"yg-image-tools",version:"0.0.0",private:true,dependencies:{$npm,$typescript,$tsx,$prettier,$eslint}}' > package.json
cp "$locks/package-lock.json" package-lock.json
jq -e --slurpfile pkg package.json '
    .lockfileVersion == 3 and .packages[""].dependencies == $pkg[0].dependencies and
    all(.packages | to_entries[] | select(.key != "");
        (.key | startswith("node_modules/")) and (.value.link != true) and
        (if .value.inBundle == true then (.value.resolved == null) else
            (.value.resolved | test("^https://registry\\.npmjs\\.org/[^?#]+[.]tgz$")) and
            (.value.integrity | test("^sha512-[A-Za-z0-9+/]{86}==$")) end))
' package-lock.json >/dev/null

# Only exact, hashed registry wheels are accepted. No URLs, alternate indexes,
# includes, sdists, executable build backends, or environment-dependent markers.
requirements=$locks/requirements.txt
export LC_ALL=C
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[a-z0-9][a-z0-9._-]*==[A-Za-z0-9.+!-]+(\ --hash=sha256:[a-f0-9]{64})+$ ]] || {
        echo 'Invalid requirements.txt entry; see image-build/README.md' >&2; exit 1;
    }
done < "$requirements"
for spec in "ruff==$RUFF_VERSION" "black==$BLACK_VERSION" "mypy==$MYPY_VERSION" "pytest==$PYTEST_VERSION"; do
    awk -v pin="$spec" '$1 == pin { found=1 } END { exit !found }' "$requirements" || { echo "Missing pin $spec" >&2; exit 1; }
done

cache=$(mktemp -d)
trap 'rm -rf "$cache"' EXIT
sfw npm ci --ignore-scripts --include=optional --no-audit --no-fund --cache "$cache/npm"
for cmd in npm npx; do ln -sfn "$tools/js/node_modules/.bin/$cmd" "$node/bin/$cmd"; done
for cmd in tsc tsx prettier eslint; do ln -s "$tools/js/node_modules/.bin/$cmd" "$bin/$cmd"; done
[[ $(npm --version) == "$NPM_VERSION" ]]
npm config set min-release-age 7 --location=user
[[ $(npm config get min-release-age) == 7 ]]

uv --offline venv --no-project --python "$python" "$tools/python"
sfw uv pip install --no-cache --only-binary :all: --require-hashes \
    --python "$tools/python/bin/python" --requirements "$requirements"
uv --offline pip check --python "$tools/python/bin/python"
for cmd in ruff black mypy pytest; do ln -s "$tools/python/bin/$cmd" "$bin/$cmd"; done

# Ignoring lifecycle scripts must not silently produce a broken native tool.
for cmd in tsc tsx prettier eslint ruff black mypy pytest; do "$bin/$cmd" --version; done
"$bin/tsx" -e 'if (Number("42") !== 42) process.exit(1)'
