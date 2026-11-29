# Build from the generated project root, with BuildKit. See image-build/README.md.
FROM mcr.microsoft.com/devcontainers/base:resolute@sha256:e15941f70f26542ef9b0ef4bb64f88b8ecdfe8c3372e730ab6e405792805e742

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG TARGETARCH
COPY .devcontainer/toolchain.env /usr/local/share/yg-devcontainer/toolchain.env
COPY .devcontainer/image-build/ /usr/local/share/yg-devcontainer/image-build/

RUN --network=none bash /usr/local/share/yg-devcontainer/image-build/install-native.sh --check-release "$TARGETARCH"
# Floating channels need publisher metadata, not a fabricated offline release lock.
USER vscode
RUN bash /usr/local/share/yg-devcontainer/image-build/install-agents.sh --check "$TARGETARCH"
USER root

# Install OS packages only from signed Ubuntu snapshot sources.
RUN <<'APT'
case "$TARGETARCH" in amd64|arm64) ;; *) exit 1 ;; esac
test "$(dpkg --print-architecture)" = "$TARGETARCH"
. /etc/os-release
test "$VERSION_CODENAME" = resolute
list=/tmp/yg-build.list
opts=(-o "Dir::Etc::sourcelist=$list" -o Dir::Etc::sourceparts=- -o APT::Update::Error-Mode=any)
for suite in resolute resolute-updates resolute-security; do
    printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261129T200225Z/ %s main universe multiverse\n' "$suite"
done > "$list"
rm -rf /var/lib/apt/lists/*
export DEBIAN_FRONTEND=noninteractive
apt-get "${opts[@]}" update
apt-get "${opts[@]}" install -y --no-install-recommends --no-remove \
    build-essential libssl-dev libffi-dev sqlite3 mysql-client postgresql-client \
    libbz2-dev libreadline-dev libsqlite3-dev zlib1g-dev liblzma-dev \
    jq curl wget git unzip zip xz-utils make ca-certificates gnupg xdg-utils \
    git-lfs gh zsh zsh-autosuggestions zsh-syntax-highlighting tmux htop procps lsof strace \
    tree file less man-db manpages gitleaks vim-tiny nano \
    libnss3 libnspr4 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 \
    libcairo2 libcups2t64 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0t64 \
    libpango-1.0-0 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libasound2t64 libxshmfence1
# The pinned base already denies service activation. Fail closed if that changes.
policy=/usr/sbin/policy-rc.d
test -x "$policy"
cmp "$policy" <(printf '#!/bin/sh\nexit 101\n')
printf '%s\n' 'iperf3 iperf3/start_daemon boolean false' | debconf-set-selections
build=/usr/local/share/yg-devcontainer/image-build
state=$(mktemp -d)
# Ubuntu is usr-merged; these are the persistent package/runtime trees, not proc/sys/dev.
trees=(/usr /etc /opt /var /srv /home /root)
id -G vscode > "$state/groups"
bash "$build/apt-privileges.sh" snapshot "$state" "${trees[@]}"
specs=$(bash /usr/local/share/yg-devcontainer/image-build/apt-toolkit.sh specs)
mapfile -t toolkit <<< "$specs"
# Refresh the installed compiler, XML, Kerberos and timezone dependencies used by
# the baseline/toolkit; otherwise APT can retain older, satisfiable base versions.
apt-get "${opts[@]}" install -y --no-install-recommends --no-remove "${toolkit[@]}" binutils libexpat1 libkrb5-3 tzdata
bash "$build/apt-privileges.sh" restrict "$state" "${trees[@]}"
cmp "$state/groups" <(id -G vscode)
rm -r "$state"
bash "$build/apt-toolkit.sh" status
test "$(printf 'GET iperf3/start_daemon\n' | debconf-communicate iperf3)" = '0 false'
apt-get clean
rm -rf /var/lib/apt/lists/* "$list"
chsh -s /usr/bin/zsh vscode
APT

USER vscode
ENV HOME=/home/vscode \
    PATH="/home/vscode/.local/bin:/home/vscode/.local/share/mise/shims:${PATH}"

# Download as vscode, verify the complete set, and discard the temporary archives
# in this layer. Invoke the unpacked tools for the first time without a network.
RUN bash /usr/local/share/yg-devcontainer/image-build/install-native.sh --acquire "$TARGETARCH"
RUN --network=none bash /usr/local/share/yg-devcontainer/image-build/install-native.sh --configure "$TARGETARCH"
RUN bash /usr/local/share/yg-devcontainer/image-build/install-packages.sh "$TARGETARCH"

RUN bash /usr/local/share/yg-devcontainer/image-build/install-agents.sh --install "$TARGETARCH" \
    https://claude.ai/install.sh https://chatgpt.com/codex/install.sh
RUN --network=none command -v claude && claude --version && command -v codex && codex --version

RUN <<'SHELL_CONFIG'
mkdir -p "$HOME/.claude" "$HOME/.codex"
printf '%s\n' 'eval "$(mise activate bash)"' >> "$HOME/.bashrc"
printf '%s\n' 'eval "$(mise activate zsh)"' \
    'source /usr/share/zsh-autosuggestions/zsh-autosuggestions.zsh' \
    'source /usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh' >> "$HOME/.zshrc"
SHELL_CONFIG