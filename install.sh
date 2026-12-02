#!/bin/sh
set -eu

REPO="izenberk/arlog"
BIN_NAME="arlog"
INSTALL_DIR="${ARLOG_INSTALL_DIR:-${HOME}/.local/bin}"
REQUESTED_VERSION="${ARLOG_VERSION:-}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64) printf '%s' "x86_64-unknown-linux-musl" ;;
                aarch64|arm64) printf '%s' "aarch64-unknown-linux-musl" ;;
                *) err "unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64|aarch64) printf '%s' "aarch64-apple-darwin" ;;
                x86_64) printf '%s' "x86_64-apple-darwin" ;;
                *) err "unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            err "unsupported operating system: $os (build from source with: cargo install --git https://github.com/${REPO})"
            ;;
    esac
}

verify_sha256() {
    archive_path="$1"
    expected_hash="$2"

    if command -v sha256sum >/dev/null 2>&1; then
        actual_hash="$(sha256sum "$archive_path" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual_hash="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
    else
        err "neither sha256sum nor shasum found; cannot verify download integrity"
    fi

    if [ "$actual_hash" != "$expected_hash" ]; then
        err "SHA-256 checksum mismatch for ${archive_path} (expected ${expected_hash}, got ${actual_hash})"
    fi
}

main() {
    need_cmd curl
    need_cmd tar
    need_cmd awk
    need_cmd mktemp

    target="$(detect_target)"
    archive="${BIN_NAME}-${target}.tar.gz"

    if [ -n "$REQUESTED_VERSION" ]; then
        base_url="https://github.com/${REPO}/releases/download/${REQUESTED_VERSION}"
        version_label="$REQUESTED_VERSION"
    else
        base_url="https://github.com/${REPO}/releases/latest/download"
        version_label="latest"
    fi

    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT INT TERM

    say "Downloading ${BIN_NAME} (${version_label}) for ${target}..."
    curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}" \
        || err "failed to download ${base_url}/${archive}"
    curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt" \
        || err "failed to download ${base_url}/SHA256SUMS.txt"

    expected_hash="$(awk -v file="$archive" '{ f = $2; sub(/^\*/, "", f); if (f == file) print $1 }' "${tmpdir}/SHA256SUMS.txt")"
    if [ -z "$expected_hash" ]; then
        err "no checksum entry found for ${archive} in SHA256SUMS.txt"
    fi

    verify_sha256 "${tmpdir}/${archive}" "$expected_hash"
    say "Verified SHA-256 checksum."

    tar -xzf "${tmpdir}/${archive}" -C "$tmpdir" "$BIN_NAME"
    mkdir -p "$INSTALL_DIR"

    tmp_bin="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
    cp "${tmpdir}/${BIN_NAME}" "$tmp_bin"
    chmod 755 "$tmp_bin"
    mv -f "$tmp_bin" "${INSTALL_DIR}/${BIN_NAME}"

    say "Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"
    if "${INSTALL_DIR}/${BIN_NAME}" --version >/dev/null 2>&1; then
        say "Version: $("${INSTALL_DIR}/${BIN_NAME}" --version)"
    fi

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "Add ${INSTALL_DIR} to your PATH to run '${BIN_NAME}' directly:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

main "$@"
