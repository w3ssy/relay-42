#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
RELAY-42 auf Ubuntu Server 24.04 LTS installieren

  sudo bash relay42-bootstrap.sh gateway [--ref COMMIT] \
    --domain example.com --endpoint gateway.example.com --public-ip 203.0.113.10
  sudo bash relay42-bootstrap.sh connector [--ref COMMIT] [Connector-Optionen]

Ohne --ref wird main aus w3ssy/relay-42 verwendet.
Gateway-Optionen wie --wg-port, --network und --shared-caddy werden weitergereicht.
Beim Connector sind die Optionen aus dem Dashboard optional. Wenn du sie angibst,
initialisiert das Skript WireGuard und zeigt den öffentlichen Connector-Schlüssel an.
EOF
}

fail() {
    printf 'RELAY-42 – %s\n' "$1" >&2
    exit 1
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
    gateway|connector) role=$1; shift ;;
    *) usage >&2; exit 2 ;;
esac

ref=main
if [[ ${1:-} == --ref ]]; then
    [[ $# -ge 2 ]] || fail 'Hinter --ref fehlt der vollständige Commit-Hash.'
    ref=$2
    shift 2
    [[ $ref =~ ^[0-9a-f]{40}$ ]] || fail 'Verwende bei --ref einen vollständigen Git-Commit-Hash in Kleinbuchstaben.'
fi
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi
if [[ $role == gateway && $# == 0 ]]; then
    usage >&2
    exit 2
fi
[[ $EUID == 0 ]] || fail 'Starte die Installation mit sudo bash.'

if [[ ! -r /etc/os-release ]]; then
    fail 'Ubuntu Server 24.04 LTS wird benötigt.'
fi
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] ||
    fail 'Dieser Bootstrap-Installer unterstützt Ubuntu Server 24.04 LTS.'
[[ -d /run/systemd/system ]] || fail 'Starte den Installer auf einer VM mit laufendem systemd.'

go_version=1.27.4
arch=$(dpkg --print-architecture)
case $arch in
    amd64) go_checksum=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    arm64) go_checksum=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
    *) fail 'Unterstützte Architekturen sind amd64 und arm64.' ;;
esac

shared_caddy=false
options=()
for option in "$@"; do
    if [[ $role == gateway ]]; then
        case $option in
            --shared-caddy|-shared-caddy|--shared-caddy=true|-shared-caddy=true)
                shared_caddy=true
                continue
                ;;
            --shared-caddy=false|-shared-caddy=false)
                shared_caddy=false
                continue
                ;;
            --shared-caddy=*|-shared-caddy=*)
                fail 'Verwende --shared-caddy oder --shared-caddy=false.'
                ;;
        esac
    fi
    options+=("$option")
done
if $shared_caddy; then
    options+=(--shared-caddy)
fi

if [[ $role == gateway ]]; then
    [[ ! -e /etc/relay42/connector.json ]] || fail 'Auf dieser VM ist bereits ein Connector eingerichtet.'
    if ! $shared_caddy && { systemctl is-active --quiet caddy.service || systemctl is-active --quiet caddy-api.service; }; then
        fail 'Caddy läuft bereits. Für die gemeinsame Nutzung richte den Import ein und verwende --shared-caddy.'
    fi
    if $shared_caddy && systemctl is-active --quiet caddy-api.service; then
        fail 'Der gemeinsame Modus benötigt caddy.service mit einer Caddyfile. caddy-api.service läuft bereits.'
    fi
    if $shared_caddy && [[ ! -x /usr/bin/caddy || ! -f /etc/caddy/Caddyfile ]]; then
        fail 'Der gemeinsame Modus benötigt einen vorhandenen Caddy mit Caddyfile und RELAY-42-Import.'
    fi
else
    [[ ! -e /var/lib/relay42/gateway.json ]] || fail 'Auf dieser VM ist bereits ein Gateway eingerichtet.'
fi

# Serialize bootstrap runs before touching packages, unit masks or the binary.
exec 9>/run/relay42-bootstrap.lock
flock -n 9 || fail 'Eine RELAY-42-Installation läuft bereits.'

work=$(mktemp -d /tmp/relay42-bootstrap.XXXXXXXX)
masked_caddy=false
cleanup() {
    if $masked_caddy; then
        systemctl unmask --runtime caddy.service >&2 || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

apt_install() {
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" </dev/null
}

download() {
    curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 3 --connect-timeout 15 --output "$2" "$1"
}

caddy_candidate() {
    LC_ALL=C apt-cache policy caddy | awk '$1 == "Candidate:" { print $2; exit }'
}

add_caddy_repository() {
    local source=/etc/apt/sources.list.d/caddy-stable.list
    local keyring=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
    local fingerprint=65760C51EDEA2017CEA2CA15155B6D79CA56EA34
    local key="$work/caddy.key"
    [[ ! -e $source ]] ||
        fail 'Das vorhandene Caddy-APT-Repository liefert kein unterstütztes Paket. Prüfe die APT-Quelle.'
    apt_install gnupg
    install -d -m 0700 "$work/gnupg"
    if [[ -e $keyring ]]; then
        key=$keyring
    else
        download 'https://dl.cloudsmith.io/public/caddy/stable/gpg.155B6D79CA56EA34.key' "$key"
    fi
    local actual
    actual=$(gpg --homedir "$work/gnupg" --batch --with-colons --show-keys "$key" |
        awk -F: '$1 == "pub" { primary=1; next } primary && $1 == "fpr" { print $10; primary=0 }')
    [[ $actual == "$fingerprint" ]] || fail 'Der Fingerabdruck des Caddy-APT-Schlüssels stimmt nicht überein.'
    if [[ $key != "$keyring" ]]; then
        gpg --homedir "$work/gnupg" --batch --dearmor --output "$work/caddy.gpg" "$key"
        install -m 0644 "$work/caddy.gpg" "$keyring"
    fi
    printf 'deb [signed-by=%s] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n' "$keyring" > "$work/caddy.list"
    install -m 0644 "$work/caddy.list" "$source"
    apt-get -o APT::Update::Error-Mode=any update </dev/null
}

install_caddy() {
    local version
    if [[ -x /usr/bin/caddy ]]; then
        version=$(/usr/bin/caddy version | awk 'NR==1 { print $1 }')
        if [[ $version != v2.* ]] || ! dpkg --compare-versions "${version#v}" ge 2.8.4; then
            fail 'Aktualisiere den vorhandenen Caddy zuerst auf mindestens Version 2.8.4.'
        fi
        getent passwd caddy >/dev/null || fail 'Für den vorhandenen Caddy fehlt der Systembenutzer caddy.'
        return
    fi
    local load_state
    load_state=$(systemctl show -p LoadState --value caddy.service || true)
    [[ $load_state == not-found ]] ||
        fail 'caddy.service existiert bereits, aber /usr/bin/caddy fehlt. Prüfe die vorhandene Installation.'
    version=$(caddy_candidate)
    if [[ -z $version || $version == '(none)' ]] || ! dpkg --compare-versions "$version" ge 2.8.4; then
        add_caddy_repository
        version=$(caddy_candidate)
    fi
    [[ -n $version && $version != '(none)' ]] && dpkg --compare-versions "$version" ge 2.8.4 ||
        fail 'APT bietet für diese VM kein Caddy-Paket ab Version 2.8.4 an.'

    # Prevent a fresh package from starting its default HTTP site.
    systemctl mask --runtime caddy.service
    masked_caddy=true
    apt_install "caddy=$version"
    systemctl unmask --runtime caddy.service
    masked_caddy=false
    systemctl disable --now caddy.service
}

printf 'RELAY-42 – Systempakete installieren\n'
apt-get -o APT::Update::Error-Mode=any update </dev/null
apt_install ca-certificates curl git iproute2 nftables util-linux wireguard-tools

printf 'RELAY-42 – Quellcode von GitHub abrufen\n'
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
git -c init.templateDir= init --quiet "$work/source"
git -C "$work/source" fetch --quiet --no-tags --depth 1 https://github.com/w3ssy/relay-42.git "$ref" </dev/null
commit=$(git -C "$work/source" rev-parse FETCH_HEAD)
[[ $ref == main || $commit == "$ref" ]] || fail 'GitHub hat einen anderen Commit zurückgegeben.'
git -C "$work/source" -c core.hooksPath=/dev/null checkout --quiet --detach "$commit"
printf 'RELAY-42 – Baue Commit %s\n' "$commit"
go_archive="go$go_version.linux-$arch.tar.gz"
download "https://dl.google.com/go/$go_archive" "$work/$go_archive"
printf '%s  %s\n' "$go_checksum" "$work/$go_archive" | sha256sum --check --status ||
    fail 'Die Prüfsumme des Go-Downloads stimmt nicht überein.'
tar -xzf "$work/$go_archive" -C "$work"
(
    cd "$work/source"
    env GOENV=off GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOOS=linux GOARCH="$arch" CGO_ENABLED=0 \
        GOPATH="$work/gopath" GOCACHE="$work/gocache" GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
        GOPRIVATE= GONOSUMDB= GONOPROXY= "$work/go/bin/go" build -mod=readonly -trimpath -o "$work/relay42" .
)

if [[ $role == gateway ]]; then
    install_caddy
    bash "$work/source/deploy/install.sh" gateway "$work/relay42" "${options[@]}"
    caddy_unit=relay42-caddy.service
    if $shared_caddy; then
        caddy_unit=caddy.service
    fi
    for service in wg-quick@relay42.service "$caddy_unit" relay42-broker.service relay42-web.service; do
        systemctl is-active --quiet "$service" || fail "$service läuft nicht. Prüfe systemctl status $service."
    done
    /usr/local/bin/relay42 status
else
    bash "$work/source/deploy/install.sh" connector "$work/relay42"
    if ((${#options[@]})); then
        /usr/local/bin/relay42 connector init "${options[@]}"
        systemctl is-active --quiet wg-quick@relay42.service
    fi
fi
