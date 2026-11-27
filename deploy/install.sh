#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID != 0 || $# -lt 2 ]]; then
    echo "Aufruf: sudo bash deploy/install.sh gateway|connector /pfad/relay42 [Gateway-Optionen]" >&2
    exit 2
fi
role=$1
binary=$2
shift 2
base=$(cd -- "$(dirname -- "$0")" && pwd)
units=$base/systemd
if [[ $role != gateway && $role != connector ]]; then
    echo "Rolle muss gateway oder connector sein." >&2
    exit 2
fi
if [[ $role == connector && $# != 0 ]]; then
    echo "Connector-Daten werden später mit relay42 connector init übernommen." >&2
    exit 2
fi
for executable in /usr/bin/wg /usr/bin/ss /usr/sbin/ip /usr/sbin/nft; do
    if [[ ! -x $executable ]]; then
        echo "Abhängigkeit fehlt: $executable. Installiere wireguard-tools, iproute2 und nftables." >&2
        exit 1
    fi
done
if [[ $role == gateway ]]; then
    if [[ ! -x /usr/bin/setpriv ]]; then
        echo "Abhängigkeit fehlt: /usr/bin/setpriv aus util-linux." >&2
        exit 1
    fi
    version=$(/usr/bin/caddy version | cut -d ' ' -f 1)
    if [[ $version != v2.* ]] || ! dpkg --compare-versions "${version#v}" ge 2.8.4; then
        echo "Caddy ab Version 2.8.4 und der Systembenutzer caddy werden benötigt." >&2
        exit 1
    fi
    getent passwd caddy >/dev/null
    [[ ! -f /etc/relay42/connector.json ]]
else
    [[ ! -f /var/lib/relay42/gateway.json ]]
fi
getent group relay42 >/dev/null || groupadd --system relay42
getent passwd relay42 >/dev/null || useradd --system --gid relay42 --home-dir /nonexistent --shell /usr/sbin/nologin relay42
install -d -m 2750 -o root -g relay42 /etc/relay42 /etc/relay42/listeners /etc/relay42/ca
install -d -m 0700 -o root -g root /var/lib/relay42
[[ -d /etc/wireguard ]] || install -d -m 0700 -o root -g root /etc/wireguard
install -m 0755 -o root -g root -- "$binary" /usr/local/bin/relay42
mkdir -p /etc/systemd/system/wg-quick@relay42.service.d
install -m 0644 "$units/wg-quick-relay42.conf" /etc/systemd/system/wg-quick@relay42.service.d/relay42.conf
install -m 0644 "$units/relay42-network.service" /etc/systemd/system/

if [[ $role == connector ]]; then
    install -m 0644 "$units/relay42-listener@.service" /etc/systemd/system/
    systemctl daemon-reload
    echo "Connector installiert. Führe jetzt den Registrierungsbefehl aus dem Gateway aus."
    exit
fi

getent group relay42-admin >/dev/null || groupadd --system relay42-admin
install -d -m 2750 -o root -g caddy /etc/caddy/relay42
[[ -d /var/lib/caddy ]] || install -d -m 0750 -o caddy -g caddy /var/lib/caddy
relay42 gateway init "$@"
shared=false
for option in "$@"; do
    case $option in
        --shared-caddy|--shared-caddy=true|-shared-caddy|-shared-caddy=true) shared=true ;;
    esac
done
if $shared; then
    mkdir -p /etc/systemd/system/caddy.service.d
    install -m 0644 "$units/caddy-relay42.conf" /etc/systemd/system/caddy.service.d/relay42.conf
    caddy_unit=caddy.service
else
    install -m 0644 "$units/relay42-caddy.service" /etc/systemd/system/
    caddy_unit=relay42-caddy.service
fi
install -m 0644 "$units/relay42-broker.service" "$units/relay42-broker.socket" "$units/relay42-web.service" /etc/systemd/system/
mkdir -p /etc/systemd/system/relay42-broker.service.d
printf '[Unit]\nWants=%s\n' "$caddy_unit" > /etc/systemd/system/relay42-broker.service.d/caddy.conf
systemctl daemon-reload
systemctl enable --now wg-quick@relay42.service
systemctl enable "$caddy_unit"
systemctl restart "$caddy_unit"
systemctl enable --now relay42-broker.socket
systemctl enable relay42-broker.service relay42-web.service
systemctl restart relay42-broker.service relay42-web.service
echo "Gateway installiert. Dashboard über den SSH-Tunnel auf http://127.0.0.1:8420/ öffnen."
