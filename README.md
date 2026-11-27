# RELAY-42

RELAY-42 veröffentlicht ausgewählte HTTP(S)-Dienste hinter NAT über eigene Subdomains. Ein öffentlich erreichbares Gateway terminiert HTTPS mit Caddy. Jeder Standort baut einen eigenen WireGuard-Tunnel auf und betreibt für jede freigegebene Routenversion einen lokalen Reverse Proxy. Dashboard und CLI verwalten denselben Zustand über einen Unix-Socket. Zertifikate für öffentliches HTTPS kommen von einer ACME-CA. Tunnel und Verwaltung laufen auf den eigenen Hosts.

## Zwei Ubuntu-VMs vorbereiten

| Host | Aufgabe | Eingehender Verkehr |
|---|---|---|
| Gateway | Caddy, WireGuard, Dashboard und Verwaltungsdienst | TCP 80 und 443 aus dem Internet, UDP 51820 für WireGuard, SSH aus dem eigenen Admin-Netz |
| Outpost 01 | WireGuard und lokale Reverse Proxys | SSH aus dem eigenen Admin-Netz. WireGuard baut die Verbindung ausgehend auf. |

Beide VMs verwenden Ubuntu Server 24.04 LTS. Das Tunnelnetz ist standardmäßig `10.42.42.0/24`. Wähle ein Netz, das sich mit keiner Route auf den beiden VMs überschneidet. Ein Connector pro VM genügt. Standorte können identische LAN-Subnetze verwenden, da diese Netze auf dem Gateway nicht geroutet werden.

Ersetze in den Beispielen `example.com`, `gateway.example.com` und `203.0.113.10` durch die eigene DNS-Zone, den Gateway-Namen und seine öffentliche IPv4-Adresse. Lege einen A-Record für `gateway.example.com` und `demo.example.com` auf diese Adresse an. Falls du IPv6 veröffentlichst, setze passende AAAA-Records und gib bei der Gateway-Installation `--public-ipv6` an. Entferne veraltete A- und AAAA-Einträge. Falls die Zone CAA verwendet, muss sie die gewählte ACME-CA zulassen.

Leite die drei öffentlichen Ports bei Bedarf von der Cloud- oder Router-Firewall auf das Gateway weiter. Gib per `--http-port`, `--https-port`, `--wg-port` und `--network` abweichende Werte an. Die öffentliche ACME-Validierung benötigt weiterhin einen von außen erreichbaren Standard-Challenge-Port. Das Beispiel mit direkter ACME-Ausstellung und der Port in der öffentlichen URL verwenden 80/443. Für lokale abweichende Listener-Ports plane die öffentliche Portabbildung und Caddy-Integration entsprechend.

## Installationsassistent

### Direkt von GitHub installieren

Auf einem frischen Ubuntu Server 24.04 LTS mit amd64 oder arm64 lädt der Bootstrap-Installer die Systempakete und den Quellcode, baut RELAY-42 mit einer temporären Go-Toolchain und richtet WireGuard, Caddy, Dashboard und systemd ein. Er fragt das Admin-Passwort verdeckt ab. Ersetze die Beispielwerte durch deine Domain, deinen WireGuard-Endpunkt und die öffentliche IPv4-Adresse. DNS und Freigaben beim vServer-Anbieter richtest du vor der Veröffentlichung einer Route ein.

```bash
curl -fsSLo relay42-bootstrap.sh https://raw.githubusercontent.com/w3ssy/relay-42/main/deploy/bootstrap.sh &&
  sudo bash relay42-bootstrap.sh gateway \
    --domain example.com --endpoint gateway.example.com --public-ip 203.0.113.10
```

Für einen vorhandenen Caddy ab 2.8.4 verwende nach der [Einrichtung des Imports](#gateway-installieren) zusätzlich `--shared-caddy`. Der Bootstrap lädt standardmäßig `main`. Für eine feste Version ersetze `main` in der Download-URL durch den vollständigen Commit-Hash und gib denselben Hash direkt nach der Rolle mit `--ref COMMIT` an.

Für ein Update lade den Bootstrap erneut herunter und führe ihn mit denselben Gateway-Optionen aus. Er startet die Gateway-Dienste mit der aktualisierten CLI und dem aktualisierten Dashboard.

### Connector über das Dashboard installieren

1. [Öffne das Dashboard des vServers](#dashboard-öffnen). Lege unter **Standorte** den Standort **Outpost 01** mit der Kennung `outpost-01` an und bestätige die Vorschau.
2. Kopiere unter **Connector installieren** den gesamten Befehl und führe ihn im Terminal der Connector-VM aus. Das Dashboard setzt Kennung, Tunnel-IP, Tunnelnetz, öffentlichen Gateway-Schlüssel und Endpunkt ein. Der Connector lädt den Bootstrap direkt von GitHub, installiert RELAY-42 und startet WireGuard.
3. Übernimm den ausgegebenen **öffentlichen Connector-Schlüssel** im Dashboard, bestätige die Vorschau und klicke auf **Handshake prüfen**. Falls der erste Verbindungsversuch vor der Registrierung stattfand, warte auf den nächsten Versuch. Der Keepalive-Wert beträgt 25 Sekunden. Mit `sudo relay42 connector public-key` kannst du den öffentlichen Schlüssel erneut abrufen.

## Manuell

### CLI bauen

Installiere auf beiden VMs die Pakete und baue die CLI im Repository. Go 1.24 oder neuer wird benötigt. Verwende auf dem Gateway Caddy ab 2.8.4 aus dem offiziellen Paket-Repository, falls die Ubuntu-Version älter ist. [Go-Installation](https://go.dev/doc/install) · [Caddy-Installation für Ubuntu](https://caddyserver.com/docs/install#debian-ubuntu-raspbian-packages)

```bash
sudo apt update
sudo apt install wireguard-tools nftables iproute2 curl python3
go test ./...
go build -trimpath -o relay42 .
```

Alternativ kannst du ein Linux-Binary auf deinem Rechner bauen und zusammen mit `deploy/` und `examples/` auf beide VMs kopieren. Setze dafür `GOOS=linux`, `CGO_ENABLED=0` und `GOARCH` passend zu den VMs.

### Gateway installieren

Prüfe vorhandene Listener, Tunnel und Firewall-Regeln. Das Installationsprogramm verweigert Kollisionen mit dem Tunnelnetz, dem Interface `relay42` und den benötigten Ports. Bei bestehenden Firewall-Regeln muss deren Eingangsfilter TCP 80/443 und UDP 51820 auf dem Gateway sowie die vorgesehenen Listener-Verbindungen auf dem Connector zulassen. RELAY-42 verwaltet eine eigene nftables-Tabelle. Bestehende Filterketten können zusätzlich blockieren.

```bash
sudo ss -lntup
sudo wg show interfaces
sudo nft list ruleset
sudo systemctl status caddy --no-pager
```

Auf einem neuen Gateway kann das Caddy-Paket seinen Begrüßungsdienst auf Port 80 starten. Wenn du dort keine vorhandenen Sites betreibst, stoppe diesen Paketdienst vor der eigenständigen Installation von RELAY-42.

```bash
sudo systemctl disable --now caddy.service
sudo bash deploy/install.sh gateway ./relay42 \
  --domain example.com --endpoint gateway.example.com --public-ip 203.0.113.10
```

Für einen bestehenden Caddy ergänze im vorhandenen Top-Level-Globalblock `admin unix//run/caddy/relay42-admin.sock` und füge auf Top-Level eine eigene Importzeile hinzu. Behalte die Standardredaktion der Anmeldeheader bei und deaktiviere das Tracing einzelner Handler. Führe die Installation danach im Modus `--shared-caddy` aus. Der Installer richtet das Socket-Verzeichnis mit Modus `0700` ein und startet den Caddy-Dienst mit seiner bestehenden Hauptdatei neu. Plane diesen einmaligen Neustart und aktualisiere eigene Reload-Automation auf den Unix-Socket. Eine komplette Beispielfassung liegt unter [examples/Caddyfile.shared](examples/Caddyfile.shared).

```caddyfile
import /etc/caddy/relay42/routes.caddy
```

```bash
sudo bash deploy/install.sh gateway ./relay42 --shared-caddy \
  --domain example.com --endpoint gateway.example.com --public-ip 203.0.113.10
```

### Connector installieren

```bash
sudo bash deploy/install.sh connector ./relay42
```

Lege den Standort im Dashboard an und öffne **Manuell einrichten, falls die CLI bereits installiert ist**. Führe den dort angezeigten Init-Befehl auf der Connector-VM aus. Am Gateway zeigt `sudo relay42 site list` denselben Befehl an. Beim Standardnetz und dem ersten Standort hat er diese Form. Setze `GATEWAY_PUBLIC_KEY` auf den angezeigten öffentlichen Schlüssel.

```bash
sudo relay42 connector init --site outpost-01 --ip 10.42.42.2 \
  --network 10.42.42.0/24 --gateway-key "$GATEWAY_PUBLIC_KEY" \
  --endpoint gateway.example.com:51820
```

Registriere danach den öffentlichen Connector-Schlüssel wie im [Installationsassistenten](#connector-über-das-dashboard-installieren) beschrieben.

## Dashboard öffnen

Führe auf deinem Rechner diesen Befehl aus und halte die SSH-Verbindung offen.

```bash
ssh -N -L 127.0.0.1:8420:127.0.0.1:8420 ubuntu@gateway.example.com
```

Öffne [http://127.0.0.1:8420/](http://127.0.0.1:8420/) und melde dich als `admin` an. Das bei der Installation vergebene Passwort muss mindestens 12 und höchstens 72 Bytes lang sein. Die Standardsitzung endet nach acht Stunden oder beim Neustart des Dashboard-Dienstes. Nach fünf Fehlversuchen blockiert der Dienst weitere Anmeldungen bis zum Ende des 15-Minuten-Fensters.

Wenn du die CLI ohne `sudo` betreiben möchtest, erteile nur vertrauenswürdigen Administratoren Zugriff auf den Broker und melde dich anschließend neu an. Mitglieder der Gruppe `relay42-admin` erhalten dieselben Verwaltungsrechte wie das Dashboard.

```bash
sudo usermod -aG relay42-admin "$USER"
```

## Demo auf Outpost 01 veröffentlichen

Beginne nach dem ersten WireGuard-Handshake.

1. Starte auf dem Connector den Echodienst. Wenn du mit dem Installationsassistenten gearbeitet hast, lade [examples/echo.py](examples/echo.py) aus GitHub herunter. Die manuelle Installation kann die Datei aus dem Repository verwenden.

   ```bash
   curl -fsSLo echo.py https://raw.githubusercontent.com/w3ssy/relay-42/main/examples/echo.py &&
     python3 echo.py
   ```

2. Öffne im Dashboard **Routen**, trage Subdomain `demo`, Standort **Outpost 01**, Upstream `http://127.0.0.1:8080` und Basic-Auth-Benutzer `demo` ein. Wähle ein eigenes Passwort. Übernimm die geschützte Route über **Route prüfen** und **Änderung bestätigen**.
3. Führe auf dem Connector den unter **Einrichtung ausstehend** angezeigten Befehl aus. Die Revisionskennung wird für jede Änderung neu erzeugt. Beim ersten Listener lautet der Befehl wie folgt, wobei `REVISION` den angezeigten Wert enthält.

   ```bash
   sudo relay42 connector apply --revision "$REVISION" --listen 24000 --upstream 'http://127.0.0.1:8080'
   ```

4. Öffne **Aktivierung prüfen** und bestätige. RELAY-42 prüft über den Tunnel die Revisionskennung und den Upstream. Caddy veröffentlicht die Route nach erfolgreicher Prüfung. Die DNS-Diagnose zeigt separat, ob A- und AAAA-Antworten zu den konfigurierten Gateway-Adressen passen.

   ```bash
   sudo relay42 route list
   sudo relay42 doctor --subdomain demo
   curl -i https://demo.example.com/
   curl --fail-with-body --user demo https://demo.example.com/
   ```

   Der erste Aufruf liefert nach der Zertifikatsausstellung HTTP 401. Der zweite fragt das Passwort verdeckt ab und zeigt die Echo-Antwort.
5. Deaktiviere die Route am Gateway zum Abgleich der beiden Oberflächen mit `sudo relay42 route disable --subdomain demo`. Gib nach der Vorschau `ja` ein. Der Gateway-Eintrag verschwindet zuerst. Führe auf Outpost 01 den ausgegebenen Befehl `sudo relay42 connector remove --revision "$REVISION"` aus. Bestätige die abgeschlossene Bereinigung im Dashboard oder am Gateway mit `sudo relay42 cleanup ack --revision "$REVISION"`. Für einen erneuten Start verwende `sudo relay42 route enable --subdomain demo` und den neuen Einrichtungsschritt. `route remove` entfernt auch die gespeicherte Route.

## HTTPS-Upstreams

Verwende einen HTTP(S)-Origin mit optionalem Port, beispielsweise `https://echo.office.example.com:8443`. Der Standort muss den Namen auflösen können. Alle DNS-Antworten müssen auf erlaubte Adressen zeigen. Bei internen Zertifikaten lege das CA-Zertifikat auf dem Connector ab und trage im Dashboard die CA-Kennung `outpost-ca` ein oder verwende `--ca outpost-ca` in der CLI.

```bash
sudo install -o root -g relay42 -m 0640 outpost-ca.pem /etc/relay42/ca/outpost-ca.pem
```

Der Connector prüft Zertifikatskette und Hostname. Der CA-Eintrag ersetzt für diese Route die Systemvertrauensanker. Die Erreichbarkeitsprüfung sendet `HEAD /` und folgt keinen Weiterleitungen. Eine HTTP-Antwort zwischen 200 und 499 gilt als erreichbarer Dienst. Zwischen Connector und einem separaten LAN-Host bleibt HTTP unverschlüsselt.

## Betrieb und Vertrauensgrenzen

Bei einer eigenen persistenten nftables-Konfiguration binde die vom Dienst erzeugte Datei `/etc/relay42/network.nft` am Ende des eigenen Rulesets ein. Prüfe den Reload mit `sudo nft -c -f /etc/nftables.conf` und erhalte die Tunnelfilter auch bei einem Wechsel des Firewall-Werkzeugs.

- **Internet → Gateway.** Nur konfigurierte, aktivierte Hostnamen werden weitergeleitet. Geschützte Routen prüfen HTTP Basic Auth vor dem Proxying und jedem WebSocket-Upgrade. Caddy leitet HTTP auf HTTPS um. Im Shared-Modus verarbeitet der bestehende Caddy außerdem seine eigenen Site-Blöcke. Die RELAY-42-Subdomains müssen exklusiv für den Import reserviert sein.
- **Gateway → Connector.** WireGuard beschränkt jeden Peer auf seine eigene `/32`-Tunnel-IP. Die Gateway-Firewall verwirft Transitpakete und neue eingehende Tunnel-Verbindungen. Connector-Listener sind an die WireGuard-IP und das Interface gebunden und nehmen ausschließlich Anfragen der Gateway-Tunnel-IP auf freigegebenen Ports an. RELAY-42 verändert keine globalen Forwarding-Einstellungen. Der Gateway-Host darf die explizit eingerichteten Listener direkt erreichen.
- **Connector → Upstream.** Der Dialer verbindet sich ausschließlich mit der validierten Origin und prüft jede aufgelöste Adresse. Erlaubt sind privates LAN und Loopback außerhalb des Tunnelnetzes. Link-Local, Metadatenendpunkte und Verwaltungs- und Listener-Ports sind gesperrt. Der Proxy lässt Standard-HTTP-, CORS- und WebSocket-Header durch, entfernt Autorisierungs- und Client-Identitätsheader und setzt `X-Forwarded-For`, `X-Forwarded-Host` und `X-Forwarded-Proto` selbst. Dienste, die eigene Request-Header benötigen, brauchen eine entsprechende Erweiterung der Headerliste.
- **Verwaltung.** Browser-Verkehr geht per SSH auf Loopback. Das Dashboard läuft unprivilegiert mit CSRF-Schutz und einem passwortgehashten lokalen Konto. Die Caddy-Admin-API ist über einen Unix-Socket im privaten Caddy-Laufzeitverzeichnis erreichbar. Diagnose und Audit werden über die lokale Verwaltung ausgegeben. RELAY-42 veröffentlicht keinen Metrik-Endpunkt.
- **Kompromittiertes Gateway.** Wer das Gateway kontrolliert, kann TLS-Verkehr und Basic-Auth-Zugangsdaten abfangen, WireGuard-Identitäten und Routen ändern und die vorhandenen Listener direkt ansprechen. Behandle betroffene Zugangsdaten, TLS-Schlüssel und Gateway-Schlüssel als kompromittiert. Ein kompromittierter Connector hat die Rechte seiner VM und ihres LANs. Widerrufe seinen Peer sofort.

Der verbindliche Gateway-Zustand liegt in `/var/lib/relay42/gateway.json`. Der Broker serialisiert Änderungen, prüft den Caddy-Kandidaten und ersetzt generierte Dateien atomar. Bei Apply-Fehlern stellt er den vorherigen laufenden und persistenten Stand wieder her. Nach einem Prozess- oder Hostabbruch werden die generierten Dateien aus dem gespeicherten Zustand rekonstruiert. Audit-Einträge stehen root-lesbar in `/var/lib/relay42/audit.jsonl` und enthalten Zeitpunkt, Aktion, Ziel und Ergebnis. Die routenspezifischen Listener-Ports werden pro Revision vergeben und während der Lebensdauer des Gateway-Zustands nicht wiederverwendet. Das MVP reserviert dafür 8.000 Ports. Ändere generierte Dateien nicht von Hand.

## Widerruf, Rotation und Deinstallation

- **Connector widerrufen.** Öffne **Standorte → Widerruf prüfen** oder nutze `sudo relay42 site revoke --id outpost-01`. Kontrolliere die betroffenen Routen und bestätige. Der Gateway-Broker entfernt deren Freigabe und den WireGuard-Peer aus dem laufenden Interface und der Startdatei. Entferne die lokalen Listener, sobald du dem Connector wieder vertraust oder ihn ersetzt.
- **Connector-Schlüssel rotieren.** Widerrufe den alten Standort. Installiere den Connector auf einer bereinigten VM oder deinstalliere den alten Connector zuerst vollständig. Lege einen neuen Standort an, zum Beispiel `outpost-01-v2`, und registriere dessen frisch erzeugten Schlüssel. Bearbeite die betroffenen Routen, wähle den neuen Standort und aktiviere jede Route nach der Listener-Prüfung.
- **Gateway-Schlüssel rotieren.** Bei einem Vorfall sperre den öffentlichen Zugang zum alten Gateway und widerrufe kompromittierte TLS-Zertifikate bei deren Aussteller. Richte ein sauberes Gateway neu ein. Registriere die Connectoren mit dem neuen öffentlichen Gateway-Schlüssel und neu erzeugten Connector-Schlüsseln. Lege die Routen mit neuen Zugangsdaten an, prüfe sie und schalte DNS auf das neue Gateway um. Eine Rotation des Gateway-Schlüssels erfordert einen erneuten Vertrauensaufbau für alle Standorte. Für einen Wechsel des Dashboard-Passworts auf einem vertrauenswürdigen Gateway verwende `sudo relay42 gateway password` und starte `relay42-web.service` neu.
- **Connector deinstallieren.** Widerrufe den Standort am Gateway. Führe für die betroffenen Revisionen `sudo relay42 connector remove --revision "$REVISION"` aus. Deaktiviere dann WireGuard und stoppe den Vorbereitungsdienst.
- **Gateway deinstallieren.** Führe die Gateway-Befehle unten aus und stoppe im Standalone-Modus den eigenen Caddy-Dienst. Im Shared-Modus entferne den RELAY-42-Import und das Drop-in `/etc/systemd/system/caddy.service.d/relay42.conf`. Richte die gewünschte lokale Admin-API für das bestehende Caddyfile ein, validiere es und starte `caddy.service` nach `systemctl daemon-reload` neu.

```bash
# Nur Gateway
sudo systemctl disable --now relay42-web.service relay42-broker.service relay42-broker.socket
sudo systemctl disable --now relay42-caddy.service  # Standalone

# Auf jedem bereinigten RELAY-42-Host
sudo systemctl disable --now wg-quick@relay42.service
sudo systemctl stop relay42-network.service
sudo nft delete table inet relay42
```

Entferne danach etwaige Firewall-Includes und die von `deploy/install.sh` installierten Units und Drop-ins. Sichere benötigte Auditdaten vor dem Löschen. Entferne `/usr/local/bin/relay42`, `/etc/wireguard/relay42.conf`, `/etc/relay42/`, `/var/lib/relay42/` und am Gateway `/etc/caddy/relay42/`. Diese Verzeichnisse enthalten unter anderem private Tunnel-Schlüssel und Passworthashes. Führe `sudo systemctl daemon-reload` aus.

## Prüfung im Labor

```bash
go test ./...
RELAY42_TEST_CADDY="$(command -v caddy)" go test -v ./...
```

Die Go-Tests prüfen den Dashboard- und CLI-Ablauf, Sitzungen, CSRF, Fehlversuche, Vorschau-Konflikte, gestörte Updates, Upstream-Sperren und TLS-Validierung. Mit Caddy prüfen sie zusätzlich die echte HTTPS-Authentisierung, WebSocket-Upgrades, die öffentliche Route, unbekannte Hosts und manipulierte Header. Die Caddy-Tests verwenden freie lokale Ports und eine temporäre CA.

Prüfe im Ubuntu-Labor zusätzlich die echte Netz- und systemd-Integration. Verwende dafür die beiden VMs aus der Anleitung sowie eine zweite Connector-VM für die Standortisolation. Für reine Labornamen kannst du in die eigenständige Caddy-Konfiguration `local_certs` und `skip_install_trust` als globale Optionen eintragen und für Clienttests das Labor-CA-Zertifikat aus Caddys Datenverzeichnis als Vertrauensanker angeben.

```bash
# Gateway. Dashboard nur auf Loopback, Broker und Caddy-API nur als Unix-Sockets.
sudo ss -lntup
sudo ss -lxnp | grep -E 'relay42-control|relay42-admin'
sudo wg show relay42 latest-handshakes
sudo nft list table inet relay42

# Externer Rechner. Beide Aufrufe müssen fehlschlagen.
curl --connect-timeout 3 http://gateway.example.com:8420/
curl --connect-timeout 3 http://gateway.example.com:2019/config/

# Outpost 01. Auch im Tunnel sind beide Verwaltungsendpunkte gesperrt.
curl --connect-timeout 3 http://10.42.42.1:8420/
curl --connect-timeout 3 http://10.42.42.1:2019/config/
# Standort 2 mit Standard-IP .3 und Listener-Port 24001. Muss fehlschlagen.
curl --interface relay42 --connect-timeout 3 http://10.42.42.3:24001/

# Outpost 01. Danach am Gateway erneut Handshake und Route prüfen.
sudo systemctl restart wg-quick@relay42.service
# Gateway. Nach Bestätigung muss der Schlüssel auch nach dem Neustart fehlen.
sudo relay42 site revoke --id outpost-01
sudo systemctl reboot
# Nach erneuter SSH-Anmeldung
sudo wg show relay42 peers
sudo relay42 route list
```

Prüfe für einen unterbrochenen Routenwechsel, dass die alte Route weiter antwortet, wenn du nach dem Vorbereiten der neuen Version die Shell schließt oder deren Upstream stoppst. Wiederhole die Connector-Einrichtung und die Aktivierung, sobald der Upstream bereit ist. Prüfe danach die Hooks und Logs mit `sudo journalctl -u relay42-broker -u relay42-web -u relay42-caddy --no-pager`, den fünf Prüfschritten von `sudo relay42 doctor --subdomain demo` und den Metadaten in der Auditdatei.
