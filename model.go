package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	adminPort = 8420
	firstPort = 24000
	lastPort  = 31999
)

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	userPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,39}$`)
	revPattern   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	hashPattern  = regexp.MustCompile(`^\$2[aby]\$1[234]\$[./A-Za-z0-9]{53}$`)
	metadataIPv6 = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254")}
	errConflict  = errors.New("Vorschau ist veraltet. Bitte erneut prüfen und bestätigen.")
)

type Gateway struct {
	Domain, Endpoint, PublicIP, PublicIPv6, Network string
	WGPort, HTTPPort, HTTPSPort                     int
	SharedCaddy                                     bool
}

func (g Gateway) prefix() netip.Prefix { return netip.MustParsePrefix(g.Network) }
func (g Gateway) ip() netip.Addr       { return g.prefix().Addr().Next() }

func (g Gateway) validate() error {
	p, err := netip.ParsePrefix(g.Network)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 29 || p != p.Masked() ||
		!p.Addr().IsPrivate() || !p.Addr().Next().IsPrivate() {
		return errors.New("Tunnelnetz muss ein ausgerichtetes privates IPv4-Netz zwischen /16 und /29 sein")
	}
	if !hostname(g.Domain) {
		return errors.New("ungültige öffentliche DNS-Domain")
	}
	if !host(g.Endpoint) {
		return errors.New("ungültiger WireGuard-Endpunkt")
	}
	if a, err := netip.ParseAddr(g.PublicIP); err != nil || !a.Is4() || !a.IsGlobalUnicast() {
		return errors.New("erwartete IPv4-Adresse für DNS fehlt oder ist ungültig")
	}
	if g.PublicIPv6 != "" {
		if a, err := netip.ParseAddr(g.PublicIPv6); err != nil || !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() {
			return errors.New("ungültige zusätzliche IPv6-Adresse für DNS")
		}
	}
	for _, port := range []int{g.WGPort, g.HTTPPort, g.HTTPSPort} {
		if !validPort(port) {
			return errors.New("ungültiger Port")
		}
	}
	if g.HTTPPort == g.HTTPSPort || g.HTTPPort == adminPort || g.HTTPSPort == adminPort {
		return errors.New("HTTP, HTTPS und Dashboard benötigen verschiedene TCP-Ports")
	}
	return nil
}

type Site struct {
	ID, Name, IP, PublicKey string
	RevokedKeyFingerprint   string `json:",omitempty"`
	Revoked                 bool
}

type RouteSpec struct {
	Site, Upstream, CA string
	Access, User       string
	Hash               string `json:",omitempty"`
}

type Revision struct {
	ID   string
	Port int
	RouteSpec
}

type Route struct {
	Label, Host               string
	Active, Pending, Disabled *Revision
}

type Cleanup struct {
	Site, Host, ID string
}

type Check struct {
	Message       string
	Revision      string
	At, SuccessAt time.Time
	OK            bool
}

type State struct {
	Version     uint64
	Gateway     Gateway
	PublicKey   string
	NextAddress uint32
	NextPort    int
	Sites       map[string]Site
	Routes      map[string]Route
	Cleanup     map[string]Cleanup
	Checks      map[string]map[string]Check
}

func newState(g Gateway, key string) State {
	return State{Version: 1, Gateway: g, PublicKey: key, NextAddress: 2, NextPort: firstPort,
		Sites: map[string]Site{}, Routes: map[string]Route{}, Cleanup: map[string]Cleanup{}, Checks: map[string]map[string]Check{}}
}

type Snapshot struct {
	State
	Handshakes     map[string]time.Time
	HandshakeError string
}

func hostname(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

func host(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" && a.IsGlobalUnicast()
	}
	return hostname(s)
}

func validPort(port int) bool { return port > 0 && port <= 65535 }

func publicKey(s string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == s &&
		s != base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func token() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func passwordHash(password []byte) (string, error) {
	if len(password) < 12 || len(password) > 72 {
		return "", errors.New("Passwort muss 12 bis 72 Bytes lang sein")
	}
	hash, err := bcrypt.GenerateFromPassword(password, 12)
	return string(hash), err
}

func checkUpstream(raw string, network netip.Prefix) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.Opaque != "" || u.RawPath != "" ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, errors.New("Upstream muss ein HTTP(S)-Origin ohne Zugangsdaten, Pfad oder Parameter sein")
	}
	h := strings.ToLower(u.Hostname())
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("ungültiger Upstream-Port")
	}
	a, parseErr := netip.ParseAddr(h)
	if parseErr != nil && h != "localhost" && !hostname(h) {
		return nil, errors.New("ungültiger Upstream-Hostname")
	}
	for _, name := range []string{"metadata", "metadata.google.internal", "metadata.azure.internal", "instance-data.ec2.internal"} {
		if h == name || strings.HasSuffix(h, "."+name) {
			return nil, errors.New("Metadatendienste sind als Upstream gesperrt")
		}
	}
	if parseErr == nil && !targetAllowed(a, network) {
		return nil, errors.New("Upstream-IP muss Loopback oder ein privates LAN-Ziel außerhalb des Tunnelnetzes sein")
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || !validPort(port) || u.Port() != strconv.Itoa(port) {
			return nil, errors.New("ungültiger Upstream-Port")
		}
	}
	if port == adminPort || port == 2019 {
		return nil, errors.New("Port ist für Verwaltung reserviert")
	}
	if port >= firstPort && port <= lastPort {
		return nil, errors.New("Port ist für Connector-Listener reserviert")
	}
	u.Host = net.JoinHostPort(h, strconv.Itoa(port))
	u.Path = ""
	return u, nil
}

func targetAllowed(a netip.Addr, network netip.Prefix) bool {
	a = a.Unmap()
	if a.Zone() != "" || (!a.IsLoopback() && !a.IsPrivate()) || network.Contains(a) {
		return false
	}
	for _, blocked := range metadataIPv6 {
		if blocked == a {
			return false
		}
	}
	return true
}

func (r Revision) digest() string {
	return revisionDigest(r.ID, r.Port, r.Upstream, r.CA)
}

func (g Gateway) connectorOptions(s Site, key string) string {
	return fmt.Sprintf("--site %s --ip %s --network %s --gateway-key %s --endpoint '%s'",
		s.ID, s.IP, g.Network, key, net.JoinHostPort(g.Endpoint, strconv.Itoa(g.WGPort)))
}

func (g Gateway) connectorInit(s Site, key string) string {
	return "sudo relay42 connector init " + g.connectorOptions(s, key)
}

func (g Gateway) connectorInstall(s Site, key string) string {
	return fmt.Sprintf(`(
  if ! command -v curl >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y curl || exit 1
  fi
  installer=$(mktemp) || exit 1
  trap 'rm -f -- "$installer"' EXIT
  curl --proto '=https' --proto-redir '=https' -fsSLo "$installer" \
    https://raw.githubusercontent.com/w3ssy/relay-42/main/deploy/bootstrap.sh &&
    sudo bash "$installer" connector \
      %s
)`, g.connectorOptions(s, key))
}

func (r Revision) connectorApply() string {
	cmd := fmt.Sprintf("sudo relay42 connector apply --revision %s --listen %d --upstream '%s'", r.ID, r.Port, r.Upstream)
	if r.CA != "" {
		cmd += " --ca " + r.CA
	}
	return cmd
}

func (c Cleanup) command() string { return "sudo relay42 connector remove --revision " + c.ID }
