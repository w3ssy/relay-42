package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	configDir      = "/etc/relay42"
	dataDir        = "/var/lib/relay42"
	statePath      = dataDir + "/gateway.json"
	keyPath        = dataDir + "/wireguard.key"
	connectorPath  = configDir + "/connector.json"
	listenersDir   = configDir + "/listeners"
	caDir          = configDir + "/ca"
	firewallPath   = configDir + "/network.nft"
	wireguardPath  = "/etc/wireguard/relay42.conf"
	fragmentPath   = "/etc/caddy/relay42/routes.caddy"
	standalonePath = "/etc/caddy/relay42/Caddyfile"
	sharedPath     = "/etc/caddy/Caddyfile"
	defaultSocket  = "/run/relay42-control.sock"
	adminHashPath  = configDir + "/admin.hash"
)

func syncDirectory(dir *os.File) error { return dir.Sync() }

func linuxLock() (func(), error) {
	lock, err := os.OpenFile("/run/relay42-host.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { lock.Close() }, nil
}

func command(ctx context.Context, stdin []byte, program string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func hostCommand(stdin []byte, msg, program string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := command(ctx, stdin, program, args...); err != nil {
		return errors.New(msg)
	}
	return nil
}

func rootOnly() error {
	if os.Geteuid() != 0 {
		return errors.New("dieser Befehl erfordert root (sudo)")
	}
	return nil
}

func localKey(create bool) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) && create {
		b, err = command(ctx, nil, "/usr/bin/wg", "genkey")
		if err == nil {
			err = atomicWrite(keyPath, b, 0600)
		}
	}
	if err != nil || !publicKey(strings.TrimSpace(string(b))) {
		return "", "", errors.New("lokaler WireGuard-Schlüssel fehlt oder ist ungültig")
	}
	out, err := command(ctx, b, "/usr/bin/wg", "pubkey")
	pub := strings.TrimSpace(string(out))
	if err != nil || !publicKey(pub) {
		return "", "", errors.New("öffentlicher WireGuard-Schlüssel konnte nicht berechnet werden")
	}
	return strings.TrimSpace(string(b)), pub, nil
}

type linuxRuntime struct{}

func caddyPath(g Gateway) string {
	if g.SharedCaddy {
		return sharedPath
	}
	return standalonePath
}

var importLine = regexp.MustCompile(`(?m)^[\t ]*import[\t ]+/etc/caddy/relay42/routes\.caddy[\t ]*(?:#[^\r\n]*)?\r?$`)
var caddyLine = regexp.MustCompile(`:(\d+)(?::\d+)?(?:[: \r\n]|$)`)

func caddyError(data []byte, phase string) error {
	if m := caddyLine.FindSubmatch(data); m != nil {
		return fmt.Errorf("Caddy %s fehlgeschlagen, Zeile %s; Caddyfile und Import prüfen", phase, m[1])
	}
	return fmt.Errorf("Caddy %s fehlgeschlagen; Caddyfile, Rechte und systemd-Dienst prüfen", phase)
}

func caddyTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".relay42-caddy-*")
	if err != nil {
		return "", err
	}
	defer f.Close()
	group, err := user.LookupGroup("caddy")
	if err == nil {
		id, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil {
			err = parseErr
		} else {
			err = f.Chown(0, id)
		}
	}
	if err == nil {
		err = f.Chmod(0640)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func caddyAsUser(ctx context.Context, isolateStorage bool, args ...string) ([]byte, error) {
	account, err := user.Lookup("caddy")
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid == 0 {
		return nil, errors.New("ungültiger Systembenutzer caddy")
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	prefix := []string{"--reuid=" + account.Uid, "--regid=" + account.Gid, "--clear-groups", "/usr/bin/caddy"}
	cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", append(prefix, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+account.HomeDir)
	if isolateStorage {
		dir, err := os.MkdirTemp("", "relay42-caddy-data-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		if err := os.Chown(dir, int(uid), int(gid)); err != nil {
			return nil, err
		}
		cmd.Env = append(cmd.Env, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return stderr.Bytes(), err
	}
	return out, nil
}

func evaluateCaddy(ctx context.Context, state State) ([]byte, error) {
	mainPath := caddyPath(state.Gateway)
	mainFile, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, errors.New("Caddyfile fehlt oder ist nicht lesbar")
	}
	if len(importLine.FindAllIndex(mainFile, -1)) != 1 {
		return nil, errors.New("Caddyfile benötigt genau einen expliziten Top-Level-Import für RELAY-42")
	}
	routes, err := caddyTemp(filepath.Dir(fragmentPath), caddyRoutes(state))
	if err != nil {
		return nil, errors.New("temporärer Caddy-Ausschnitt konnte nicht geschrieben werden")
	}
	defer os.Remove(routes)
	mainFile = importLine.ReplaceAllLiteral(mainFile, []byte("import "+routes))
	candidate, err := caddyTemp(filepath.Dir(mainPath), mainFile)
	if err != nil {
		return nil, errors.New("temporäre Caddy-Konfiguration konnte nicht geschrieben werden")
	}
	defer os.Remove(candidate)
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := caddyAsUser(ctx, false, "adapt", "--adapter", "caddyfile", "--config", candidate)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("Zeitlimit bei der Caddy-Adaptierung überschritten")
		}
		return nil, caddyError(out, "Adaptierung")
	}
	var adapted struct {
		Admin struct {
			Listen   string
			Disabled bool
			Remote   json.RawMessage
		}
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Logs struct {
						Credentials bool `json:"should_log_credentials"`
						Trace       bool
					}
				}
			}
		}
	}
	if json.Unmarshal(out, &adapted) != nil || adapted.Admin.Listen != caddyAdmin ||
		adapted.Admin.Disabled || len(adapted.Admin.Remote) != 0 {
		return nil, errors.New("Caddy-Admin-API muss exklusiv über den vorgesehenen Unix-Socket gebunden sein")
	}
	for _, server := range adapted.Apps.HTTP.Servers {
		if server.Logs.Credentials || server.Logs.Trace {
			return nil, errors.New("Caddy darf keine Anmeldeheader oder Handler-Konfigurationen protokollieren")
		}
	}
	adaptedFile, err := caddyTemp(filepath.Dir(fragmentPath), out)
	if err != nil {
		return nil, errors.New("adaptierter Caddy-Kandidat konnte nicht geschrieben werden")
	}
	defer os.Remove(adaptedFile)
	outValidate, err := caddyAsUser(ctx, true, "validate", "--config", adaptedFile)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("Zeitlimit bei der Caddy-Validierung überschritten")
		}
		return nil, caddyError(outValidate, "Validierung")
	}
	return out, nil
}

func requestCaddy(method, path string, data []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	dialer := &net.Dialer{}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", strings.TrimPrefix(caddyAdmin, "unix/"))
	}}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, _ := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(data))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, errors.New("Caddy-Admin-API über Unix-Socket nicht erreichbar")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Caddy hat die Admin-Operation abgewiesen (HTTP %d)", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil || len(body) == 16<<20 {
		return nil, errors.New("Caddy-Admin-Antwort konnte nicht vollständig gelesen werden")
	}
	return body, nil
}

func writeWG(state State, live bool) error {
	private, pub, err := localKey(false)
	if err != nil {
		return err
	}
	if pub != state.PublicKey {
		return errors.New("Gateway-Schlüssel passt nicht zum gespeicherten Zustand")
	}
	if err := atomicWrite(wireguardPath, gatewayWG(state, private, true), 0600); err != nil {
		return errors.New("WireGuard-Datei konnte nicht geschrieben werden")
	}
	if live {
		return hostCommand(gatewayWG(state, private, false), "WireGuard syncconf fehlgeschlagen",
			"/usr/bin/wg", "syncconf", interfaceName, "/dev/stdin")
	}
	return nil
}

func writeCaddy(state State, adapted []byte, live bool) error {
	if err := atomicWrite(fragmentPath, caddyRoutes(state), 0640); err != nil {
		return errors.New("Caddy-Ausschnitt konnte nicht geschrieben werden")
	}
	if live {
		_, err := requestCaddy(http.MethodPost, "/load", adapted)
		return err
	}
	return nil
}

func peersEqual(a, b State) bool {
	for _, id := range orderedKeys(b.Sites) {
		old, next := a.Sites[id], b.Sites[id]
		if old.PublicKey != next.PublicKey || old.Revoked != next.Revoked && next.PublicKey != "" {
			return false
		}
	}
	return true
}

func (linuxRuntime) Apply(a, b State) error {
	caddyChanged := !bytes.Equal(caddyRoutes(a), caddyRoutes(b))
	wgChanged := !peersEqual(a, b)
	var previous, candidate []byte
	if caddyChanged {
		var err error
		if candidate, err = evaluateCaddy(context.Background(), b); err != nil {
			return err
		}
		if previous, err = requestCaddy(http.MethodGet, "/config/", nil); err != nil {
			return err
		}
	}
	var err error
	caddyAttempted, wgAttempted := false, false
	if caddyChanged {
		caddyAttempted = true
		err = writeCaddy(b, candidate, true)
	}
	if err == nil && wgChanged {
		wgAttempted = true
		err = writeWG(b, true)
	}
	if err == nil {
		return nil
	}
	var restoreWG, restoreCaddy error
	if wgAttempted {
		restoreWG = writeWG(a, true)
	}
	if caddyAttempted {
		restoreCaddy = writeCaddy(a, previous, true)
	}
	if restoreWG != nil || restoreCaddy != nil {
		return fmt.Errorf("%w: %v", errRecovery, err)
	}
	return err
}

func (linuxRuntime) Recover(state State) error {
	adapted, err := evaluateCaddy(context.Background(), state)
	if err != nil {
		return err
	}
	if err := writeWG(state, true); err != nil {
		return err
	}
	return writeCaddy(state, adapted, true)
}

func (linuxRuntime) Handshakes(ctx context.Context) (map[string]time.Time, error) {
	b, err := command(ctx, nil, "/usr/bin/wg", "show", interfaceName, "latest-handshakes")
	if err != nil {
		return nil, errors.New("WireGuard-Handshake: Interface relay42 nicht abfragbar")
	}
	return parseHandshakes(string(b)), nil
}

func (rt linuxRuntime) Diagnose(ctx context.Context, state State, route Route, r Revision) map[string]error {
	g, site := state.Gateway, state.Sites[r.Site]
	checks := map[string]error{}
	checks["DNS"] = dnsCheck(ctx, g, route.Host)
	checks["Connector-Listener"], checks["Upstream"] = probeRoute(ctx, g, site, r)
	keys, err := rt.Handshakes(ctx)
	if err == nil {
		if at := keys[site.PublicKey]; at.IsZero() {
			err = errors.New("kein Handshake registriert; öffentlichen Schlüssel, UDP-Port und Endpoint prüfen")
		} else if time.Since(at) > 3*time.Minute {
			err = errors.New("letzter WireGuard-Handshake ist älter als drei Minuten")
		}
	}
	checks["WireGuard"] = err
	if route.Pending != nil {
		route.Active = route.Pending
		state.Routes = maps.Clone(state.Routes)
		state.Routes[route.Label] = route
	}
	_, checks["Caddy"] = evaluateCaddy(ctx, state)
	return checks
}

func collectListeners() ([]int, error) {
	entries, err := os.ReadDir(listenersDir)
	if err != nil {
		return nil, err
	}
	ports := []int{}
	for _, entry := range entries {
		if entry.IsDir() || !revPattern.MatchString(strings.TrimSuffix(entry.Name(), ".json")) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		var l ListenerConfig
		if err := loadJSON(filepath.Join(listenersDir, entry.Name()), &l); err != nil {
			return nil, err
		}
		if l.Port < firstPort || l.Port > lastPort || slices.Contains(ports, l.Port) {
			return nil, errors.New("ungültige oder doppelte lokale Listener-Ports")
		}
		ports = append(ports, l.Port)
	}
	slices.Sort(ports)
	return ports, nil
}

func loadFirewall() error {
	var c Connector
	if err := loadJSON(connectorPath, &c); err == nil {
		if err := c.validate(); err != nil {
			return err
		}
		ports, err := collectListeners()
		if err != nil {
			return err
		}
		return applyFirewall(firewall(c.gatewayIP().String(), c.IP, ports))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var s State
	if err := loadJSON(statePath, &s); err != nil {
		return err
	}
	if err := s.Gateway.validate(); err != nil {
		return err
	}
	return applyFirewall(firewall(s.Gateway.ip().String(), "", nil))
}

func applyFirewall(contents []byte) error {
	const nft = "/usr/sbin/nft"
	if err := hostCommand(contents, "nftables hat die RELAY-42-Regeln bei der Prüfung abgewiesen", nft, "-c", "-f", "-"); err != nil {
		return err
	}
	previous, err := os.ReadFile(firewallPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("persistente Firewall-Datei konnte nicht gelesen werden")
	}
	if err := atomicWrite(firewallPath, contents, 0640); err != nil {
		return errors.New("persistente Firewall-Datei konnte nicht geschrieben werden")
	}
	if err := hostCommand(contents, "nftables konnte die RELAY-42-Regeln nicht anwenden", nft, "-f", "-"); err != nil {
		if previous == nil {
			os.Remove(firewallPath)
		} else if restore := atomicWrite(firewallPath, previous, 0640); restore != nil {
			return fmt.Errorf("%w: Firewall-Datei", errRecovery)
		}
		return err
	}
	return nil
}

func prepareHost() error {
	var s State
	if err := loadJSON(statePath, &s); err == nil {
		if err := s.Gateway.validate(); err != nil {
			return err
		}
		if err := writeWG(s, false); err != nil {
			return err
		}
		// The committed state has already passed validation. Caddy validates
		// the regenerated files when it starts.
		if err := writeCaddy(s, nil, false); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		var c Connector
		if err := loadJSON(connectorPath, &c); err != nil {
			return err
		}
		if err := c.validate(); err != nil {
			return err
		}
		key, _, err := localKey(false)
		if err != nil {
			return err
		}
		if err := atomicWrite(wireguardPath, connectorWG(c, key), 0600); err != nil {
			return err
		}
	}
	return loadFirewall()
}

func ensureHostAvailable(p netip.Prefix) error {
	if _, err := net.InterfaceByName(interfaceName); err == nil {
		return errors.New("WireGuard-Interface relay42 existiert bereits")
	}
	for _, path := range []string{statePath, connectorPath, wireguardPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("Datei %s existiert bereits oder kann nicht geprüft werden", path)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := command(ctx, nil, "/usr/sbin/nft", "list", "table", "inet", "relay42"); err == nil {
		return errors.New("nftables-Tabelle inet relay42 existiert bereits")
	}
	var routes []struct{ Dst string }
	raw, err := command(ctx, nil, "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if err != nil || json.Unmarshal(raw, &routes) != nil {
		return errors.New("bestehende IPv4-Routen konnten nicht geprüft werden")
	}
	for _, r := range routes {
		if other, err := netip.ParsePrefix(r.Dst); err == nil && p.Overlaps(other) {
			return fmt.Errorf("Tunnelnetz kollidiert mit IPv4-Route %s", other)
		}
		if addr, err := netip.ParseAddr(r.Dst); err == nil && p.Contains(addr) {
			return fmt.Errorf("Tunnelnetz kollidiert mit IPv4-Hostroute %s", addr)
		}
	}
	return nil
}

func preflight() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, item := range []struct {
		title, program string
		args           []string
	}{
		{"Belegte Schnittstellen und Ports", "/usr/bin/ss", []string{"-H", "-lntup"}},
		{"WireGuard-Interfaces", "/usr/bin/wg", []string{"show", "interfaces"}},
		{"IPv4-Routen", "/usr/sbin/ip", []string{"-4", "route", "show", "table", "all"}},
		{"nftables-Tabellen", "/usr/sbin/nft", []string{"list", "tables"}},
		{"Caddy-Systemdienst", "/usr/bin/systemctl", []string{"is-active", "caddy.service"}},
	} {
		fmt.Println(item.title)
		out, err := command(ctx, nil, item.program, item.args...)
		if len(out) != 0 {
			fmt.Print(string(out))
		}
		if err != nil {
			fmt.Println("Prüfung ohne Erfolg")
		}
	}
	if _, err := os.Stat(sharedPath); err == nil {
		fmt.Println("Vorhandenes Caddyfile:", sharedPath)
	}
	out, err := command(ctx, nil, "/usr/sbin/nft", "-j", "list", "ruleset")
	var rules struct {
		NFTables []struct {
			Chain struct{ Table, Name, Hook, Policy string }
		}
	}
	if err == nil && json.Unmarshal(out, &rules) == nil {
		fmt.Println("Vorhandene nftables-Basisketten")
		for _, item := range rules.NFTables {
			c := item.Chain
			if c.Hook != "" {
				fmt.Printf("%s/%s: %s (%s)\n", c.Table, c.Name, c.Hook, c.Policy)
			}
		}
	}
	if _, err := os.Stat("/usr/sbin/ufw"); err == nil {
		out, _ := command(ctx, nil, "/usr/sbin/ufw", "status")
		if first, _, ok := strings.Cut(string(out), "\n"); ok {
			fmt.Println("UFW", first)
		}
	}
}

func runHost(args []string) error {
	if len(args) == 0 {
		return errors.New("Hostbefehl fehlt")
	}
	switch args[0] {
	case "serve-listener":
		if len(args) != 2 {
			return errors.New("Listener-Kennung fehlt")
		}
		return serveListener(args[1])
	case "broker":
		return serveBroker()
	}
	if err := rootOnly(); err != nil {
		return err
	}
	switch args[0] {
	case "preflight":
		preflight()
		return nil
	case "prepare":
		return prepareHost()
	case "gateway", "connector":
		if len(args) < 2 {
			return errors.New("Host-Unterbefehl fehlt")
		}
		unlock, err := linuxLock()
		if err != nil {
			return err
		}
		defer unlock()
		if args[0] == "gateway" {
			return gatewayCommand(args[1:])
		}
		return connectorCommand(args[1:])
	default:
		return errors.New("unbekannter Hostbefehl")
	}
}

func gatewayCommand(args []string) error {
	switch args[0] {
	case "password":
		if _, err := os.Stat(statePath); err != nil {
			return errors.New("Gateway zuerst initialisieren")
		}
		fs := flag.NewFlagSet("gateway password", flag.ContinueOnError)
		stdin := fs.Bool("password-stdin", false, "Passwort von stdin lesen")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		return writeAdminHash(*stdin)
	case "init":
		var g Gateway
		fs := flag.NewFlagSet("gateway init", flag.ContinueOnError)
		fs.StringVar(&g.Domain, "domain", "", "öffentliche Basisdomain")
		fs.StringVar(&g.Endpoint, "endpoint", "", "WireGuard-Hostname oder -Adresse")
		fs.StringVar(&g.PublicIP, "public-ip", "", "erwartete öffentliche IPv4-Adresse")
		fs.StringVar(&g.PublicIPv6, "public-ipv6", "", "optionale öffentliche IPv6-Adresse")
		fs.StringVar(&g.Network, "network", "10.42.42.0/24", "privates IPv4-Tunnelnetz")
		fs.IntVar(&g.WGPort, "wg-port", 51820, "UDP-Port")
		fs.IntVar(&g.HTTPPort, "http-port", 80, "öffentlicher HTTP-Port")
		fs.IntVar(&g.HTTPSPort, "https-port", 443, "öffentlicher HTTPS-Port")
		fs.BoolVar(&g.SharedCaddy, "shared-caddy", false, "vorhandenes Caddyfile mit Import verwenden")
		stdin := fs.Bool("password-stdin", false, "Passwort von stdin lesen")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		if err := g.validate(); err != nil {
			return err
		}
		var existing State
		if err := loadJSON(statePath, &existing); err == nil && existing.Gateway == g {
			fmt.Println("Gateway bereits initialisiert")
			return nil
		}
		preflight()
		if err := ensureHostAvailable(g.prefix()); err != nil {
			return err
		}
		if err := gatewayPorts(g); err != nil {
			return err
		}
		_, public, err := localKey(true)
		if err != nil {
			return err
		}
		s := newState(g, public)
		if !g.SharedCaddy {
			data := fmt.Appendf(nil, defaultCaddy, caddyAdmin, g.HTTPPort, g.HTTPSPort, caddyImport)
			if err := atomicWrite(standalonePath, data, 0640); err != nil {
				return err
			}
		}
		if _, err := evaluateCaddy(context.Background(), s); err != nil {
			return err
		}
		if err := writeAdminHash(*stdin); err != nil {
			return err
		}
		return saveJSON(statePath, s, 0600)
	default:
		return errors.New("Gateway-Befehle: init, password")
	}
}

func writeAdminHash(stdin bool) error {
	hash, err := readPassword(stdin, "Dashboard-Passwort für admin")
	if err != nil {
		return err
	}
	return atomicWrite(adminHashPath, []byte(hash+"\n"), 0640)
}

func gatewayPorts(g Gateway) error {
	udp, err := net.ListenPacket("udp", fmt.Sprintf(":%d", g.WGPort))
	if err != nil {
		return fmt.Errorf("WireGuard-Port %d/udp ist belegt oder nicht bindbar", g.WGPort)
	}
	defer udp.Close()
	for _, address := range []string{fmt.Sprintf(":%d", g.HTTPPort), fmt.Sprintf(":%d", g.HTTPSPort), fmt.Sprintf("127.0.0.1:%d", adminPort)} {
		listener, err := net.Listen("tcp", address)
		if err == nil {
			listener.Close()
			continue
		}
		if g.SharedCaddy && !strings.HasPrefix(address, "127.0.0.1:") && caddyOwns(address) {
			continue
		}
		return fmt.Errorf("TCP-Port %s ist belegt oder nicht bindbar", address)
	}
	return nil
}

func caddyOwns(port string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := command(ctx, nil, "/usr/bin/ss", "-H", "-ltnp", "sport", "=", port[1:])
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return err == nil && !slices.ContainsFunc(lines, func(line string) bool {
		return !strings.Contains(line, `"caddy"`)
	})
}

func connectorCommand(args []string) error {
	switch args[0] {
	case "init":
		var c Connector
		fs := flag.NewFlagSet("connector init", flag.ContinueOnError)
		fs.StringVar(&c.Site, "site", "", "Standortkennung")
		fs.StringVar(&c.IP, "ip", "", "zugewiesene Tunnel-IP")
		fs.StringVar(&c.Network, "network", "", "Gateway-Tunnelnetz")
		fs.StringVar(&c.GatewayKey, "gateway-key", "", "öffentlicher Gateway-Schlüssel")
		fs.StringVar(&c.Endpoint, "endpoint", "", "Gateway-Endpoint mit UDP-Port")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		if err := c.validate(); err != nil {
			return err
		}
		var installed Connector
		if err := loadJSON(connectorPath, &installed); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			preflight()
			if err := ensureHostAvailable(c.prefix()); err != nil {
				return err
			}
			if _, _, err := localKey(true); err != nil {
				return err
			}
			if err := saveJSON(connectorPath, c, 0640); err != nil {
				return err
			}
		} else if installed != c {
			return errors.New("Connector ist bereits mit anderen Daten initialisiert")
		}
		if err := hostCommand(nil, "WireGuard konnte nicht gestartet werden; systemctl status wg-quick@relay42 prüfen",
			"/usr/bin/systemctl", "enable", "--now", "wg-quick@relay42.service"); err != nil {
			return err
		}
		_, key, err := localKey(false)
		if err == nil {
			fmt.Println("Öffentlicher Connector-Schlüssel:", key)
		}
		return err
	case "public-key":
		_, key, err := localKey(false)
		if err == nil {
			fmt.Println(key)
		}
		return err
	case "apply", "remove":
		return changeListener(args)
	default:
		return errors.New("Connector-Befehle: init, public-key, apply, remove")
	}
}

func changeListener(args []string) error {
	var l ListenerConfig
	fs := flag.NewFlagSet("connector "+args[0], flag.ContinueOnError)
	fs.StringVar(&l.ID, "revision", "", "Routenversion aus dem Dashboard")
	if args[0] == "apply" {
		fs.StringVar(&l.Upstream, "upstream", "", "lokaler HTTP(S)-Origin")
		fs.StringVar(&l.CA, "ca", "", "Kennung der internen CA")
		fs.IntVar(&l.Port, "listen", 0, "zugewiesener Listener-Port")
	}
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	if !revPattern.MatchString(l.ID) {
		return errors.New("ungültige Revision")
	}
	path := filepath.Join(listenersDir, l.ID+".json")
	unit := "relay42-listener@" + l.ID + ".service"
	if args[0] == "remove" {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, active := command(ctx, nil, "/usr/bin/systemctl", "is-active", "--quiet", unit)
			_, enabled := command(ctx, nil, "/usr/bin/systemctl", "is-enabled", "--quiet", unit)
			if active != nil && enabled != nil {
				return loadFirewall()
			}
		}
		if err := hostCommand(nil, "Listener konnte nicht gestoppt werden", "/usr/bin/systemctl", "disable", "--now", unit); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return loadFirewall()
	}
	var c Connector
	if err := loadJSON(connectorPath, &c); err != nil {
		return err
	}
	u, err := l.validate(c)
	if err != nil {
		return err
	}
	l.Upstream = u.String()
	if _, err := makeListener(c, l, caDir); err != nil {
		return err
	}
	var existing ListenerConfig
	created := false
	if err := loadJSON(path, &existing); errors.Is(err, os.ErrNotExist) {
		ports, err := collectListeners()
		if err != nil {
			return err
		}
		if slices.Contains(ports, l.Port) {
			return errors.New("Port bereits für eine andere Revision konfiguriert")
		}
		address := net.JoinHostPort(c.IP, strconv.Itoa(l.Port))
		bound, err := net.Listen("tcp4", address)
		if err != nil {
			return errors.New("Listener-Port kann auf der WireGuard-IP nicht gebunden werden")
		}
		bound.Close()
		if err := saveJSON(path, l, 0640); err != nil {
			return err
		}
		created = true
	} else if err != nil {
		return err
	} else if l != existing {
		return errors.New("bestehende Listener-Revision ist unveränderlich")
	}
	if err := loadFirewall(); err == nil {
		err = hostCommand(nil, "Listener konnte nicht gestartet werden; systemctl status der Listener-Unit prüfen",
			"/usr/bin/systemctl", "enable", "--now", unit)
		if err == nil {
			fmt.Println("Listener aktiv. Jetzt im Gateway prüfen und aktivieren.")
			return nil
		}
		if created {
			hostCommand(nil, "Listener-Bereinigung fehlgeschlagen", "/usr/bin/systemctl", "disable", "--now", unit)
			os.Remove(path)
			loadFirewall()
		}
		return err
	} else {
		if created {
			os.Remove(path)
		}
		return err
	}
}

func serveListener(id string) error {
	if !revPattern.MatchString(id) {
		return errors.New("ungültige Listener-Kennung")
	}
	var c Connector
	if err := loadJSON(connectorPath, &c); err != nil {
		return err
	}
	if err := c.validate(); err != nil {
		return err
	}
	var l ListenerConfig
	if err := loadJSON(filepath.Join(listenersDir, id+".json"), &l); err != nil {
		return err
	}
	if l.ID != id {
		return errors.New("Listener-Kennung stimmt nicht mit Unit überein")
	}
	handler, err := makeListener(c, l, caDir)
	if err != nil {
		return err
	}
	listenConfig := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var socketErr error
		if err := conn.Control(func(fd uintptr) {
			socketErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, interfaceName)
		}); err != nil {
			return err
		}
		return socketErr
	}}
	listener, err := listenConfig.Listen(context.Background(), "tcp4", net.JoinHostPort(c.IP, strconv.Itoa(l.Port)))
	if err != nil {
		return errors.New("Listener konnte nicht an das WireGuard-Interface gebunden werden")
	}
	defer listener.Close()
	if err := notifyReady(); err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 8 * time.Second, IdleTimeout: 90 * time.Second,
		MaxHeaderBytes: 32 << 10, ErrorLog: quietHTTPLog()}
	return server.Serve(listener)
}

func notifyReady() error {
	notify := os.Getenv("NOTIFY_SOCKET")
	if notify == "" {
		return nil
	}
	addr := &net.UnixAddr{Name: notify, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func serveBroker() error {
	if err := rootOnly(); err != nil {
		return err
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("Broker benötigt den lokalen systemd-Socket")
	}
	f := os.NewFile(3, defaultSocket)
	listener, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	if listener.Addr().Network() != "unix" || listener.Addr().String() != defaultSocket {
		return errors.New("unerwarteter Broker-Socket")
	}
	var s State
	if err := loadJSON(statePath, &s); err != nil {
		return err
	}
	if err := s.Gateway.validate(); err != nil {
		return err
	}
	rt := linuxRuntime{}
	if err := rt.Recover(s); err != nil {
		return err
	}
	audit, err := os.OpenFile(dataDir+"/audit.jsonl", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer audit.Close()
	store := &Store{path: statePath, state: s, runtime: rt, audit: audit}
	if err := notifyReady(); err != nil {
		return err
	}
	server := &http.Server{Handler: brokerHandler(store), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: quietHTTPLog()}
	return server.Serve(listener)
}
