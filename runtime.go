package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errRecovery = errors.New("letzter gültiger Zustand konnte nicht vollständig wiederhergestellt werden")

const (
	interfaceName = "relay42"
	caddyAdmin    = "unix//run/caddy/relay42-admin.sock"
	caddyImport   = "import /etc/caddy/relay42/routes.caddy"
)

const defaultCaddy = `{
	admin %s
	http_port %d
	https_port %d
	auto_https disable_redirects
	servers {
		protocols h1 h2
		strict_sni_host on
	}
	log {
		exclude http.log.error http.log.access
	}
}

%s
`

func caddyRoutes(state State) []byte {
	var data bytes.Buffer
	for _, label := range orderedKeys(state.Routes) {
		r := state.Routes[label]
		rev := r.Active
		if rev == nil {
			continue
		}
		port := ""
		if state.Gateway.HTTPSPort != 443 {
			port = ":" + strconv.Itoa(state.Gateway.HTTPSPort)
		}
		fmt.Fprintf(&data, "http://%s:%d {\n\tredir https://%s%s{uri} 308\n}\n",
			r.Host, state.Gateway.HTTPPort, r.Host, port)
		fmt.Fprintf(&data, "https://%s:%d {\n", r.Host, state.Gateway.HTTPSPort)
		data.WriteString("\theader Strict-Transport-Security \"max-age=31536000\"\n\troute {\n")
		if rev.Access == "protected" {
			fmt.Fprintf(&data, "\t\tbasic_auth bcrypt RELAY-42 {\n\t\t\t%s %s\n\t\t}\n", rev.User, rev.Hash)
		}
		data.WriteString("\t\trequest_header -Authorization\n\t\trequest_header -Proxy-Authorization\n")
		fmt.Fprintf(&data, `		reverse_proxy %s:%d {
			header_up -Authorization
			header_up -Proxy-Authorization
			header_up -Forwarded
			header_up -X-Forwarded-*
			header_up -X-Relay42-Probe
			header_up X-Relay42-Client {remote_host}
			header_up X-Relay42-Host %s
			transport http {
				dial_timeout 4s
				response_header_timeout 20s
			}
		}
	}
}

`, state.Sites[rev.Site].IP, rev.Port, r.Host)
	}
	// Keep the import present even when no route is published.
	if data.Len() == 0 {
		data.WriteString("# RELAY-42: keine aktiven Routen\n")
	}
	return data.Bytes()
}

func orderedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func gatewayWG(state State, privateKey string, withAddress bool) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", privateKey, state.Gateway.WGPort)
	if withAddress {
		fmt.Fprintf(&b, "Address = %s/%d\n", state.Gateway.ip(), state.Gateway.prefix().Bits())
	}
	for _, id := range orderedKeys(state.Sites) {
		site := state.Sites[id]
		if site.Revoked || site.PublicKey == "" {
			continue
		}
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", site.PublicKey, site.IP)
	}
	return b.Bytes()
}

func connectorWG(c Connector, privateKey string) []byte {
	return fmt.Appendf(nil, `[Interface]
PrivateKey = %s
Address = %s/32

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s/32
PersistentKeepalive = 25
`, privateKey, c.IP, c.GatewayKey, c.Endpoint, c.gatewayIP())
}

func firewall(gatewayIP, connectorIP string, ports []int) []byte {
	var b bytes.Buffer
	// add succeeds for an existing table. Deletion and replacement run in a
	// single nft transaction, so unrelated tables and existing flows survive.
	b.WriteString("add table inet relay42\ndelete table inet relay42\n")
	b.WriteString("table inet relay42 {\n chain input {\n  type filter hook input priority -20; policy accept;\n")
	if connectorIP == "" {
		fmt.Fprintf(&b, "  iifname \"relay42\" ip daddr %s tcp sport %d-%d ct state established accept\n",
			gatewayIP, firstPort, lastPort)
	} else {
		if len(ports) > 0 {
			parts := make([]string, 0, len(ports))
			for _, port := range ports {
				parts = append(parts, strconv.Itoa(port))
			}
			fmt.Fprintf(&b, "  iifname \"relay42\" ip saddr %s ip daddr %s tcp dport { %s } ct state { new, established } accept\n",
				gatewayIP, connectorIP, strings.Join(parts, ", "))
		}
		fmt.Fprintf(&b, "  ip daddr %s tcp dport %d-%d drop\n", connectorIP, firstPort, lastPort)
	}
	b.WriteString("  iifname \"relay42\" drop\n }\n chain forward {\n")
	b.WriteString("  type filter hook forward priority -20; policy accept;\n")
	b.WriteString("  iifname \"relay42\" drop\n  oifname \"relay42\" drop\n }\n}\n")
	return b.Bytes()
}

func probeRoute(ctx context.Context, g Gateway, site Site, r Revision) (error, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addr := net.JoinHostPort(site.IP, strconv.Itoa(r.Port))
	dial := &net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IP(g.ip().AsSlice())}}
	conn, err := dial.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return errors.New("TCP-Port am Connector über WireGuard nicht erreichbar"), errors.New("Listener nicht erreichbar")
	}
	defer conn.Close()
	transport := &http.Transport{DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	client := &http.Client{Transport: transport, Timeout: 9 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+probePath, nil)
	req.Header.Set(probeHeader, r.digest())
	res, err := client.Do(req)
	if err != nil {
		return errors.New("Listener antwortet nicht mit dem Prüfprotokoll"), errors.New("kein Prüfergebnis")
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	if res.StatusCode != http.StatusNoContent || res.Header.Get(probeHeader) != r.digest() {
		return errors.New("Listener-Konfiguration stimmt nicht mit der ausstehenden Revision überein"), errors.New("Revision konnte nicht verifiziert werden")
	}
	code := res.Header.Get(probeResult)
	if msg, ok := probeErrors[code]; ok {
		return nil, errors.New(msg)
	}
	n, err := strconv.Atoi(code)
	if err != nil || n < 200 || n >= 500 {
		if err == nil && n >= 500 && n <= 599 {
			return nil, fmt.Errorf("Upstream meldet HTTP %d auf HEAD /", n)
		}
		return nil, errors.New("unerwartetes Prüfergebnis")
	}
	return nil, nil
}

func dnsCheck(ctx context.Context, g Gateway, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return errors.New("DNS: Hostname nicht auflösbar")
	}
	want := map[netip.Addr]bool{netip.MustParseAddr(g.PublicIP): false}
	if g.PublicIPv6 != "" {
		want[netip.MustParseAddr(g.PublicIPv6)] = false
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if _, ok := want[ip]; !ok {
			return fmt.Errorf("DNS: unerwartete Adresse %s", ip)
		}
		want[ip] = true
	}
	for ip, seen := range want {
		if !seen {
			return fmt.Errorf("DNS: erwartete Adresse %s fehlt", ip)
		}
	}
	return nil
}

func parseHandshakes(data string) map[string]time.Time {
	byKey := map[string]time.Time{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !publicKey(fields[0]) {
			continue
		}
		ts, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil && ts > 0 {
			byKey[fields[0]] = time.Unix(ts, 0).UTC()
		}
	}
	return byKey
}
