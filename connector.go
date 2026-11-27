package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	probePath   = "/.well-known/relay42-probe"
	probeHeader = "X-Relay42-Probe"
	probeResult = "X-Relay42-Probe-Result"
)

type Connector struct {
	Site, IP, Network, GatewayKey, Endpoint string
}

func (c Connector) validate() error {
	p, err := netip.ParsePrefix(c.Network)
	a, addrErr := netip.ParseAddr(c.IP)
	h, portText, endpointErr := net.SplitHostPort(c.Endpoint)
	port, portErr := strconv.Atoi(portText)
	if err != nil || addrErr != nil || endpointErr != nil || portErr != nil ||
		p != p.Masked() || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 29 ||
		!p.Contains(a) || a.Compare(p.Addr().Next()) <= 0 || !labelPattern.MatchString(c.Site) ||
		!publicKey(c.GatewayKey) || !host(h) || !validPort(port) {
		return errors.New("ungültige Connector-Daten")
	}
	if !p.Contains(a.Next()) {
		return errors.New("Broadcast-Adresse als Connector-IP")
	}
	return nil
}

func (c Connector) prefix() netip.Prefix  { return netip.MustParsePrefix(c.Network) }
func (c Connector) gatewayIP() netip.Addr { return c.prefix().Addr().Next() }

type ListenerConfig struct {
	ID, Upstream, CA string
	Port             int
}

func (l ListenerConfig) validate(c Connector) (*url.URL, error) {
	if !revPattern.MatchString(l.ID) || l.Port < firstPort || l.Port > lastPort {
		return nil, errors.New("ungültige Connector-Revision oder ungültiger Listener-Port")
	}
	upstream, err := checkUpstream(l.Upstream, c.prefix())
	if err != nil {
		return nil, err
	}
	if l.CA != "" && (upstream.Scheme != "https" || !labelPattern.MatchString(l.CA)) {
		return nil, errors.New("interne CA benötigt HTTPS und eine technische Kennung")
	}
	return upstream, nil
}

func revisionDigest(id string, port int, upstream, ca string) string {
	hash := sha256.Sum256(fmt.Appendf(nil, "%s\n%d\n%s\n%s", id, port, upstream, ca))
	return hex.EncodeToString(hash[:])
}

func upstreamTransport(network netip.Prefix, upstream *url.URL, caFile string) (*http.Transport, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: upstream.Hostname()}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("interne CA nicht lesbar")
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("interne CA enthält kein gültiges PEM-Zertifikat")
		}
	}
	dialer := net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != upstream.Host {
				return nil, errors.New("Upstream-Ziel weicht von der Konfiguration ab")
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			var addresses []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addresses = []netip.Addr{ip}
			} else if host == "localhost" {
				addresses = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}
			} else {
				addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
				if err != nil {
					return nil, errTargetDNS
				}
			}
			for _, ip := range addresses {
				if !targetAllowed(ip, network) {
					return nil, errTargetBlocked
				}
			}
			for _, ip := range addresses {
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, errTargetTCP
		},
		TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout: 60 * time.Second, MaxIdleConnsPerHost: 8, ForceAttemptHTTP2: true,
	}, nil
}

var (
	errTargetDNS     = errors.New("Upstream-Name am Standort nicht auflösbar")
	errTargetBlocked = errors.New("Upstream-DNS liefert eine gesperrte Adresse")
	errTargetTCP     = errors.New("TCP-Verbindung zum Upstream fehlgeschlagen")
)

var allowedHeaders = []string{
	"accept", "accept-charset", "accept-encoding", "accept-language", "cache-control", "connection",
	"content-disposition", "content-encoding", "content-language", "content-length", "content-range", "content-type",
	"cookie", "expect", "if-match", "if-modified-since", "if-none-match", "if-range", "if-unmodified-since",
	"last-event-id", "origin", "pragma", "range", "referer", "te", "trailer", "upgrade", "user-agent",
	"access-control-request-method", "access-control-request-headers",
	"sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions",
}

func makeListener(c Connector, config ListenerConfig, caDir string) (http.Handler, error) {
	upstream, err := config.validate(c)
	if err != nil {
		return nil, err
	}
	ca := ""
	if config.CA != "" {
		ca = filepath.Join(caDir, config.CA+".pem")
	}
	transport, err := upstreamTransport(c.prefix(), upstream, ca)
	if err != nil {
		return nil, err
	}
	digest := revisionDigest(config.ID, config.Port, upstream.String(), config.CA)
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  quietHTTPLog(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			for key := range pr.Out.Header {
				if !slices.Contains(allowedHeaders, strings.ToLower(key)) {
					pr.Out.Header.Del(key)
				}
			}
			if a, err := netip.ParseAddr(pr.In.Header.Get("X-Relay42-Client")); err == nil {
				pr.Out.Header.Set("X-Forwarded-For", a.String())
			}
			if h := pr.In.Header.Get("X-Relay42-Host"); hostname(h) {
				pr.Out.Header.Set("X-Forwarded-Host", h)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Upstream nicht erreichbar", http.StatusBadGateway)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || source != c.gatewayIP().String() {
			http.Error(w, "Quelle nicht zulässig", http.StatusForbidden)
			return
		}
		if r.URL.Path == probePath {
			if r.Method != http.MethodGet || r.Header.Get(probeHeader) != digest {
				http.NotFound(w, r)
				return
			}
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodHead, upstream.String(), nil)
			res, err := client.Do(req)
			if res != nil {
				res.Body.Close()
			}
			w.Header().Set(probeHeader, digest)
			w.Header().Set(probeResult, classifyProbe(res, err))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodConnect || r.Method == http.MethodTrace || r.URL.IsAbs() {
			http.Error(w, "Methode nicht zulässig", http.StatusMethodNotAllowed)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

func classifyProbe(r *http.Response, err error) string {
	if err == nil {
		return strconv.Itoa(r.StatusCode)
	}
	var verify *tls.CertificateVerificationError
	switch {
	case errors.As(err, &verify):
		return "tls-certificate"
	case errors.Is(err, errTargetDNS):
		return "dns"
	case errors.Is(err, errTargetBlocked):
		return "address-blocked"
	case errors.Is(err, errTargetTCP):
		return "tcp"
	default:
		return "protocol-timeout"
	}
}

var probeErrors = map[string]string{
	"tls-certificate":  "Upstream-Zertifikat oder Hostname ungültig; HTTPS-Vertrauen und interne CA prüfen",
	"dns":              errTargetDNS.Error(),
	"address-blocked":  errTargetBlocked.Error(),
	"tcp":              errTargetTCP.Error(),
	"protocol-timeout": "Upstream antwortet nicht rechtzeitig mit dem erwarteten HTTP(S)-Protokoll",
}
