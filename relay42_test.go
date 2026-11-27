package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	stdhtml "html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type testRuntime struct {
	handshakes             map[string]time.Time
	unreachable, failApply bool
	applied                State
}

func (r *testRuntime) Apply(_, next State) error {
	if r.failApply {
		return errors.New("simulierter Reload-Fehler")
	}
	r.applied = next
	return nil
}

func (r *testRuntime) Recover(s State) error { r.applied = s; return nil }
func (r *testRuntime) Handshakes(context.Context) (map[string]time.Time, error) {
	return r.handshakes, nil
}
func (r *testRuntime) Diagnose(context.Context, State, Route, Revision) map[string]error {
	checks := map[string]error{"DNS": nil, "WireGuard": nil, "Connector-Listener": nil, "Upstream": nil, "Caddy": nil}
	if r.unreachable {
		checks["Upstream"] = errors.New("Upstream nicht erreichbar")
	}
	return checks
}

type testController struct{ *Store }

func (s testController) call(ctx context.Context, o Operation) (Result, error) {
	result := s.run(ctx, o)
	if result.Error != "" {
		return result, errors.New(result.Error)
	}
	return result, nil
}

func wgTestKey(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func newTestStore(t *testing.T) (*Store, *testRuntime, *bytes.Buffer) {
	t.Helper()
	g := Gateway{Domain: "example.test", Endpoint: "gw.example.test", PublicIP: "192.0.2.15", Network: "10.42.42.0/24", WGPort: 51820, HTTPPort: 80, HTTPSPort: 443}
	rt := &testRuntime{handshakes: map[string]time.Time{wgTestKey(2): time.Now()}}
	audit := &bytes.Buffer{}
	s := &Store{path: filepath.Join(t.TempDir(), "gateway.json"), runtime: rt, state: newState(g, wgTestKey(1)), audit: audit}
	if err := saveJSON(s.path, s.state, 0600); err != nil {
		t.Fatal(err)
	}
	return s, rt, audit
}

func testPost(t *testing.T, c *http.Client, page string, f url.Values, want int) string {
	t.Helper()
	response, err := c.PostForm(page, f)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	b, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("POST status %d, want %d (%s)", response.StatusCode, want, b)
	}
	return string(b)
}

func testGet(t *testing.T, c *http.Client, page string, want int) string {
	t.Helper()
	response, err := c.Get(page)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	b, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("GET status %d, want %d (%s)", response.StatusCode, want, b)
	}
	return string(b)
}

func testField(t *testing.T, html, field string) string {
	t.Helper()
	match := regexp.MustCompile(`name="` + field + `" value="([a-f0-9]{32})"`).FindStringSubmatch(html)
	if len(match) != 2 {
		t.Fatalf("missing %s in rendered page", field)
	}
	return match[1]
}

func TestDashboardCLIAndRecovery(t *testing.T) {
	s, rt, audit := newTestStore(t)
	s.state.Gateway.Endpoint = "2001:db8::10"
	s.state.Gateway.WGPort = 51852
	hashPath := filepath.Join(t.TempDir(), "admin.hash")
	adminSecret := "local test admin passphrase"
	hash, err := bcrypt.GenerateFromPassword([]byte(adminSecret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hashPath, hash, 0600); err != nil {
		t.Fatal(err)
	}
	ui := newWeb(testController{s}, hashPath)
	web := httptest.NewServer(ui)
	defer web.Close()
	c := web.Client()
	c.Jar, _ = cookiejar.New(nil)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	testGet(t, c, web.URL+"/", 303)
	testPost(t, c, web.URL+"/", url.Values{"intent": {"review"}}, 401)
	login := testGet(t, c, web.URL+"/login", 200)
	anon := testField(t, login, "csrf")
	testPost(t, c, web.URL+"/login", url.Values{"username": {"admin"}, "password": {adminSecret}, "csrf": {anon}}, 303)
	sites := web.URL + "/?view=sites"
	csrf := testField(t, testGet(t, c, sites, 200), "csrf")
	testPost(t, c, sites, url.Values{"intent": {"review"}, "action": {"site.add"}, "id": {"outpost-01"}, "name": {"Outpost 01"}}, 403)
	edit := func(page, action string, values url.Values) string {
		t.Helper()
		values.Set("intent", "review")
		values.Set("action", action)
		values.Set("csrf", csrf)
		return testPost(t, c, page, values, 200)
	}
	apply := func(page, html string) string {
		t.Helper()
		return testPost(t, c, page, url.Values{"csrf": {csrf}, "intent": {"confirm"}, "review_id": {testField(t, html, "review_id")}}, 200)
	}
	siteForm := url.Values{"id": {"outpost-01"}, "name": {"Outpost 01"}}
	stale := edit(sites, "site.add", siteForm)
	latest := edit(sites, "site.add", siteForm)
	if html := apply(sites, stale); !strings.Contains(html, "Vorschau ist abgelaufen") || len(s.state.Sites) != 0 {
		t.Fatal("alter Bestätigungsdialog durfte keine neuere Vorschau bestätigen")
	}
	html := apply(sites, latest)
	if !strings.Contains(html, "sudo relay42 connector init --site outpost-01") || !strings.Contains(html, "</html>") {
		t.Fatal("manueller Connector-Befehl fehlt")
	}
	installer := regexp.MustCompile(`(?s)<textarea [^>]*id="install-outpost-01"[^>]*readonly[^>]*>(.*?)</textarea>`).FindStringSubmatch(html)
	if len(installer) != 2 {
		t.Fatal("kopierbarer Connector-Installationsbefehl fehlt")
	}
	command := stdhtml.UnescapeString(installer[1])
	for _, want := range []string{
		"https://raw.githubusercontent.com/w3ssy/relay-42/main/deploy/bootstrap.sh &&",
		`sudo bash "$installer" connector`,
		"--site outpost-01 --ip 10.42.42.2 --network 10.42.42.0/24",
		"--gateway-key " + wgTestKey(1),
		"--endpoint '[2001:db8::10]:51852'",
	} {
		if !strings.Contains(command, want) {
			t.Fatalf("Installationsbefehl enthält %q nicht", want)
		}
	}
	html = apply(sites, edit(sites, "site.register", url.Values{"id": {"outpost-01"}, "key": {wgTestKey(2)}}))
	if !strings.Contains(html, "Registriert") || strings.Contains(html, `id="install-outpost-01"`) {
		t.Fatal("registrierter Connector muss den Handshake anstelle des Installationsbefehls anzeigen")
	}

	routes := web.URL + "/?view=routes"
	routeSecret := "local route test passphrase"
	form := url.Values{"id": {"demo"}, "site": {"outpost-01"}, "upstream": {"http://127.0.0.1:8080"}, "access": {"protected"}, "user": {"demo"}, "route_password": {routeSecret}}
	preview := edit(routes, "route.stage", form)
	if !strings.Contains(preview, "Vorgeschlagen") || strings.Contains(preview, routeSecret) {
		t.Fatal("unsichere oder fehlende Vorschau")
	}
	html = apply(routes, preview)
	if !strings.Contains(html, "sudo relay42 connector apply --revision") || s.state.Routes["demo"].Active != nil {
		t.Fatal("Route ohne Prüfung veröffentlicht")
	}
	html = apply(routes, edit(routes, "route.activate", url.Values{"id": {"demo"}}))
	if !strings.Contains(html, "Veröffentlichte Route öffnen") {
		t.Fatal("Aktivierung fehlt")
	}
	diagnose := testGet(t, c, web.URL+"/?view=diagnostics", 200)
	if !strings.Contains(diagnose, "Connector-Listener") || !strings.Contains(diagnose, "</html>") {
		t.Fatal("Diagnose unvollständig")
	}
	if err := runCLI(testController{s}, []string{"route", "list"}); err != nil {
		t.Fatal(err)
	}
	old := s.state.Routes["demo"].Active
	form.Set("route_password", "")
	form.Set("upstream", "http://127.0.0.1:8081")
	apply(routes, edit(routes, "route.stage", form))
	rt.unreachable = true
	html = apply(routes, edit(routes, "route.activate", url.Values{"id": {"demo"}}))
	if !strings.Contains(html, "Upstream: Upstream nicht erreichbar") || s.state.Routes["demo"].Active.ID != old.ID {
		t.Fatal("fehlgeschlagene Prüfung beeinflusst laufende Route")
	}
	rt.unreachable = false
	rt.failApply = true
	html = apply(routes, edit(routes, "route.activate", url.Values{"id": {"demo"}}))
	var disk State
	if err := loadJSON(s.path, &disk); err != nil || !strings.Contains(html, "simulierter Reload-Fehler") ||
		disk.Routes["demo"].Active.ID != old.ID || disk.Routes["demo"].Pending == nil {
		t.Fatal("laufende Route oder ausstehende Änderung fehlte nach fehlgeschlagenem Reload")
	}
	rt.failApply = false
	if err := runCLI(testController{s}, []string{"route", "disable", "--subdomain", "demo", "--yes"}); err != nil {
		t.Fatal(err)
	}
	if s.state.Routes["demo"].Active != nil || len(s.state.Cleanup) != 2 {
		t.Fatal("Gateway-Route muss vor der Connector-Bereinigung entfernt sein")
	}
	p := edit(sites, "site.revoke", url.Values{"id": {"outpost-01"}})
	if !strings.Contains(p, "demo.example.test") {
		t.Fatal("Widerrufsvorschau ohne betroffene Route")
	}
	apply(sites, p)
	if err := loadJSON(s.path, &disk); err != nil {
		t.Fatal(err)
	}
	rendered := string(gatewayWG(disk, wgTestKey(3), true))
	if !disk.Sites["outpost-01"].Revoked || strings.Contains(rendered, wgTestKey(2)) {
		t.Fatal("widerrufener Peer blieb in der persistenten Konfiguration")
	}
	if data, _ := json.Marshal(s.snapshot(context.Background())); strings.Contains(string(data), old.Hash) {
		t.Fatal("Hash in Snapshot")
	}
	for _, secret := range []string{adminSecret, routeSecret, old.Hash, wgTestKey(3)} {
		if strings.Contains(audit.String(), secret) {
			t.Fatal("Geheimnis im Audit")
		}
	}
	ui.mu.Lock()
	for key, v := range ui.sessions {
		v.expires = time.Now().Add(-time.Second)
		ui.sessions[key] = v
	}
	ui.mu.Unlock()
	testGet(t, c, routes, 303)
	anon = testField(t, testGet(t, c, web.URL+"/login", 200), "csrf")
	for range 5 {
		testPost(t, c, web.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf": {anon}}, 401)
	}
	testPost(t, c, web.URL+"/login", url.Values{"username": {"admin"}, "password": {adminSecret}, "csrf": {anon}}, 429)
}

func TestUpstreamRestrictionsAndTLS(t *testing.T) {
	c := Connector{Network: "127.0.0.0/32"}
	for _, u := range []string{
		"http://169.254.169.254", "http://100.100.100.200", "http://metadata.google.internal", "http://[fd00:ec2::254]",
		"http://127.0.0.1:8420", "http://127.0.0.1:2019", "http://127.0.0.1:24001", "http://8.8.8.8",
		"http://[::ffff:169.254.169.254]", "http://user:secret@localhost", "http://localhost/?token=secret",
	} {
		if _, err := checkUpstream(u, c.prefix()); err == nil {
			t.Fatal("unerlaubtes Ziel akzeptiert", u)
		}
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	config := ListenerConfig{ID: strings.Repeat("a", 32), Port: firstPort, Upstream: upstream.URL}
	caDir := t.TempDir()
	handler, err := makeListener(c, config, caDir)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, probePath, nil)
	req.RemoteAddr = "127.0.0.1:4444"
	req.Header.Set(probeHeader, revisionDigest(config.ID, config.Port, config.Upstream, ""))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 204 || w.Header().Get(probeResult) != "tls-certificate" {
		t.Fatalf("ungültiges TLS-Zertifikat wurde nicht erkannt: %d", w.Code)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(caDir, "test-ca.pem"), cert, 0600); err != nil {
		t.Fatal(err)
	}
	config.CA = "test-ca"
	handler, err = makeListener(c, config, caDir)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(probeHeader, revisionDigest(config.ID, config.Port, config.Upstream, config.CA))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 204 || w.Header().Get(probeResult) != "204" {
		t.Fatal("explizit vertraute interne CA funktioniert nicht")
	}
	config.Upstream = strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)
	handler, err = makeListener(c, config, caDir)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(probeHeader, revisionDigest(config.ID, config.Port, config.Upstream, config.CA))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 204 || w.Header().Get(probeResult) != "tls-certificate" {
		t.Fatal("CA-Konfiguration darf die Prüfung des TLS-Hostnamens nicht umgehen")
	}
	req.RemoteAddr = "127.0.0.2:4444"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("andere Quelle erhielt Status %d", w.Code)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestCaddyHTTPAndWebSockets(t *testing.T) {
	caddy := os.Getenv("RELAY42_TEST_CADDY")
	if caddy == "" {
		t.Skip("RELAY42_TEST_CADDY mit Caddy-Pfad setzen")
	}
	var delivered atomic.Uint64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered.Add(1)
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			conn, b, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			accept := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
			b.Write([]byte{0x81, 0x02, 'o', 'k'})
			b.Flush()
			return
		}
		json.NewEncoder(w).Encode(r.Header)
	}))
	defer backend.Close()
	connector := Connector{Network: "127.0.0.0/32"}
	handler, err := makeListener(connector, ListenerConfig{ID: strings.Repeat("a", 32), Upstream: backend.URL, Port: firstPort}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener := httptest.NewServer(handler)
	defer listener.Close()
	_, lp, _ := net.SplitHostPort(listener.Listener.Addr().String())
	port, _ := strconv.Atoi(lp)
	httpsPort, httpPort := freePort(t), freePort(t)
	for httpPort == httpsPort {
		httpPort = freePort(t)
	}
	g := Gateway{HTTPPort: httpPort, HTTPSPort: httpsPort}
	state := newState(g, "")
	state.Sites["test"] = Site{IP: "127.0.0.1"}
	routeSecret := "throwaway Caddy integration passphrase"
	hash, err := passwordHash([]byte(routeSecret))
	if err != nil {
		t.Fatal(err)
	}
	state.Routes["demo"] = Route{Host: "demo.example.test", Active: &Revision{Port: port, RouteSpec: RouteSpec{Site: "test", Access: "protected", User: "demo", Hash: hash}}}
	state.Routes["public"] = Route{Host: "public.example.test", Active: &Revision{Port: port, RouteSpec: RouteSpec{Site: "test", Access: "public"}}}
	tmp := t.TempDir()
	conf := filepath.Join(tmp, "Caddyfile")
	fragment := filepath.Join(tmp, "relay42-routes.caddy")
	if err := os.WriteFile(fragment, caddyRoutes(state), 0600); err != nil {
		t.Fatal(err)
	}
	importFragment := "import " + strconv.Quote(filepath.ToSlash(fragment))
	data := fmt.Appendf(nil, defaultCaddy, "off", httpPort, httpsPort, importFragment)
	data = bytes.Replace(data, []byte("admin off"), []byte("admin off\n\tskip_install_trust\n\tlocal_certs"), 1)
	data = fmt.Appendf(data, "\nhttp://legacy.example.test:%d {\n\trespond \"existing service\"\n}\n", httpPort)
	if err := os.WriteFile(conf, data, 0600); err != nil {
		t.Fatal(err)
	}
	logfile, err := os.Create(filepath.Join(tmp, "caddy.log"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, caddy, "run", "--config", conf, "--adapter", "caddyfile")
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+tmp, "XDG_CONFIG_HOME="+tmp)
	cmd.Stdout, cmd.Stderr = logfile, logfile
	if err := cmd.Start(); err != nil {
		cancel()
		logfile.Close()
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait(); logfile.Close() }()
	caPath := filepath.Join(tmp, "caddy", "pki", "authorities", "local", "root.crt")
	dialer := &net.Dialer{Timeout: time.Second}
	tr := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(address)
		return dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", p))
	}, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	dest := func(name string) string { return fmt.Sprintf("https://%s.example.test:%d/", name, httpsPort) }
	deadline := time.Now().Add(12 * time.Second)
	for {
		if pem, err := os.ReadFile(caPath); err == nil {
			tr.TLSClientConfig.RootCAs = x509.NewCertPool()
			tr.TLSClientConfig.RootCAs.AppendCertsFromPEM(pem)
			break
		}
		if time.Now().After(deadline) {
			b, _ := os.ReadFile(logfile.Name())
			t.Fatalf("Caddy lab TLS unavailable: %s", b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	rq := func(name, secret string, ws bool, want int) (http.Header, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", dest(name), nil)
		req.Header.Set("X-Forwarded-For", "192.0.2.99")
		req.Header.Set("X-Relay42-Client", "192.0.2.99")
		req.Header.Set("X-Forwarded-User", "spoofed")
		req.Header.Set("Forwarded", "for=192.0.2.99")
		req.Header.Set("X-Remote-User", "spoofed")
		req.Header.Set("Proxy-Authorization", "Basic do-not-forward")
		if secret != "" {
			req.SetBasicAuth("demo", secret)
		}
		if ws {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s status %d, want %d", name, res.StatusCode, want)
		}
		if want == 101 {
			frame := make([]byte, 4)
			if _, err := io.ReadFull(res.Body, frame); err != nil || !bytes.Equal(frame, []byte{0x81, 0x02, 'o', 'k'}) {
				t.Fatalf("Frame %v (%v)", frame, err)
			}
			return res.Header, frame
		}
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.Header, body
	}
	for {
		res, err := client.Get(dest("demo"))
		if err == nil {
			res.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	rq("demo", "", false, 401)
	rq("demo", "wrong-password", false, 401)
	rq("demo", "", true, 401)
	rq("demo", "wrong-password", true, 401)
	if delivered.Load() != 0 {
		t.Fatal("geschützte Anfrage hat Upstream erreicht")
	}
	_, body := rq("demo", routeSecret, false, 200)
	var headers http.Header
	if err := json.Unmarshal(body, &headers); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Authorization", "Proxy-Authorization", "Forwarded", "X-Forwarded-User", "X-Remote-User", "X-Relay42-Client"} {
		if headers.Get(key) != "" {
			t.Fatalf("Gateway/Connector haben %s weitergeleitet", key)
		}
	}
	if headers.Get("X-Forwarded-For") != "127.0.0.1" || headers.Get("X-Forwarded-Host") != "demo.example.test" || headers.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("falsche Weiterleitungsheader: %v", headers)
	}
	rq("demo", routeSecret, true, 101)
	rq("public", "", false, 200)
	count := delivered.Load()
	probe, _ := http.NewRequest(http.MethodGet, strings.TrimSuffix(dest("public"), "/")+probePath, nil)
	probe.Header.Set(probeHeader, revisionDigest(strings.Repeat("a", 32), firstPort, backend.URL, ""))
	probeResponse, err := client.Do(probe)
	if err != nil {
		t.Fatal(err)
	}
	probeResponse.Body.Close()
	if probeResponse.StatusCode != 404 || delivered.Load() != count {
		t.Fatal("interne Diagnose über die öffentliche Route erreichbar")
	}
	if res, err := client.Get(dest("unknown")); err == nil {
		res.Body.Close()
	}
	if delivered.Load() != count {
		t.Fatal("unbekannter Host erreichte Upstream")
	}
	res, err := client.Get(fmt.Sprintf("http://demo.example.test:%d/", httpPort))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 308 || res.Header.Get("Location") != dest("demo") {
		t.Fatalf("HTTP-Redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	legacy := testGet(t, client, fmt.Sprintf("http://legacy.example.test:%d/", httpPort), 200)
	if legacy != "existing service" {
		t.Fatal("RELAY-42-Import hat die bestehende Caddy-Site verdrängt")
	}
	logs, _ := os.ReadFile(logfile.Name())
	for _, secret := range []string{routeSecret, base64.StdEncoding.EncodeToString([]byte("demo:" + routeSecret)), "do-not-forward", hash} {
		if bytes.Contains(logs, []byte(secret)) {
			t.Fatal("Geheimnis in Caddy-Log")
		}
	}
}
