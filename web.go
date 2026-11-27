package main

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed web/*
var assets embed.FS

var pageTemplate = template.Must(template.New("dashboard.html").Funcs(template.FuncMap{
	"nowText": timestamp, "keysSites": orderedKeys[Site], "keysRoutes": orderedKeys[Route],
	"keysCleanup": orderedKeys[Cleanup], "siteStatus": siteStatus, "routeStatus": routeStatus,
	"accessText": accessText, "actionTitle": actionTitle, "publicURL": publicURL,
	"connectorInstall": Gateway.connectorInstall, "connectorInit": Gateway.connectorInit,
	"connectorApply": Revision.connectorApply, "cleanupCommand": Cleanup.command,
	"gtZero": func(t time.Time) bool { return !t.IsZero() },
}).ParseFS(assets, "web/dashboard.html"))

const cookieName = "relay42_session"

type webSession struct {
	csrf          string
	authenticated bool
	expires       time.Time
	review        *review
}

type review struct {
	Operation   Operation
	Candidate   *RouteSpec
	Host, Nonce string
	Route       Route
	Affected    []string
	Expires     time.Time
}

type webUI struct {
	mu         sync.Mutex
	sessions   map[string]webSession
	loginReset time.Time
	attempts   int
	controller Controller
	hashPath   string
}

type webPage struct {
	View, Message, Error, CSRF           string
	Authenticated                        bool
	Snapshot                             *Snapshot
	Edit                                 Route
	EditSpec                             RouteSpec
	Review                               *review
	CheckNames                           []string
	ActiveCount, SiteCount, PendingCount int
}

func newWeb(controller Controller, hashPath string) *webUI {
	return &webUI{controller: controller, hashPath: hashPath, sessions: map[string]webSession{}}
}

func serveWeb(controller Controller, hashPath string) error {
	if _, err := os.ReadFile(hashPath); err != nil {
		return errors.New("Dashboard-Passworthash ist nicht lesbar")
	}
	server := &http.Server{Addr: "127.0.0.1:" + strconv.Itoa(adminPort), Handler: newWeb(controller, hashPath),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 115 * time.Second,
		IdleTimeout: 25 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: quietHTTPLog()}
	return server.ListenAndServe()
}

func localHostHeader(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	return name == "localhost" || name == "127.0.0.1" || name == "::1"
}

func (ui *webUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !localHostHeader(r.Host) {
		http.Error(w, "Nur über Loopback erreichbar", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/dashboard.css" && r.Method == http.MethodGet {
		b, _ := fs.ReadFile(assets, "web/dashboard.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(b)
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/login" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Methode nicht zulässig", http.StatusMethodNotAllowed)
		return
	}
	id, session := ui.session(r)
	if r.URL.Path == "/login" {
		ui.handleLogin(w, r, id, session)
		return
	}
	if !session.authenticated {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else {
			http.Error(w, "Admin-Anmeldung erforderlich", http.StatusUnauthorized)
		}
		return
	}
	if r.Method == http.MethodPost && !validatedForm(w, r, session.csrf) {
		return
	}
	ui.dashboard(w, r, id, session)
}

func (ui *webUI) session(r *http.Request) (string, webSession) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return "", webSession{}
	}
	ui.mu.Lock()
	defer ui.mu.Unlock()
	session := ui.sessions[cookie.Value]
	if !time.Now().Before(session.expires) {
		delete(ui.sessions, cookie.Value)
		return "", webSession{}
	}
	return cookie.Value, session
}

func (ui *webUI) newSession(w http.ResponseWriter, old string, authenticated bool) (webSession, error) {
	id, err := token()
	if err != nil {
		return webSession{}, err
	}
	csrf, err := token()
	if err != nil {
		return webSession{}, err
	}
	lifetime := 15 * time.Minute
	if authenticated {
		lifetime = 8 * time.Hour
	}
	now := time.Now()
	session := webSession{csrf: csrf, authenticated: authenticated, expires: now.Add(lifetime)}
	ui.mu.Lock()
	defer ui.mu.Unlock()
	delete(ui.sessions, old)
	for id, s := range ui.sessions {
		if !now.Before(s.expires) {
			delete(ui.sessions, id)
		}
	}
	if len(ui.sessions) >= 1024 {
		return webSession{}, errors.New("zu viele offene Sitzungen")
	}
	ui.sessions[id] = session
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Path: "/", MaxAge: int(lifetime.Seconds())})
	return session, nil
}

func validatedForm(w http.ResponseWriter, r *http.Request, csrf string) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		http.Error(w, "Ungültiger Ursprung", http.StatusForbidden)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil || csrf == "" ||
		subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(csrf)) != 1 {
		http.Error(w, "Ungültiges CSRF-Token", http.StatusForbidden)
		return false
	}
	return true
}

func (ui *webUI) allowLogin() bool {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	now := time.Now()
	if !now.Before(ui.loginReset) {
		ui.attempts = 0
		ui.loginReset = now.Add(15 * time.Minute)
	}
	if ui.attempts >= 5 {
		return false
	}
	ui.attempts++
	return true
}

func (ui *webUI) handleLogin(w http.ResponseWriter, r *http.Request, id string, session webSession) {
	if session.authenticated {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p := webPage{View: "login", CSRF: session.csrf}
	if r.Method == http.MethodGet {
		if session.csrf == "" {
			var err error
			session, err = ui.newSession(w, id, false)
			if err != nil {
				http.Error(w, "Sitzung konnte nicht erstellt werden", http.StatusServiceUnavailable)
				return
			}
			p.CSRF = session.csrf
		}
		renderWeb(w, p, http.StatusOK)
		return
	}
	if !validatedForm(w, r, session.csrf) {
		return
	}
	if !ui.allowLogin() {
		w.Header().Set("Retry-After", "900")
		p.Error = "Zu viele Anmeldeversuche. Bitte später erneut versuchen."
		renderWeb(w, p, http.StatusTooManyRequests)
		return
	}
	hash, err := os.ReadFile(ui.hashPath)
	if err != nil {
		http.Error(w, "Anmeldung nicht verfügbar", http.StatusServiceUnavailable)
		return
	}
	pass := []byte(r.PostForm.Get("password"))
	r.PostForm.Del("password")
	err = bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(string(hash))), pass)
	clear(pass)
	if err != nil || r.PostForm.Get("username") != "admin" {
		p.Error = "Anmeldung fehlgeschlagen."
		renderWeb(w, p, http.StatusUnauthorized)
		return
	}
	if _, err := ui.newSession(w, id, true); err != nil {
		http.Error(w, "Sitzung konnte nicht erstellt werden", http.StatusServiceUnavailable)
		return
	}
	ui.mu.Lock()
	ui.attempts = 0
	ui.loginReset = time.Time{}
	ui.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func renderWeb(w http.ResponseWriter, page webPage, status int) {
	var rendered bytes.Buffer
	if err := pageTemplate.Execute(&rendered, page); err != nil {
		http.Error(w, "Dashboard-Ansicht konnte nicht erstellt werden", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	rendered.WriteTo(w)
}

func (ui *webUI) dashboard(w http.ResponseWriter, r *http.Request, id string, session webSession) {
	view := r.URL.Query().Get("view")
	switch view {
	case "sites", "routes", "diagnostics":
	default:
		view = "overview"
	}
	p := webPage{View: view, Authenticated: true, CSRF: session.csrf, CheckNames: checkNames}
	ctx := r.Context()
	form := r.PostForm
	if form.Get("intent") == "logout" {
		ui.mu.Lock()
		delete(ui.sessions, id)
		ui.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	result, err := ui.controller.call(ctx, Operation{Action: "status"})
	if err != nil {
		p.Error = err.Error()
		renderWeb(w, p, http.StatusServiceUnavailable)
		return
	}
	snap := result.Snapshot
	if r.Method == http.MethodPost {
		switch form.Get("intent") {
		case "review":
			op := Operation{Action: form.Get("action"), ID: form.Get("id"), Name: form.Get("name"),
				Key: strings.TrimSpace(form.Get("key")), Version: snap.Version}
			candidate, err := ui.makeReview(r, snap, op)
			if err != nil {
				p.Error = err.Error()
			} else {
				ui.setReview(id, candidate)
				p.Review = candidate
			}
		case "confirm":
			if pending := ui.takeReview(id, form.Get("review_id")); pending != nil && time.Now().Before(pending.Expires) {
				_, err := ui.controller.call(ctx, pending.Operation)
				if err != nil {
					p.Error = err.Error()
				} else {
					p.Message = "Änderung gespeichert."
				}
			} else {
				p.Error = "Vorschau ist abgelaufen. Bitte erneut prüfen."
			}
		case "cancel":
			ui.takeReview(id, form.Get("review_id"))
			p.Message = "Vorschau verworfen."
		case "doctor":
			_, err := ui.controller.call(ctx, Operation{Action: "route.doctor", ID: form.Get("id")})
			if err != nil {
				p.Error = err.Error()
			} else {
				p.Message = "Prüfergebnisse aktualisiert."
			}
		default:
			p.Error = "Unbekannte Aktion."
		}
		if refreshed, err := ui.controller.call(ctx, Operation{Action: "status"}); err == nil {
			snap = refreshed.Snapshot
		}
	}
	p.Snapshot = snap
	p.EditSpec = RouteSpec{Access: "protected", User: "demo"}
	if edit, ok := snap.Routes[r.URL.Query().Get("edit")]; ok {
		p.Edit = edit
		for _, rev := range []*Revision{edit.Pending, edit.Active, edit.Disabled} {
			if rev != nil {
				p.EditSpec = rev.RouteSpec
				break
			}
		}
	}
	for _, site := range p.Snapshot.Sites {
		if !site.Revoked {
			p.SiteCount++
			if p.Snapshot.Handshakes[site.ID].IsZero() {
				p.PendingCount++
			}
		}
	}
	for _, r := range p.Snapshot.Routes {
		if r.Active != nil {
			p.ActiveCount++
		}
		if r.Pending != nil {
			p.PendingCount++
		}
	}
	p.PendingCount += len(p.Snapshot.Cleanup)
	renderWeb(w, p, http.StatusOK)
}

func (ui *webUI) makeReview(r *http.Request, snap *Snapshot, op Operation) (*review, error) {
	nonce, err := token()
	if err != nil {
		return nil, errors.New("Vorschau konnte nicht erstellt werden")
	}
	p := &review{Operation: op, Nonce: nonce, Expires: time.Now().Add(10 * time.Minute)}
	switch op.Action {
	case "route.stage":
		if op.Spec.Access = r.PostForm.Get("access"); op.Spec.Access != "protected" && op.Spec.Access != "public" {
			return nil, errors.New("Zugriffsmodus auswählen")
		}
		op.Spec.Site = r.PostForm.Get("site")
		op.Spec.Upstream = r.PostForm.Get("upstream")
		op.Spec.User = r.PostForm.Get("user")
		op.Spec.CA = r.PostForm.Get("ca")
		if cleartext := []byte(r.PostForm.Get("route_password")); len(cleartext) != 0 && op.Spec.Access == "protected" {
			r.PostForm.Del("route_password")
			var err error
			op.Spec.Hash, err = passwordHash(cleartext)
			clear(cleartext)
			if err != nil {
				return nil, err
			}
		}
		result, err := ui.controller.call(r.Context(), Operation{Action: "route.preview", ID: op.ID, Spec: op.Spec})
		if err != nil {
			return nil, err
		}
		if result.Version != op.Version {
			return nil, errConflict
		}
		p.Operation, p.Candidate = op, result.Spec
		p.Host, p.Route = op.ID+"."+snap.Gateway.Domain, snap.Routes[op.ID]
	case "route.activate", "route.enable", "route.disable", "route.remove":
		route, ok := snap.Routes[op.ID]
		if !ok {
			return nil, errors.New("Route nicht gefunden")
		}
		p.Host, p.Route = route.Host, route
	case "site.revoke":
		result, err := ui.controller.call(r.Context(), Operation{Action: "site.affected", ID: op.ID})
		if err != nil {
			return nil, err
		}
		p.Operation.Version = result.Version
		p.Affected = result.Affected
	case "site.add", "site.register", "cleanup.ack":
	default:
		return nil, errors.New("unbekannte Änderung")
	}
	return p, nil
}

func (ui *webUI) setReview(id string, candidate *review) {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	if session, ok := ui.sessions[id]; ok {
		session.review = candidate
		ui.sessions[id] = session
	}
}

func (ui *webUI) takeReview(id string, nonce string) *review {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	s, ok := ui.sessions[id]
	if !ok || s.review == nil || s.review.Nonce != nonce {
		return nil
	}
	previous := s.review
	s.review = nil
	ui.sessions[id] = s
	return previous
}
