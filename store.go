package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

type Runtime interface {
	Apply(previous, candidate State) error
	Recover(State) error
	Handshakes(context.Context) (map[string]time.Time, error)
	Diagnose(context.Context, State, Route, Revision) map[string]error
}

type Operation struct {
	Action, ID, Name, Key string
	Version               uint64
	Spec                  RouteSpec
}

type Result struct {
	Snapshot *Snapshot        `json:",omitempty"`
	Spec     *RouteSpec       `json:",omitempty"`
	Checks   map[string]Check `json:",omitempty"`
	Affected []string         `json:",omitempty"`
	Version  uint64           `json:",omitempty"`
	Error    string           `json:",omitempty"`
}

type Store struct {
	mu        sync.Mutex
	path      string
	state     State
	runtime   Runtime
	audit     io.Writer
	unhealthy bool
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".relay42-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func saveJSON(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, append(data, '\n'), mode)
}

func loadJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("ungültige lokale JSON-Datei %s", filepath.Base(path))
	}
	return nil
}

func cloneState(state State) State {
	data, err := json.Marshal(state)
	if err != nil {
		panic(err)
	}
	var copy State
	if err := json.Unmarshal(data, &copy); err != nil {
		panic(err)
	}
	return copy
}

func (s *Store) snapshot(ctx context.Context) Result {
	s.mu.Lock()
	state := cloneState(s.state)
	s.mu.Unlock()
	snap := Snapshot{State: state, Handshakes: map[string]time.Time{}}
	for _, route := range snap.Routes {
		for _, rev := range []*Revision{route.Active, route.Pending, route.Disabled} {
			if rev != nil {
				rev.Hash = ""
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	byKey, err := s.runtime.Handshakes(ctx)
	if err != nil {
		snap.HandshakeError = err.Error()
	}
	for _, site := range snap.Sites {
		snap.Handshakes[site.ID] = byKey[site.PublicKey]
		site.RevokedKeyFingerprint = ""
		snap.Sites[site.ID] = site
	}
	return Result{Snapshot: &snap, Version: state.Version}
}

func (s *Store) run(ctx context.Context, op Operation) (result Result) {
	if op.Action == "status" {
		return s.snapshot(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch op.Action {
	case "route.preview":
		spec, err := s.state.validateSpec(op.ID, op.Spec)
		spec.Hash = ""
		return withError(Result{Spec: &spec, Version: s.state.Version}, err)
	case "site.affected":
		if _, ok := s.state.Sites[op.ID]; !ok {
			return withError(Result{}, errors.New("Standort nicht gefunden"))
		}
		results := []string{}
		for _, r := range s.state.Routes {
			if refers(r, op.ID) {
				results = append(results, r.Host)
			}
		}
		slices.Sort(results)
		return Result{Affected: results, Version: s.state.Version}
	case "route.doctor":
		return s.diagnose(ctx, op.ID, false)
	}
	actions := []string{"site.add", "site.register", "site.revoke", "route.stage", "route.activate",
		"route.disable", "route.remove", "route.enable", "cleanup.ack"}
	if !slices.Contains(actions, op.Action) {
		return withError(Result{}, errors.New("unbekannte Operation"))
	}
	defer func() {
		entry := struct {
			Time                   time.Time
			Action, Target, Result string
		}{time.Now().UTC(), op.Action, "(ungültig)", "ok"}
		if labelPattern.MatchString(op.ID) || revPattern.MatchString(op.ID) {
			entry.Target = op.ID
		}
		if result.Error != "" {
			entry.Result = "fehlgeschlagen"
		}
		if s.audit != nil {
			if err := json.NewEncoder(s.audit).Encode(entry); err != nil {
				fmt.Fprintln(os.Stderr, "RELAY-42: Auditdatei nicht beschreibbar")
			}
		}
	}()
	if s.unhealthy {
		return withError(Result{}, errors.New("Wiederherstellung fehlgeschlagen. Broker nach Fehlerbehebung neu starten"))
	}
	if op.Version != s.state.Version {
		return withError(Result{}, errConflict)
	}
	if op.Action == "route.activate" {
		return s.diagnose(ctx, op.ID, true)
	}
	next := cloneState(s.state)
	if err := next.change(op); err != nil {
		return withError(Result{}, err)
	}
	return withError(Result{}, s.commit(next))
}

func withError(r Result, err error) Result {
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

func (s *Store) commit(next State) error {
	next.Version++
	if err := s.runtime.Apply(s.state, next); err != nil {
		if errors.Is(err, errRecovery) {
			s.unhealthy = true
		}
		return err
	}
	if err := saveJSON(s.path, next, 0600); err != nil {
		// The rename may have succeeded before a directory sync failed.
		if restore := saveJSON(s.path, s.state, 0600); restore != nil {
			s.unhealthy = true
		}
		if restore := s.runtime.Recover(s.state); restore != nil {
			s.unhealthy = true
		}
		return errors.New("Zustand konnte nicht dauerhaft gespeichert werden")
	}
	s.state = next
	return nil
}

func (s *Store) diagnose(ctx context.Context, id string, activate bool) Result {
	r, ok := s.state.Routes[id]
	if !ok {
		return withError(Result{}, errors.New("Route nicht gefunden"))
	}
	rev := r.Pending
	if rev == nil && !activate {
		rev = r.Active
	}
	if rev == nil {
		return withError(Result{}, errors.New("keine eingerichtete oder ausstehende Routenversion"))
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	next := cloneState(s.state)
	checks := next.Checks[id]
	if checks == nil {
		checks = map[string]Check{}
		next.Checks[id] = checks
	}
	for name, err := range s.runtime.Diagnose(ctx, next, r, *rev) {
		check := Check{At: time.Now().UTC(), SuccessAt: checks[name].SuccessAt, OK: err == nil,
			Message: "OK", Revision: rev.ID}
		if err == nil {
			check.SuccessAt = check.At
		} else {
			check.Message = err.Error()
		}
		checks[name] = check
	}
	result := Result{Checks: checks}
	if err := saveJSON(s.path, next, 0600); err != nil {
		return withError(result, errors.New("Prüfergebnis konnte nicht gespeichert werden"))
	}
	s.state = next
	if !activate {
		return result
	}
	for _, step := range []string{"WireGuard", "Connector-Listener", "Upstream", "Caddy"} {
		if !checks[step].OK {
			return withError(result, fmt.Errorf("%s: %s", step, checks[step].Message))
		}
	}
	next = cloneState(s.state)
	next.addCleanup(r, r.Active)
	r.Active, r.Pending, r.Disabled = r.Pending, nil, nil
	next.Routes[id] = r
	return withError(result, s.commit(next))
}

func (s State) validateSpec(id string, spec RouteSpec) (RouteSpec, error) {
	if !labelPattern.MatchString(id) || len(id)+1+len(s.Gateway.Domain) > 253 {
		return spec, errors.New("ungültige Subdomain")
	}
	site, ok := s.Sites[spec.Site]
	if !ok || site.Revoked {
		return spec, errors.New("aktiver Standort erforderlich")
	}
	upstream, err := checkUpstream(spec.Upstream, s.Gateway.prefix())
	if err != nil {
		return spec, err
	}
	spec.Upstream = upstream.String()
	if spec.CA != "" && (upstream.Scheme != "https" || !labelPattern.MatchString(spec.CA)) {
		return spec, errors.New("interne CA benötigt HTTPS und eine technische Kennung")
	}
	if spec.Access == "" {
		spec.Access = "protected"
	}
	switch spec.Access {
	case "protected":
		if !userPattern.MatchString(spec.User) {
			return spec, errors.New("ungültiger Basic-Auth-Benutzername")
		}
		if spec.Hash == "" {
			r := s.Routes[id]
			for _, rev := range []*Revision{r.Pending, r.Active, r.Disabled} {
				if rev != nil && rev.Access == "protected" && rev.User == spec.User {
					spec.Hash = rev.Hash
					break
				}
			}
		}
		if !hashPattern.MatchString(spec.Hash) {
			return spec, errors.New("für den geschützten Zugriff ist ein neues Passwort erforderlich")
		}
	case "public":
		spec.User, spec.Hash = "", ""
	default:
		return spec, errors.New("unbekannter Zugriffsmodus")
	}
	return spec, nil
}

func (s *State) change(op Operation) error {
	switch op.Action {
	case "site.add":
		if !labelPattern.MatchString(op.ID) || strings.TrimSpace(op.Name) != op.Name || len(op.Name) == 0 ||
			len(op.Name) > 80 || strings.IndexFunc(op.Name, unicode.IsControl) >= 0 {
			return errors.New("ungültige Standortkennung oder ungültiger Anzeigename")
		}
		if _, ok := s.Sites[op.ID]; ok {
			return errors.New("Standortkennung bereits vergeben")
		}
		prefix := s.Gateway.prefix()
		if s.NextAddress >= uint32(1)<<(32-prefix.Bits())-1 {
			return errors.New("Tunnelnetz hat keine freien Adressen")
		}
		var address [4]byte
		binary.BigEndian.PutUint32(address[:], binary.BigEndian.Uint32(prefix.Addr().AsSlice())+s.NextAddress)
		s.Sites[op.ID] = Site{ID: op.ID, Name: op.Name, IP: netip.AddrFrom4(address).String()}
		s.NextAddress++
	case "site.register", "site.revoke":
		site, ok := s.Sites[op.ID]
		if !ok || site.Revoked {
			return errors.New("aktiver Standort nicht gefunden")
		}
		if op.Action == "site.register" {
			if !publicKey(op.Key) || op.Key == s.PublicKey {
				return errors.New("ungültiger öffentlicher WireGuard-Schlüssel")
			}
			if site.PublicKey == op.Key {
				return nil
			}
			if site.PublicKey != "" {
				return errors.New("Standort bereits registriert. Für eine Rotation den alten Standort widerrufen und neu registrieren")
			}
			fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(op.Key)))
			for _, peer := range s.Sites {
				if peer.PublicKey == op.Key || peer.RevokedKeyFingerprint == fingerprint {
					return errors.New("WireGuard-Schlüssel wurde bereits registriert")
				}
			}
			site.PublicKey = op.Key
		} else {
			site.Revoked = true
			if site.PublicKey != "" {
				site.RevokedKeyFingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(site.PublicKey)))
				site.PublicKey = ""
			}
			for id, route := range s.Routes {
				if route.Active != nil && route.Active.Site == op.ID {
					s.addCleanup(route, route.Active)
					route.Disabled, route.Active = route.Active, nil
				}
				if route.Pending != nil && route.Pending.Site == op.ID {
					s.addCleanup(route, route.Pending)
					if route.Active == nil {
						route.Disabled = route.Pending
					}
					route.Pending = nil
				}
				s.Routes[id] = route
			}
		}
		s.Sites[op.ID] = site
	case "route.stage", "route.enable":
		r, found := s.Routes[op.ID]
		if op.Action == "route.enable" {
			if !found || r.Disabled == nil || r.Active != nil || r.Pending != nil {
				return errors.New("keine deaktivierte Route gefunden")
			}
			op.Spec = r.Disabled.RouteSpec
		}
		spec, err := s.validateSpec(op.ID, op.Spec)
		if err != nil {
			return err
		}
		if r.Pending != nil && r.Pending.RouteSpec == spec {
			return nil
		}
		if s.NextPort > lastPort {
			return errors.New("keine neuen Listener-Ports verfügbar")
		}
		id, err := token()
		if err != nil {
			return errors.New("Routenversion konnte nicht erzeugt werden")
		}
		s.addCleanup(r, r.Pending)
		r.Label, r.Host = op.ID, op.ID+"."+s.Gateway.Domain
		r.Pending = &Revision{ID: id, Port: s.NextPort, RouteSpec: spec}
		s.NextPort++
		s.Routes[op.ID] = r
	case "route.disable", "route.remove":
		r, ok := s.Routes[op.ID]
		if !ok {
			return errors.New("Route nicht gefunden")
		}
		s.addCleanup(r, r.Active)
		s.addCleanup(r, r.Pending)
		if op.Action == "route.remove" {
			delete(s.Routes, op.ID)
			delete(s.Checks, op.ID)
		} else {
			if r.Active != nil {
				r.Disabled = r.Active
			} else if r.Pending != nil {
				r.Disabled = r.Pending
			}
			r.Active, r.Pending = nil, nil
			s.Routes[op.ID] = r
		}
	case "cleanup.ack":
		if _, ok := s.Cleanup[op.ID]; !ok {
			return errors.New("Einrichtungsschritt nicht gefunden")
		}
		delete(s.Cleanup, op.ID)
	}
	return nil
}

func (s *State) addCleanup(r Route, rev *Revision) {
	if rev != nil {
		s.Cleanup[rev.ID] = Cleanup{Site: rev.Site, Host: r.Host, ID: rev.ID}
	}
}

func refers(r Route, site string) bool {
	return r.Active != nil && r.Active.Site == site ||
		r.Pending != nil && r.Pending.Site == site ||
		r.Disabled != nil && r.Disabled.Site == site
}

func decodeJSON(r io.Reader, value any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("unerwartete Daten nach JSON")
	}
	return nil
}

func jsonBytes(v any) *bytes.Reader {
	data, _ := json.Marshal(v)
	return bytes.NewReader(data)
}
