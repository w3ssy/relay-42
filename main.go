package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

type Controller interface {
	call(context.Context, Operation) (Result, error)
}

type brokerClient struct{ http *http.Client }

func localController(socket string) brokerClient {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}}
	return brokerClient{&http.Client{Transport: transport, Timeout: 100 * time.Second}}
}

func (b brokerClient) call(ctx context.Context, op Operation) (Result, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://relay42.local/operation", jsonBytes(op))
	req.Header.Set("Content-Type", "application/json")
	res, err := b.http.Do(req)
	if err != nil {
		return Result{}, errors.New("lokaler Gateway-Broker nicht erreichbar. Dienst und Socket-Rechte prüfen")
	}
	defer res.Body.Close()
	var result Result
	if err := decodeJSON(io.LimitReader(res.Body, 16<<20), &result); err != nil {
		return Result{}, errors.New("Gateway-Broker hat ungültig geantwortet")
	}
	if result.Error != "" {
		return result, errors.New(result.Error)
	}
	return result, nil
}

func brokerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/operation" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		var operation Operation
		if err := decodeJSON(http.MaxBytesReader(w, r.Body, 8192), &operation); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(Result{Error: "ungültige Broker-Anfrage"})
			return
		}
		json.NewEncoder(w).Encode(s.run(r.Context(), operation))
	})
}

func quietHTTPLog() *log.Logger { return log.New(io.Discard, "", 0) }

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unerwartete zusätzliche Argumente")
	}
	return nil
}

func readPassword(stdin bool, prompt string) (string, error) {
	var secret []byte
	var err error
	fd := int(os.Stdin.Fd())
	if stdin {
		secret, err = io.ReadAll(io.LimitReader(os.Stdin, 75))
		secret = []byte(strings.TrimSuffix(strings.TrimSuffix(string(secret), "\n"), "\r"))
	} else {
		if !term.IsTerminal(fd) {
			return "", errors.New("Passwort benötigt ein Terminal oder --password-stdin")
		}
		fmt.Fprint(os.Stderr, prompt+" (Eingabe verborgen) ")
		secret, err = term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		return "", errors.New("Passwort konnte nicht gelesen werden")
	}
	defer clear(secret)
	return passwordHash(secret)
}

func confirm(yes bool) error {
	if yes {
		return nil
	}
	fmt.Fprint(os.Stderr, "Anwenden? [ja/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "ja" {
		return errors.New("Vorgang abgebrochen")
	}
	return nil
}

const help = `RELAY-42

  relay42 status [--json]
  relay42 site add --id outpost-01 --name 'Outpost 01'
  relay42 site register --id outpost-01 --key PUBLIC_KEY
  relay42 site list
  relay42 site revoke --id outpost-01 [--yes]
  relay42 route add|edit --subdomain demo --site outpost-01 --upstream http://127.0.0.1:8080 [--access protected|public] [--user demo] [--ca ca-id] [--yes]
  relay42 route activate|enable|disable|remove --subdomain demo [--yes]
  relay42 route list
  relay42 doctor [--subdomain demo]
  relay42 cleanup ack --revision REVISION [--yes]
  relay42 preflight
  relay42 gateway init|password --help
  relay42 connector init|apply|remove --help
`

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "RELAY-42:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(help)
		return nil
	}
	switch args[0] {
	case "gateway", "connector", "preflight", "prepare", "broker", "serve-listener":
		return runHost(args)
	}
	socket := os.Getenv("RELAY42_SOCKET")
	if socket == "" {
		socket = defaultSocket
	}
	ctl := localController(socket)
	if args[0] == "web" {
		return serveWeb(ctl, adminHashPath)
	}
	return runCLI(ctl, args)
}

func runCLI(ctl Controller, args []string) error {
	ctx := context.Background()
	switch args[0] {
	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Status als JSON ausgeben")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		result, err := ctl.call(ctx, Operation{Action: "status"})
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(result.Snapshot)
		}
		printSites(result.Snapshot)
		if result.Snapshot.HandshakeError != "" {
			fmt.Println(result.Snapshot.HandshakeError)
		}
		printRoutes(result.Snapshot)
		return nil
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		id := fs.String("subdomain", "", "konfigurierte Subdomain")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		if *id != "" {
			result, err := ctl.call(ctx, Operation{Action: "route.doctor", ID: *id})
			printChecks(result.Checks)
			if err == nil && failedChecks(result.Checks) {
				return errors.New("mindestens ein Prüfschritt ist fehlgeschlagen")
			}
			return err
		}
		result, err := ctl.call(ctx, Operation{Action: "status"})
		if err != nil {
			return err
		}
		printSites(result.Snapshot)
		failed := result.Snapshot.HandshakeError != ""
		if failed {
			fmt.Println(result.Snapshot.HandshakeError)
		}
		for _, id := range orderedKeys(result.Snapshot.Routes) {
			r := result.Snapshot.Routes[id]
			if r.Active == nil && r.Pending == nil {
				continue
			}
			fmt.Println(r.Host)
			checked, err := ctl.call(ctx, Operation{Action: "route.doctor", ID: id})
			if err != nil {
				return err
			}
			printChecks(checked.Checks)
			failed = failed || failedChecks(checked.Checks)
		}
		if failed {
			return errors.New("mindestens ein Prüfschritt ist fehlgeschlagen")
		}
		return nil
	case "site", "route", "cleanup":
		if len(args) < 2 {
			return errors.New("Unterbefehl fehlt")
		}
		return managementCLI(ctx, ctl, args)
	default:
		return errors.New("unbekannter Befehl; relay42 --help zeigt die Befehle")
	}
}

func managementCLI(ctx context.Context, ctl Controller, args []string) error {
	action := args[0] + "." + args[1]
	switch action {
	case "site.list", "route.list":
		if len(args) != 2 {
			return errors.New("unerwartete Argumente")
		}
		result, err := ctl.call(ctx, Operation{Action: "status"})
		if err != nil {
			return err
		}
		if action == "site.list" {
			printSites(result.Snapshot)
		} else {
			printRoutes(result.Snapshot)
		}
		return nil
	case "site.add", "site.register", "site.revoke", "route.add", "route.edit", "route.activate",
		"route.enable", "route.disable", "route.remove", "cleanup.ack":
	default:
		return errors.New("unbekannter Unterbefehl")
	}
	op := Operation{Action: action}
	staging := action == "route.add" || action == "route.edit"
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	idFlag := "id"
	if args[0] == "route" {
		idFlag = "subdomain"
	} else if args[0] == "cleanup" {
		idFlag = "revision"
	}
	fs.StringVar(&op.ID, idFlag, "", "technische Kennung")
	yes := fs.Bool("yes", false, "Änderung bestätigen")
	var secretInput, newPassword bool
	if action == "site.add" {
		fs.StringVar(&op.Name, "name", "", "Anzeigename")
	}
	if action == "site.register" {
		fs.StringVar(&op.Key, "key", "", "öffentlicher Connector-Schlüssel")
	}
	if staging {
		fs.StringVar(&op.Spec.Site, "site", "", "Standortkennung")
		fs.StringVar(&op.Spec.Upstream, "upstream", "", "Upstream-Origin")
		fs.StringVar(&op.Spec.Access, "access", "protected", "protected oder public")
		fs.StringVar(&op.Spec.User, "user", "demo", "Basic-Auth-Benutzername")
		fs.StringVar(&op.Spec.CA, "ca", "", "lokale interne CA")
		fs.BoolVar(&secretInput, "password-stdin", false, "neues Passwort von stdin lesen; benötigt --yes")
		fs.BoolVar(&newPassword, "new-password", false, "neues Passwort setzen")
	}
	if err := parseFlags(fs, args[2:]); err != nil {
		return err
	}
	if op.ID == "" {
		return fmt.Errorf("--%s fehlt", idFlag)
	}
	result, err := ctl.call(ctx, Operation{Action: "status"})
	if err != nil {
		return err
	}
	snap := result.Snapshot
	op.Version = snap.Version
	if staging {
		existing, found := snap.Routes[op.ID]
		if found != (action == "route.edit") {
			return errors.New("route add legt eine neue Route an; route edit benötigt eine bestehende Route")
		}
		if secretInput && !*yes {
			return errors.New("--password-stdin benötigt --yes")
		}
		if op.Spec.Access == "protected" {
			previousUser := ""
			for _, rev := range []*Revision{existing.Pending, existing.Active, existing.Disabled} {
				if rev != nil && rev.Access == "protected" && rev.User == op.Spec.User {
					previousUser = rev.User
					break
				}
			}
			if secretInput || newPassword || previousUser == "" {
				op.Spec.Hash, err = readPassword(secretInput, "Passwort für die Route")
				if err != nil {
					return err
				}
			}
		}
		preview, err := ctl.call(ctx, Operation{Action: "route.preview", ID: op.ID, Spec: op.Spec})
		if err != nil {
			return err
		}
		if preview.Version != op.Version {
			return errConflict
		}
		printRouteChange(existing, op.ID+"."+snap.Gateway.Domain, *preview.Spec, op.Spec.Hash != "")
		op.Action = "route.stage"
	} else if action == "site.revoke" {
		affected, err := ctl.call(ctx, Operation{Action: "site.affected", ID: op.ID})
		if err != nil {
			return err
		}
		op.Version = affected.Version
		fmt.Printf("Widerruf %s. Betroffene Routen: %s\n", op.ID, strings.Join(affected.Affected, ", "))
	} else if args[0] == "route" {
		route, ok := snap.Routes[op.ID]
		if !ok {
			return errors.New("Route nicht gefunden")
		}
		fmt.Printf("%s | %s\n", route.Host, actionTitle(op.Action))
		if route.Active != nil {
			fmt.Println("Aktiv:", describeSpec(route.Active.RouteSpec))
		}
		if route.Pending != nil {
			fmt.Println("Ausstehend:", describeSpec(route.Pending.RouteSpec))
		}
	}
	if action != "site.add" && action != "site.register" {
		if err := confirm(*yes); err != nil {
			return err
		}
	}
	applied, err := ctl.call(ctx, op)
	printChecks(applied.Checks)
	if err != nil {
		return err
	}
	fmt.Println("Änderung gespeichert.")
	result, err = ctl.call(ctx, Operation{Action: "status"})
	if err != nil {
		return err
	}
	if action == "site.add" || action == "site.register" {
		site := result.Snapshot.Sites[op.ID]
		fmt.Println(site.Name, site.IP, siteStatus(site, result.Snapshot.Handshakes[op.ID]))
		if site.PublicKey == "" {
			fmt.Println(result.Snapshot.Gateway.connectorInit(site, result.Snapshot.PublicKey))
		}
	} else if r := result.Snapshot.Routes[op.ID]; strings.HasPrefix(action, "route.") && r.Pending != nil {
		fmt.Println("Einrichtung ausstehend. Auf", r.Pending.Site, "ausführen")
		fmt.Println(r.Pending.connectorApply())
		fmt.Println("Danach am Gateway: relay42 route activate --subdomain " + r.Label)
	}
	for _, item := range result.Snapshot.Cleanup {
		if item.Site == op.ID || item.Host == op.ID+"."+result.Snapshot.Gateway.Domain {
			fmt.Printf("Auf %s ausführen: %s\n", item.Site, item.command())
			fmt.Printf("Danach am Gateway bestätigen: relay42 cleanup ack --revision %s\n", item.ID)
		}
	}
	return nil
}

func timestamp(t time.Time) string {
	if t.IsZero() {
		return "noch nie"
	}
	return t.UTC().Format("02.01.2006 15:04:05 UTC")
}

func siteStatus(s Site, time time.Time) string {
	switch {
	case s.Revoked:
		return "Widerrufen"
	case s.PublicKey == "":
		return "Öffentlicher Schlüssel fehlt"
	case time.IsZero():
		return "Erster Handshake ausstehend"
	default:
		return "Registriert"
	}
}

func printSites(s *Snapshot) {
	for _, id := range orderedKeys(s.Sites) {
		site := s.Sites[id]
		fmt.Printf("%s | %s | %s | %s | Handshake %s\n", id, site.Name, site.IP,
			siteStatus(site, s.Handshakes[id]), timestamp(s.Handshakes[id]))
		if !site.Revoked && site.PublicKey == "" {
			fmt.Println(s.Gateway.connectorInit(site, s.PublicKey))
		}
	}
}

func routeStatus(r Route) string {
	switch {
	case r.Active != nil && r.Pending != nil:
		return "Aktiv · Änderung ausstehend"
	case r.Active != nil:
		return "Aktiv"
	case r.Pending != nil:
		return "Einrichtung ausstehend"
	default:
		return "Deaktiviert"
	}
}

func printRoutes(s *Snapshot) {
	for _, id := range orderedKeys(s.Routes) {
		r := s.Routes[id]
		fmt.Printf("%s | %s\n", r.Host, routeStatus(r))
		if r.Active != nil {
			fmt.Println("Aktiv:", describeSpec(r.Active.RouteSpec))
		}
		if r.Pending != nil {
			fmt.Println("Ausstehend:", describeSpec(r.Pending.RouteSpec))
			fmt.Println(r.Pending.connectorApply())
		}
		if check, ok := s.Checks[id]["Upstream"]; ok {
			fmt.Printf("Letzte Erreichbarkeitsprüfung: %s · %s\n", check.Message, timestamp(check.At))
		}
	}
	for _, id := range orderedKeys(s.Cleanup) {
		item := s.Cleanup[id]
		fmt.Printf("%s | Einrichtung ausstehend (%s): %s\n", item.Host, item.Site, item.command())
	}
}

func accessText(s RouteSpec) string {
	if s.Access == "public" {
		return "Öffentlich"
	}
	return "Geschützt (" + s.User + ")"
}

func describeSpec(s RouteSpec) string {
	description := s.Site + " | " + s.Upstream + " | " + accessText(s)
	if s.CA != "" {
		description += " | CA " + s.CA
	}
	return description
}

func printRouteChange(existing Route, host string, candidate RouteSpec, password bool) {
	fmt.Println(host)
	for i, rev := range []*Revision{existing.Active, existing.Pending, existing.Disabled} {
		if rev != nil {
			fmt.Println([]string{"Aktiv:", "Ausstehend:", "Deaktiviert:"}[i], describeSpec(rev.RouteSpec))
		}
	}
	fmt.Println("Neu:", describeSpec(candidate))
	if password {
		fmt.Println("Neues Passwort wird übernommen.")
	}
}

var checkNames = []string{"DNS", "WireGuard", "Connector-Listener", "Upstream", "Caddy"}

func failedChecks(checks map[string]Check) bool {
	for _, check := range checks {
		if !check.OK {
			return true
		}
	}
	return false
}

func printChecks(checks map[string]Check) {
	for _, step := range checkNames {
		if check, found := checks[step]; found {
			fmt.Printf("%s | %s | %s | letzter Erfolg %s\n", step, check.Message, timestamp(check.At), timestamp(check.SuccessAt))
		}
	}
}

func actionTitle(action string) string {
	return map[string]string{
		"site.add": "Standort anlegen", "site.register": "Schlüssel übernehmen", "site.revoke": "Standort widerrufen",
		"route.stage": "Änderung vorbereiten", "route.activate": "Prüfen und aktivieren", "route.enable": "Erneut einrichten",
		"route.disable": "Deaktivieren", "route.remove": "Entfernen", "cleanup.ack": "Bereinigung bestätigen",
	}[action]
}

func publicURL(g Gateway, host string) string {
	if g.HTTPSPort != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(g.HTTPSPort))
	}
	return "https://" + host
}
