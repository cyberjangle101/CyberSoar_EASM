package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

// The supplier watch list: organisations you depend on. Their names are compared, on this
// machine, with the ransomware claims already downloaded (threat.go). Suppliers are not yours
// to test, so nothing here ever contacts or scans one, and they raise events, not findings:
// they must not change your own scores and reports.

const (
	maxSuppliers     = 500
	supplierKind     = "supplier-claim" // event kind
	supplierInterval = time.Hour        // the claims list itself is downloaded less often (feedRefresh)
)

// Supplier is one organisation on the watch list.
type Supplier struct {
	ID      int64           `json:"id"`
	Name    string          `json:"name"`
	Domain  string          `json:"domain"` // optional; makes matching certain
	Added   string          `json:"added"`
	AddedBy string          `json:"-"`
	Claims  []SupplierClaim `json:"claims"`
}

// SupplierClaim is a ransomware claim about a supplier. It is kept after the public list drops it.
type SupplierClaim struct {
	Key    string `json:"-"`
	Group  string `json:"group"`
	Victim string `json:"victim"`
	Date   string `json:"date"`
	How    string `json:"matched_by"` // domain, mention or name
	Found  string `json:"found"`
	SeenBy string `json:"reviewed_by"` // "" until somebody looked into it
	SeenAt string `json:"reviewed_at"`
}

// Open counts the claims nobody has reviewed.
func (s *Supplier) Open() int {
	n := 0
	for _, c := range s.Claims {
		if c.SeenBy == "" {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- input

var tldRe = regexp.MustCompile(`\.(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$`)

// supplierDomain reads a domain or web address and returns the registered domain ("" = not one).
func supplierDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	}
	h := cleanHost(strings.TrimSuffix(s, "/"))
	if h == "" || net4or6(h) || !tldRe.MatchString(h) {
		return ""
	}
	reg, _ := registrableOf(h)
	return reg
}

// parseSuppliers reads one supplier per line: a name, a domain, or "name, domain". Commas,
// semicolons and tabs all separate, so rows can be pasted from a spreadsheet.
func parseSuppliers(text string) (out []Supplier, bad []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", "\n"), "\n") {
		line = strings.Trim(strings.ReplaceAll(line, `"`, ""), " \t,;")
		if line == "" {
			continue
		}
		var sp Supplier
		if i := strings.LastIndexAny(line, ",;\t"); i > 0 {
			if d := supplierDomain(line[i+1:]); d != "" {
				line, sp.Domain = line[:i], d
			}
		} else {
			sp.Domain = supplierDomain(line)
		}
		sp.Name = threatText(strings.Trim(line, " \t,;"), 100)
		if sp.Name == "" || len(sp.words()) == 0 && sp.Domain == "" { // "The Group Ltd" says nothing about which company
			bad = append(bad, threatText(line, 60))
			continue
		}
		if k := strings.ToLower(sp.Name); !seen[k] {
			seen[k] = true
			out = append(out, sp)
		}
	}
	return out, bad
}

// words are what a victim's whole name is compared with.
func (s *Supplier) words() []string {
	var w []string
	if n := companyName(s.Name); len([]rune(n)) >= 2 {
		w = append(w, n)
	}
	if l, _, ok := splitRegistrable(s.Domain); ok {
		if l = strings.ReplaceAll(l, "-", ""); len(l) >= brandMinWord {
			w = append(w, l)
		}
	}
	return dedupe(w)
}

// matchSuppliers finds the claims about each supplier. Claims already known are included.
func matchSuppliers(list []Supplier, claims []RansomClaim, now string) map[int64][]SupplierClaim {
	out := map[int64][]SupplierClaim{}
	for i := range list {
		sp := &list[i]
		words := sp.words()
		for _, c := range claims {
			if how := matchClaim(c, sp.Domain, words); how != "" {
				out[sp.ID] = append(out[sp.ID], SupplierClaim{Key: c.key(), Group: c.Group, Victim: c.Victim, Date: c.Date, How: how, Found: now})
			}
		}
	}
	return out
}

func (c SupplierClaim) severity() string {
	if c.How == claimByName {
		return "medium"
	}
	return "high"
}

// Why explains the match.
func (c SupplierClaim) Why() string {
	switch c.How {
	case claimByDomain:
		return "The post names their domain as the victim."
	case claimByMention:
		return "The text of the post names their domain, so they may be the victim, or a customer or supplier of it."
	}
	return "It matches by name only, so it may be another organisation with the same name."
}

// ---------------------------------------------------------------- store

// AddSuppliers puts suppliers on the list and returns the new ones, with their ids.
func (s *Store) AddSuppliers(list []Supplier, by string) ([]Supplier, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM suppliers`).Scan(&n); err != nil {
		return nil, err
	}
	var added []Supplier
	for _, sp := range list {
		sp.Added, sp.AddedBy = nowUTC(), by
		res, err := tx.Exec(`INSERT OR IGNORE INTO suppliers(name,domain,added,added_by) VALUES(?,?,?,?)`, sp.Name, sp.Domain, sp.Added, by)
		if err != nil {
			return nil, err
		}
		if c, _ := res.RowsAffected(); c == 0 {
			continue
		}
		if sp.ID, err = res.LastInsertId(); err != nil {
			return nil, err
		}
		added = append(added, sp)
	}
	if n+len(added) > maxSuppliers {
		return nil, fmt.Errorf("the list holds at most %d suppliers; nothing was added", maxSuppliers)
	}
	return added, tx.Commit()
}

// ListSuppliers returns the watch list: unreviewed claims first, then by name.
func (s *Store) ListSuppliers() ([]Supplier, error) {
	rows, err := s.db.Query(`SELECT s.id, s.name, s.domain, s.added, s.added_by, COALESCE(c.key,''), COALESCE(c.grp,''), COALESCE(c.victim,''),
		COALESCE(c.posted,''), COALESCE(c.how,''), COALESCE(c.found,''), COALESCE(c.seen_by,''), COALESCE(c.seen_at,'')
		FROM suppliers s LEFT JOIN supplier_claims c ON c.supplier_id=s.id ORDER BY s.id, c.posted DESC, c.key`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Supplier{}
	for rows.Next() {
		var sp Supplier
		var c SupplierClaim
		if err := rows.Scan(&sp.ID, &sp.Name, &sp.Domain, &sp.Added, &sp.AddedBy, &c.Key, &c.Group, &c.Victim, &c.Date, &c.How, &c.Found, &c.SeenBy, &c.SeenAt); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != sp.ID {
			sp.Claims = []SupplierClaim{}
			out = append(out, sp)
		}
		if c.Key != "" {
			last := &out[len(out)-1]
			last.Claims = append(last.Claims, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := out[i].Open() > 0, out[j].Open() > 0; a != b {
			return a
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, rows.Err()
}

// DeleteSupplier takes a supplier off the list, with its claims, and returns its name.
func (s *Store) DeleteSupplier(id int64) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	if err := tx.QueryRow(`SELECT name FROM suppliers WHERE id=?`, id).Scan(&name); err != nil {
		return "", err
	}
	for _, q := range []string{`DELETE FROM supplier_claims WHERE supplier_id=?`, `DELETE FROM suppliers WHERE id=?`} {
		if _, err := tx.Exec(q, id); err != nil {
			return "", err
		}
	}
	return name, tx.Commit()
}

// ReviewSupplier marks a supplier's claims as looked into and returns its name.
func (s *Store) ReviewSupplier(id int64, by string) (string, error) {
	var name string
	if err := s.db.QueryRow(`SELECT name FROM suppliers WHERE id=?`, id).Scan(&name); err != nil {
		return "", err
	}
	_, err := s.db.Exec(`UPDATE supplier_claims SET seen_by=?, seen_at=? WHERE supplier_id=? AND seen_by=''`, by, nowUTC(), id)
	return name, err
}

// RecordSupplierClaims stores claims not known yet, with an event for each, and returns how
// many were new. alert is false for claims the user is being shown right now.
func (s *Store) RecordSupplierClaims(list []Supplier, found map[int64][]SupplierClaim, alert bool) (int, error) {
	raw, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = raw.Rollback() }()
	t, n := &Tx{tx: raw}, 0
	for _, sp := range list {
		for _, c := range found[sp.ID] {
			// The SELECT leaves out a supplier removed in the meantime.
			res, err := raw.Exec(`INSERT OR IGNORE INTO supplier_claims(supplier_id,key,grp,victim,posted,how,found)
				SELECT id,?,?,?,?,?,? FROM suppliers WHERE id=?`, c.Key, c.Group, c.Victim, c.Date, c.How, c.Found, sp.ID)
			if err != nil {
				return 0, err
			}
			if k, _ := res.RowsAffected(); k == 0 {
				continue
			}
			n++
			if err := t.AddEvent(Event{TS: c.Found, Kind: supplierKind, Severity: c.severity(), Host: sp.Name, NoAlert: !alert,
				Detail: fmt.Sprintf("The ransomware group %q listed %q on its leak site on %s; %s is on your supplier watch list. %s A claim is not proof: ask the supplier.",
					c.Group, c.Victim, c.Date, sp.Name, c.Why())}, false); err != nil {
				return 0, err
			}
		}
	}
	return n, raw.Commit()
}

// ---------------------------------------------------------------- the check

// CheckSuppliers compares suppliers with the claims already downloaded.
func (e *Engine) CheckSuppliers(list []Supplier, alert bool) (int, error) {
	e.feeds.LoadStored(feedRansom)
	found := matchSuppliers(list, e.feeds.Claims(ransomWindowDays), nowUTC())
	if len(found) == 0 {
		return 0, nil
	}
	return e.store.RecordSupplierClaims(list, found, alert)
}

// maybeCheckSuppliers checks the watch list every hour in the background, so it works
// between scans and also when no domain is monitored.
func (e *Engine) maybeCheckSuppliers(ctx context.Context) {
	if time.Since(time.Unix(e.lastSuppliers.Load(), 0)) < supplierInterval || !e.supChecking.CompareAndSwap(false, true) {
		return
	}
	e.lastSuppliers.Store(time.Now().Unix())
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.supChecking.Store(false)
		defer func() {
			if r := recover(); r != nil { // must never end the agent (crashes.go)
				e.log.Error("panic in the supplier check (daemon continues)", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			}
		}()
		if err := e.watchSuppliers(ctx); err != nil && !errors.Is(err, context.Canceled) {
			e.log.Warn("supplier check failed; it runs again in an hour", "err", err)
		}
	}()
}

// watchSuppliers updates the claims list, records new claims and sends their alerts.
func (e *Engine) watchSuppliers(ctx context.Context) error {
	cfg, _, err := e.config()
	if err != nil || !cfg.Intel.Ransomware {
		return err
	}
	list, err := e.store.ListSuppliers()
	if err != nil || len(list) == 0 {
		return err // nobody to watch: no download either
	}
	e.feeds.Refresh(ctx, feedRansom)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	n, err := e.CheckSuppliers(list, true)
	if err != nil || n == 0 {
		return err
	}
	e.log.Info("ransomware claims about suppliers", "new", n)
	sctx, cancel := context.WithCancel(ctx) // ends the resolver this scanner is made with
	defer cancel()
	sc := e.newScanner(cfg, NewResolver(sctx, cfg.DNS))
	sc.SetHealth(e.health)
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	sc.FlushAlerts(ctx)
	sc.DispatchChannels(ctx)
	return nil
}
