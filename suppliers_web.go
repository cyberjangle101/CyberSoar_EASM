package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// supplierView is the watch list with the state of the claims list behind it.
type supplierView struct {
	Suppliers []Supplier
	Open      int    // suppliers with a claim nobody has reviewed
	Claimed   int    // suppliers with any claim
	Enabled   bool   // the ransomware list is switched on
	Fetched   string // when it was downloaded ("" = never)
}

func (s *Server) supplierView() (*supplierView, error) {
	st, err := s.store.LoadSettings()
	if err != nil {
		return nil, err
	}
	v := &supplierView{Enabled: st.RansomwareEnabled}
	if v.Suppliers, err = s.store.ListSuppliers(); err != nil {
		return nil, err
	}
	for i := range v.Suppliers {
		if len(v.Suppliers[i].Claims) > 0 {
			v.Claimed++
		}
		if v.Suppliers[i].Open() > 0 {
			v.Open++
		}
	}
	s.eng.feeds.LoadStored(feedRansom)
	if at := s.eng.feeds.Loaded(feedRansom); !at.IsZero() {
		v.Fetched = at.UTC().Format(time.RFC3339)
	}
	return v, nil
}

// suppliers is the Supplier watch list page.
func (s *Server) suppliers(w http.ResponseWriter, r *http.Request, sess *Session) {
	v, err := s.supplierView()
	if err != nil {
		s.serverError(w, r, sess, err)
		return
	}
	s.render(w, r, sess, "suppliers", http.StatusOK, map[string]any{"Title": "Suppliers", "Nav": "suppliers", "V": v, "Days": ransomWindowDays, "Max": maxSuppliers})
}

func (s *Server) suppliersAdd(w http.ResponseWriter, r *http.Request, sess *Session) {
	back := func(kind, msg string) {
		s.flash(sess, kind, msg)
		http.Redirect(w, r, "/suppliers", http.StatusSeeOther)
	}
	list, bad := parseSuppliers(r.PostFormValue("suppliers"))
	note := ""
	if len(bad) > 0 {
		note = fmt.Sprintf(" Not added, because the name does not say which organisation it is: %s.", clip(strings.Join(bad, "; "), 200))
	}
	if len(list) == 0 {
		back("bad", strings.TrimSpace("Enter at least one supplier: a name, a domain, or both."+note))
		return
	}
	added, err := s.store.AddSuppliers(list, sess.Username)
	if err != nil {
		back("bad", "Not saved: "+err.Error())
		return
	}
	if len(added) == 0 {
		back("bad", "Already on the list."+note)
		return
	}
	names := make([]string, len(added))
	for i, sp := range added {
		names[i] = sp.Name
	}
	s.audit(sess, r, "supplier.add", clip(strings.Join(names, "; "), 300), fmt.Sprintf("%d added", len(added)))
	msg := fmt.Sprintf("%d supplier(s) added.", len(added))
	if n := len(list) - len(added); n > 0 {
		msg += fmt.Sprintf(" %d already on the list.", n)
	}
	if s.eng.feeds.LoadStored(feedRansom); s.eng.feeds.Loaded(feedRansom).IsZero() {
		s.eng.lastSuppliers.Store(0) // nothing to compare with yet: download it now, not in an hour
		s.eng.Wake()
	}
	kind := "good"
	if st, err := s.store.LoadSettings(); err == nil && st.RansomwareEnabled {
		n, err := s.eng.CheckSuppliers(added, false) // shown on the page now, so no alert is sent as well
		if err != nil {
			s.log.Error("checking new suppliers failed", "err", err)
		} else if n > 0 {
			kind, msg = "warn", msg+fmt.Sprintf(" %d ransomware claim(s) already found: see below.", n)
		}
	}
	back(kind, msg+note)
}

// supplierChange runs one change on the supplier in the path and reports it.
func (s *Server) supplierChange(w http.ResponseWriter, r *http.Request, sess *Session, action, done string, change func(id int64) (string, error)) {
	id, ok := pathID(r)
	name, err := "", error(sql.ErrNoRows)
	if ok {
		name, err = change(id)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		s.renderError(w, r, sess, http.StatusNotFound, "Not found", "That supplier is not on the list any more.")
		return
	case err != nil:
		s.serverError(w, r, sess, err)
		return
	}
	s.audit(sess, r, action, name, "")
	s.flash(sess, "good", name+": "+done)
	http.Redirect(w, r, "/suppliers", http.StatusSeeOther)
}

func (s *Server) supplierDelete(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.supplierChange(w, r, sess, "supplier.remove", "removed from the watch list.", s.store.DeleteSupplier)
}

func (s *Server) supplierReview(w http.ResponseWriter, r *http.Request, sess *Session) {
	s.supplierChange(w, r, sess, "supplier.review", "claims marked as reviewed.", func(id int64) (string, error) { return s.store.ReviewSupplier(id, sess.Username) })
}

func (v *supplierView) forAPI() map[string]any {
	return map[string]any{"suppliers": v.Suppliers, "with_claims": v.Claimed, "to_review": v.Open, "list_enabled": v.Enabled, "list_fetched": v.Fetched,
		"credits": "Ransomware claims: RansomLook (CC BY 4.0)."}
}

func (s *Server) apiSuppliers(w http.ResponseWriter, _ *http.Request, _ *apiWho) {
	v, err := s.supplierView()
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not read the supplier watch list")
		return
	}
	apiJSON(w, v.forAPI())
}
