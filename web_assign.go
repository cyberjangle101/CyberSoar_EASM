package main

import (
	"fmt"
	"net/http"
	"strings"
)

// findingAssign records who is fixing a finding and by when.
func (s *Server) findingAssign(w http.ResponseWriter, r *http.Request, sess *Session) {
	f, ok := s.findingFromPath(w, r, sess)
	if !ok {
		return
	}
	who, due := strings.TrimSpace(r.PostFormValue("assignee")), strings.TrimSpace(r.PostFormValue("due"))
	if err := s.store.AssignFinding(f.ID, who, due); err != nil {
		s.flash(sess, "bad", "Not saved: "+err.Error()+".")
		back(w, r)
		return
	}
	s.audit(sess, r, "finding.assign", fmt.Sprintf("%s %s", f.Kind, f.Host), assignNote(who, due))
	s.flash(sess, "good", "Saved: "+assignNote(who, due)+".")
	back(w, r)
}

// assignNote words an assignment for the message and the audit log.
func assignNote(who, due string) string {
	if who == "" {
		who = "nobody"
	}
	if due == "" {
		return "assigned to " + who + ", no due date"
	}
	return "assigned to " + who + ", due " + due
}

// filterAssigned keeps the findings that are mine, nobody's or overdue. It returns the
// filter that applied, "" when the value is not one of them.
func filterAssigned(list []Finding, how, me string) ([]Finding, string) {
	var keep func(Finding) bool
	switch how {
	case "me":
		keep = func(f Finding) bool { return strings.EqualFold(f.Assignee, me) }
	case "none":
		keep = func(f Finding) bool { return f.Assignee == "" }
	case "overdue":
		keep = Finding.Overdue
	default:
		return list, ""
	}
	var out []Finding
	for _, f := range list {
		if keep(f) {
			out = append(out, f)
		}
	}
	return out, how
}

// assignableUsers lists the names a finding can be given to.
func (s *Server) assignableUsers() []string {
	us, err := s.store.ListUsers()
	if err != nil {
		s.log.Warn("could not list users to assign findings to", "err", err)
		return nil
	}
	var out []string
	for _, u := range us {
		if !u.Disabled {
			out = append(out, u.Username)
		}
	}
	return out
}
