package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// The part of the REST API that changes things: domains (administrator tokens) and
// finding triage (analyst tokens). Every change is audited with the token's name.
//
// Adding a domain needs "authorised": true, the same statement the web interface asks for.

const apiBodyMax = 64 << 10

// decodeAPI reads one JSON object, refusing unknown fields so a typo is an error and not a silent no-op.
func decodeAPI(r io.Reader, dst any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return fmt.Errorf("the body is not the JSON expected here: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("send one JSON object and nothing after it")
	}
	return nil
}

type apiTargetIn struct {
	Domain          string   `json:"domain"`
	ExpectedASNs    []int    `json:"expected_asns"`
	OrgKeywords     []string `json:"org_keywords"`
	IgnorePatterns  []string `json:"ignore_patterns"`
	IntervalMinutes int      `json:"interval_minutes"`
	Notes           string   `json:"notes"`
	Authorised      bool     `json:"authorised"`
}

// target validates the request exactly as the add form does.
func (in apiTargetIn) target() (*Target, error) {
	asns := make([]string, len(in.ExpectedASNs))
	for i, a := range in.ExpectedASNs {
		asns[i] = strconv.Itoa(a)
	}
	interval := ""
	if in.IntervalMinutes != 0 {
		interval = strconv.Itoa(in.IntervalMinutes)
	}
	return TargetFromForm(in.Domain, strings.Join(asns, ","), strings.Join(in.OrgKeywords, "\n"), strings.Join(in.IgnorePatterns, "\n"), interval, in.Notes)
}

func (s *Server) auditToken(who *apiWho, r *http.Request, action, target, detail string) {
	s.auditAs(who.User.Username, who.User.Kind, r, action, target, strings.TrimPrefix(detail+"; token "+who.Token.Name, "; "))
}

// apiTargetAdd starts monitoring a domain: POST /api/v1/targets.
func (s *Server) apiTargetAdd(w http.ResponseWriter, r *http.Request, who *apiWho) {
	var in apiTargetIn
	if err := decodeAPI(http.MaxBytesReader(w, r.Body, apiBodyMax), &in); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := in.target()
	if err == nil && !in.Authorised {
		err = errors.New(`send "authorised": true to confirm that you have authorisation to scan this domain`)
	}
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := s.store.AddTarget(t)
	if err != nil {
		apiError(w, http.StatusConflict, err.Error())
		return
	}
	s.auditToken(who, r, "target.add", t.Domain, authorisedNote)
	s.eng.Wake()
	apiJSONStatus(w, http.StatusCreated, map[string]any{"id": id, "domain": t.Domain})
}

// apiTargetDelete stops monitoring a domain and removes its data: DELETE /api/v1/targets/{domain}.
func (s *Server) apiTargetDelete(w http.ResponseWriter, r *http.Request, who *apiWho) {
	t, err := s.store.GetTargetByDomain(strings.ToLower(r.PathValue("domain")))
	if errors.Is(err, sql.ErrNoRows) {
		apiError(w, http.StatusNotFound, "no such target")
		return
	}
	if err == nil {
		err = s.store.DeleteTarget(t.ID)
	}
	switch {
	case errors.Is(err, ErrTargetRunning):
		apiError(w, http.StatusConflict, "a scan is running for this target; try again when it finishes")
	case err != nil:
		s.log.Error("API: could not delete a target", "err", err)
		apiError(w, http.StatusInternalServerError, "could not delete the target")
	default:
		s.auditToken(who, r, "target.delete", t.Domain, "all stored data for this domain was removed")
		w.WriteHeader(http.StatusNoContent)
	}
}

type apiTriageIn struct {
	Action   string `json:"action"` // accept | reopen | assign
	Reason   string `json:"reason"`
	Until    string `json:"until"`
	Assignee string `json:"assignee"`
	Due      string `json:"due"`
}

// apiFindingTriage accepts, reopens or assigns a finding: POST /api/v1/findings/{id}.
func (s *Server) apiFindingTriage(w http.ResponseWriter, r *http.Request, who *apiWho) {
	id, ok := pathID(r)
	if !ok {
		apiError(w, http.StatusNotFound, "no such finding")
		return
	}
	var in apiTriageIn
	if err := decodeAPI(http.MaxBytesReader(w, r.Body, apiBodyMax), &in); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := s.store.GetFinding(id)
	if errors.Is(err, sql.ErrNoRows) {
		apiError(w, http.StatusNotFound, "no such finding")
		return
	}
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not read the finding")
		return
	}
	if f.Status == "resolved" || (in.Action == "reopen" && f.Status != "ack") {
		apiError(w, http.StatusConflict, "the finding is "+f.Status+", so that does not apply")
		return
	}
	var action, detail string // action is a fixed name, so the caller's text never reaches the audit action or the log
	switch in.Action {
	case "accept":
		action = "finding.accept"
		err = s.store.AcceptRisk(id, who.User.Username, in.Reason, strings.TrimSpace(in.Until))
		detail = "reason: " + in.Reason + "; review: " + in.Until
	case "reopen":
		action = "finding.reopen"
		err = s.store.ReopenFinding(id)
		detail = "was accepted by " + f.AckBy + ": " + f.AckReason
	case "assign":
		action = "finding.assign"
		err = s.store.AssignFinding(id, in.Assignee, in.Due)
		detail = assignNote(strings.TrimSpace(in.Assignee), strings.TrimSpace(in.Due))
	default:
		apiError(w, http.StatusBadRequest, "action must be accept, reopen or assign")
		return
	}
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auditToken(who, r, action, f.Kind+" "+f.Host, detail)
	if f, err = s.store.GetFinding(id); err != nil {
		apiError(w, http.StatusInternalServerError, "saved, but the finding could not be read back")
		return
	}
	apiJSON(w, apiFindings([]Finding{*f})[0])
}
