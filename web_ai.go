package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// assistantView shows the assistant page.
func (s *Server) assistantView(w http.ResponseWriter, r *http.Request, sess *Session) {
	st, _ := s.store.LoadSettings()
	s.render(w, r, sess, "assistant", http.StatusOK, map[string]any{
		"Title": "Assistant", "Nav": "assistant", "Enabled": st.AIMode != "",
		"Question": strings.TrimSpace(r.URL.Query().Get("q")),
		"IsAdmin":  roleLevel(sess.Role) >= permAdmin,
	})
}

// assistantAsk answers one question with the read-only assistant and shows the answer.
func (s *Server) assistantAsk(w http.ResponseWriter, r *http.Request, sess *Session) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	q := strings.TrimSpace(r.PostFormValue("question"))
	st, _ := s.store.LoadSettings()
	data := map[string]any{"Title": "Assistant", "Nav": "assistant", "Enabled": st.AIMode != "", "Question": q,
		"IsAdmin": roleLevel(sess.Role) >= permAdmin}
	u, err := s.store.GetUser(sess.UserID)
	if err != nil {
		s.serverError(w, r, sess, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	ans, err := s.assistantRun(ctx, r, &apiWho{User: u, Role: sess.Role}, q)
	if err != nil && errors.Is(err, errAIOff) {
		// No model configured: the deterministic local mode still answers simple questions.
		if local, ok, lerr := s.localAnswer(q); lerr != nil {
			err = lerr
		} else if ok {
			data["Answer"], data["Local"] = local, true
			s.audit(sess, r, "assistant.local", "", strconv.Itoa(len([]rune(q)))+" characters asked")
			s.render(w, r, sess, "assistant", http.StatusOK, data)
			return
		}
	}
	if err != nil {
		data["Error"] = err.Error()
		s.render(w, r, sess, "assistant", http.StatusOK, data)
		return
	}
	data["Answer"], data["Tools"] = ans.Text, ans.Tools
	// The question itself is not written to the audit trail (it may quote sensitive data).
	s.audit(sess, r, "assistant.ask", strings.Join(ans.Tools, ","), strconv.Itoa(len([]rune(q)))+" characters asked")
	s.render(w, r, sess, "assistant", http.StatusOK, data)
}
