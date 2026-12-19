package main

import (
	"testing"
	"time"
)

// A UI read must not wait behind a scan's open write transaction: WAL plus the
// extra read pool serves it, where the single connection would block forever.
func TestReadsDoNotWaitForAnOpenWrite(t *testing.T) {
	h := newHarness(t)
	h.addTarget("a.test", "")
	if h.store.rdb == nil {
		t.Fatal("the file database should have a read pool")
	}
	tx, err := h.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// Take the write lock by making a change inside the transaction.
	if _, err := tx.Exec(`UPDATE targets SET notes=notes WHERE domain='a.test'`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if _, err := h.store.ListTargets(); err != nil {
			done <- err
			return
		}
		if _, err := h.store.ListFindings("", ""); err != nil {
			done <- err
			return
		}
		_, _, err := h.store.ListEvents(EventFilter{Limit: 10})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a read waited for the open write transaction")
	}
}

// An in-memory database must not get a second connection: it would be a different
// database. Reads then keep using the single connection.
func TestInMemoryStoreHasNoReadPool(t *testing.T) {
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if st.rdb != nil {
		t.Error("an in-memory database got a read pool")
	}
	if _, err := st.ListTargets(); err != nil {
		t.Errorf("reads through the single connection failed: %v", err)
	}
}
