package main

import (
	"fmt"
	"runtime/debug"
	"sync"
)

// crashes carries a panic from worker goroutines back to the goroutine that waits for them.
//
// Go ends the whole program when any goroutine panics without recovering, and the recover in
// Engine.scan only covers the scan's own goroutine. Workers read what servers on the internet
// answer, so a parser bug must cost one scan, not the agent. The waiting goroutine raises the
// panic again instead of carrying on: missing results could otherwise pass as "fixed".
//
//	var cr crashes
//	go func() { defer wg.Done(); defer cr.catch(); ... }()
//	wg.Wait()
//	cr.raise()
//
// Workers that take jobs from a channel catch per job (cr.do), so the channel never blocks.
type crashes struct {
	mu    sync.Mutex
	first *workerPanic
}

// workerPanic is a panic that happened in a worker goroutine, with where it happened.
type workerPanic struct {
	Value any
	Stack string
}

func (p workerPanic) String() string { return fmt.Sprint(p.Value) }

// catch is deferred in the worker.
func (c *crashes) catch() {
	if r := recover(); r != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.first == nil {
			c.first = &workerPanic{r, string(debug.Stack())}
		}
	}
}

// do runs one job of a worker.
func (c *crashes) do(job func()) {
	defer c.catch()
	job()
}

// raise panics with the first panic a worker had, if any. Call it after waiting for them.
func (c *crashes) raise() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.first != nil {
		panic(*c.first)
	}
}
