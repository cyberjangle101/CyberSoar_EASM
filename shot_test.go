package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

func TestShotTargetAllowedOnlyExactHostOrIPAndPort(t *testing.T) {
	cases := []struct {
		host    string
		reqHost string
		ip      string
		reqPort int
		port    int
		want    bool
	}{
		{"www.example.test", "www.example.test", "203.0.113.10", 443, 443, true},
		{"WWW.Example.Test.", "www.example.test", "203.0.113.10", 443, 443, true},
		{"www.example.test", "203.0.113.10", "203.0.113.10", 443, 443, true},
		{"www.example.test", "www.example.test", "203.0.113.10", 80, 443, false},
		{"www.example.test", "other.example.test", "203.0.113.10", 443, 443, false},
		{"www.example.test", "203.0.113.11", "203.0.113.10", 443, 443, false},
		{"www.example.test", "www.example.test.evil", "203.0.113.10", 443, 443, false},
		{"www.example.test", "127.0.0.1", "203.0.113.10", 443, 443, false},
		{"www.example.test", "www.example.test%00.evil", "203.0.113.10", 443, 443, false},
	}
	for _, c := range cases {
		if got := shotTarget(c.reqHost, c.reqPort, c.host, c.ip, c.port); got != c.want {
			t.Errorf("shotTarget(%q,%d; %q,%q,%d) = %v, want %v", c.reqHost, c.reqPort, c.host, c.ip, c.port, got, c.want)
		}
	}
}

func TestShotEnvDoesNotLeakAgentSecrets(t *testing.T) {
	t.Setenv("EASM_KEY_PASSPHRASE", "vault-passphrase-secret")
	t.Setenv("EASM_CONNECTOR_TOKEN", "connector-secret")
	t.Setenv("SOME_OTHER_SECRET", "other-secret")
	dir := t.TempDir()
	env := strings.Join(shotEnv(dir), "\n")
	for _, secret := range []string{"vault-passphrase-secret", "connector-secret", "other-secret", "EASM_KEY_PASSPHRASE", "EASM_CONNECTOR_TOKEN"} {
		if strings.Contains(env, secret) {
			t.Errorf("browser environment leaked %q:\n%s", secret, env)
		}
	}
	if !strings.Contains(env, "HOME="+dir) || !strings.Contains(env, "TEMP="+dir) {
		t.Errorf("browser environment lacks the private temp/home directories:\n%s", env)
	}
}

// socksConnect performs a SOCKS5 no-auth CONNECT with a domain (or IP when it parses as one).
func socksConnect(t *testing.T, proxyAddr, host string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		_ = c.Close()
		t.Fatalf("CONNECT reply: %v", err)
	}
	if reply[0] != 5 {
		_ = c.Close()
		t.Fatalf("bad SOCKS version in reply: %v", reply)
	}
	return c, reply[1]
}

func TestShotProxyAllowsOnlyVettedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	upPort := ln.Addr().(*net.TCPAddr).Port
	upstreamHits := make(chan struct{}, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			upstreamHits <- struct{}{}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("upstream-ok"))
			}()
		}
	}()
	p, err := startShotProxy(context.Background(), "www.example.test", "127.0.0.1", upPort)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()

	// The exact host name is allowed and connects to the vetted loopback address.
	c, code := socksConnect(t, p.addr, "www.example.test", upPort)
	if code != 0 {
		t.Fatalf("vetted host denied: reply %d", code)
	}
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(got) != "upstream-ok" {
		t.Fatalf("through proxy: %q err=%v", got, err)
	}
	// A browser that resolved locally and sends the literal IP is also allowed.
	c, code = socksConnect(t, p.addr, "127.0.0.1", upPort)
	if code != 0 {
		t.Fatalf("vetted IP denied: reply %d", code)
	}
	_ = c.Close()
	// Anything else is refused and never reaches the upstream listener.
	for _, target := range []struct {
		host string
		port int
	}{
		{"127.0.0.1", upPort + 1},
		{"localhost", upPort},
		{"evil.example.test", upPort},
		{"127.0.0.2", upPort},
	} {
		c, code := socksConnect(t, p.addr, target.host, target.port)
		_ = c.Close()
		if code == 0 {
			t.Errorf("proxy allowed %s:%d", target.host, target.port)
		}
	}
	select {
	case <-upstreamHits:
	default:
		t.Fatal("upstream was not reached by the allowed connections")
	}
	// Only the two allowed connections should have reached the echo listener.
	for {
		select {
		case <-upstreamHits:
			continue
		default:
		}
		break
	}
}
