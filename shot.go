package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// findBrowser returns a Chromium-based browser able to take screenshots: the configured path,
// or one found in the usual places (Edge ships with Windows, so servers usually have one).
func findBrowser(configured string) (string, error) {
	if configured != "" {
		if _, err := os.Stat(configured); err != nil {
			return "", fmt.Errorf("the configured browser %q cannot be used: %w", configured, err)
		}
		return configured, nil
	}
	var names []string
	if runtime.GOOS == "windows" {
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if base == "" {
				continue
			}
			names = append(names, filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
		for _, n := range names {
			if _, err := os.Stat(n); err == nil {
				return n, nil
			}
		}
		return "", errors.New("no Chrome or Edge found; set its path in Settings")
	}
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "microsoft-edge"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no Chrome, Chromium or Edge found; set its path in Settings")
}

// shotEnv gives the browser only the environment it needs to start. In particular the
// agent's vault passphrase and connector credentials are never inherited by the child.
func shotEnv(dir string) []string {
	env := []string{
		"HOME=" + dir, "TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir,
		"XDG_CACHE_HOME=" + dir, "XDG_CONFIG_HOME=" + dir,
	}
	for _, k := range []string{"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "LANG", "LC_ALL", "LC_CTYPE"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// shotTarget decides whether a SOCKS5 request names the one host, address and port
// the scanner vetted. Browsers may send either the host name or its resolved address.
func shotTarget(reqHost string, reqPort int, host, ip string, port int) bool {
	if reqPort != port {
		return false
	}
	reqHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(reqHost)), ".")
	if reqHost == strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".") {
		return true
	}
	if rip, pip := net.ParseIP(reqHost), net.ParseIP(ip); rip != nil && pip != nil {
		return rip.Equal(pip)
	}
	return false
}

// shotProxy is a private SOCKS5 proxy on loopback that only connects to the vetted
// address. Chromium's proxy path handles every navigation and subresource; the host
// resolver rule stays as a second layer.
type shotProxy struct {
	ln    net.Listener
	addr  string
	host  string
	ip    string
	port  int
	ctx   context.Context
	stop  context.CancelFunc
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func startShotProxy(parent context.Context, host, ip string, port int) (*shotProxy, error) {
	if net.ParseIP(ip) == nil {
		return nil, errors.New("the vetted address is not valid")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	p := &shotProxy{ln: ln, addr: ln.Addr().String(), host: host, ip: ip, port: port, ctx: ctx, stop: cancel, conns: map[net.Conn]struct{}{}}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.track(c)
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer p.untrack(c)
				defer func() { _ = c.Close() }()
				p.handle(c)
			}()
		}
	}()
	return p, nil
}

func (p *shotProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *shotProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *shotProxy) close() {
	p.stop()
	_ = p.ln.Close()
	p.denyAll()
	p.wg.Wait()
}

func (p *shotProxy) denyAll() {
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
}

// handle performs one SOCKS5 no-auth CONNECT handshake and pipes bytes only to the vetted address.
func (p *shotProxy) handle(c net.Conn) {
	stopClient := context.AfterFunc(p.ctx, func() { _ = c.Close() })
	defer stopClient()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 || req[1] != 1 || req[2] != 0 {
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		n := make([]byte, 1)
		if _, err := io.ReadFull(br, n); err != nil {
			return
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	reqPort := int(binary.BigEndian.Uint16(pb))
	if !shotTarget(host, reqPort, p.host, p.ip, p.port) {
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var d net.Dialer
	up, err := d.DialContext(p.ctx, "tcp", net.JoinHostPort(p.ip, strconv.Itoa(p.port)))
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	p.track(up)
	defer p.untrack(up)
	stopCancel := context.AfterFunc(p.ctx, func() {
		_ = c.Close()
		_ = up.Close()
	})
	defer stopCancel()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// takeShot renders a page to PNG with a headless browser. The browser is only allowed to
// resolve and reach the one host being shown, mapped to the address the agent already vetted.
func takeShot(ctx context.Context, browser, scheme, host, ip string, port int, timeout time.Duration) ([]byte, error) {
	dir, err := os.MkdirTemp("", "easm-shot-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	out := filepath.Join(dir, "page.png")
	url := fmt.Sprintf("%s://%s:%d/", scheme, host, port)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sp, err := startShotProxy(cctx, host, ip, port)
	if err != nil {
		return nil, err
	}
	defer sp.close()
	args := []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars",
		"--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-pings",
		"--ignore-certificate-errors",
		"--proxy-server=socks5://" + sp.addr, "--proxy-bypass-list=<-loopback>",
		"--window-size=1280,800", "--virtual-time-budget=5000",
		"--host-resolver-rules=MAP " + host + " " + ip + ", MAP * ~NOTFOUND",
		"--user-data-dir=" + filepath.Join(dir, "profile"), "--screenshot=" + out}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		args = append(args, "--no-sandbox") // Chromium refuses to start as root otherwise
	}
	args = append(args, url)
	cmd := exec.CommandContext(cctx, browser, args...) //nolint:gosec // the browser path is an administrator setting; arguments are fixed apart from a vetted host name and address // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- no shell; administrator-set browser path
	cmd.Env = shotEnv(dir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && cctx.Err() != nil {
		return nil, fmt.Errorf("browser timed out")
	}
	png, err := os.ReadFile(out) //nolint:gosec // G304: a file we just had the browser write into our own temporary folder
	if err != nil || len(png) < 100 || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		return nil, errors.New("the browser did not produce a screenshot")
	}
	if len(png) > 4<<20 {
		return nil, errors.New("screenshot too large")
	}
	return png, nil
}
