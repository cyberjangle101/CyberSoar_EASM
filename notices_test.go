package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const noticesFile = "THIRD_PARTY_NOTICES.txt"

const noticesHead = `CyberSoar EASM is released under the MIT licence (see LICENSE). It is built from the
components below, each under its own licence. Generated from go.mod; do not edit. Update it with:

    EASM_UPDATE_NOTICES=1 go test -run TestThirdPartyNotices .

Not part of this program, but downloaded by it when "Run a small model locally" is chosen:
llama.cpp (MIT, https://github.com/ggml-org/llama.cpp) and the Qwen2.5-1.5B-Instruct model
(Apache-2.0, https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct).
`

// linkedModules lists the modules compiled into the released platforms, as path -> folder.
func linkedModules(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, goos := range []string{"linux", "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", `{{with .Module}}{{if not .Main}}{{.Path}}|{{.Dir}}{{end}}{{end}}`, ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", goos, err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if mod, dir, ok := strings.Cut(strings.TrimSpace(l), "|"); ok {
				out[mod] = dir
			}
		}
	}
	return out
}

// Every module in the released programs is in the notices with its licence text. Versions are left out so that a
// routine dependency update does not need the file regenerated.
func TestThirdPartyNotices(t *testing.T) {
	mods := linkedModules(t)
	if len(mods) < 10 {
		t.Fatalf("only %d modules found", len(mods))
	}
	names := make([]string, 0, len(mods))
	for m := range mods {
		names = append(names, m)
	}
	sort.Strings(names)
	if os.Getenv("EASM_UPDATE_NOTICES") != "" {
		var b strings.Builder
		b.WriteString(noticesHead)
		section := func(name, dir string) {
			fmt.Fprintf(&b, "\n%s\n%s\n%s\n", strings.Repeat("=", 80), name, strings.Repeat("=", 80))
			for _, f := range []string{"LICENSE", "NOTICE"} {
				if raw, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
					b.WriteString("\n" + strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n")) + "\n")
				} else if f == "LICENSE" {
					t.Fatalf("%s has no LICENSE file: %v", name, err)
				}
			}
		}
		root, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			t.Fatal(err)
		}
		section("The Go standard library and runtime", strings.TrimSpace(string(root)))
		for _, m := range names {
			section(m, mods[m])
		}
		if err := os.WriteFile(noticesFile, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: a public document
			t.Fatal(err)
		}
		return
	}
	for _, m := range names {
		if !strings.Contains(strings.ReplaceAll(thirdPartyNotices, "\r\n", "\n"), "\n"+m+"\n") {
			t.Errorf("%s does not list %s; regenerate it with EASM_UPDATE_NOTICES=1", noticesFile, m)
		}
	}
}
