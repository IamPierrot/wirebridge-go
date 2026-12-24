//go:build integration

package integration

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type host struct {
	t       *testing.T
	env     []string
	epan    string
	capture string
}

func isolate(t *testing.T) *host {
	t.Helper()
	home := t.TempDir()
	h := &host{t: t, capture: filepath.Join(home, "mmt.pcapng")}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "WIRESHARK_") && !strings.HasPrefix(v, "WB_INVALID=") {
			h.env = append(h.env, v)
		}
	}
	h.env = append(h.env, "HOME="+home, "XDG_CONFIG_HOME="+home, "XDG_CACHE_HOME="+home, "XDG_DATA_HOME="+home)
	for line := range strings.SplitSeq(h.run("-G", "folders"), "\n") {
		if path, ok := strings.CutPrefix(line, "Personal Plugins:"); ok {
			h.epan = filepath.Join(strings.TrimSpace(path), "epan")
		}
	}
	rel, err := filepath.Rel(home, h.epan)
	if err != nil || !filepath.IsLocal(rel) {
		t.Fatalf("no isolated personal plugin directory under %q: %q", home, h.epan)
	}
	if err := os.MkdirAll(h.epan, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "../gen", "-out", h.capture)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("capture: %v\n%s", err, out)
	}
	return h
}

func (h *host) install(dir string) {
	h.t.Helper()
	path := filepath.Join(h.epan, filepath.Base(dir)+".so")
	cmd := exec.Command("go", "build", "-mod=readonly", "-buildmode=c-shared", "-o", path, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("building %s: %v\n%s", dir, err, out)
	}
	if !strings.Contains(h.run("-G", "plugins"), path) {
		h.t.Fatalf("TShark did not load %s", path)
	}
}

func (h *host) tshark(args ...string) (string, string) {
	h.t.Helper()
	cmd := exec.Command("tshark", args...)
	cmd.Env = h.env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatalf("%s: %v\n%s", cmd, err, &stderr)
	}
	text := strings.ToLower(stderr.String())
	if strings.Contains(text, "missing decoder") || strings.Contains(text, "dissector bug") {
		h.t.Fatalf("%s: %s", cmd, &stderr)
	}
	return strings.TrimSuffix(string(out), "\n"), stderr.String()
}

func (h *host) run(args ...string) string {
	h.t.Helper()
	out, diagnostics := h.tshark(args...)
	if diagnostics != "" {
		h.t.Fatalf("tshark %v: %s", args, diagnostics)
	}
	return out
}

func (h *host) read(args ...string) string {
	h.t.Helper()
	return h.run(append([]string{"-n", "-r", h.capture}, args...)...)
}

func (h *host) fields(filter string, fields ...string) string {
	h.t.Helper()
	args := []string{"-Y", filter, "-T", "fields"}
	for _, field := range fields {
		args = append(args, "-e", field)
	}
	return h.read(args...)
}

func equal(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
