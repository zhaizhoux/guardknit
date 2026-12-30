package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhaizhoux/guardknit/internal/guard"
)

func TestCLIDemoVersionHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "guardknit v") {
		t.Fatalf("version failed: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "guardknit eval") {
		t.Fatalf("help failed: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"demo"}, &out, &errBuf); code != 0 {
		t.Fatalf("demo failed: code=%d err=%q", code, errBuf.String())
	}
	for _, want := range []string{"GK001", "GK002", "GK003", "GK004", "GK005", "100/100 (Grade A)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("demo missing %q:\n%s", want, out.String())
		}
	}
}

func TestCLIEvalFormatsGateAndHTML(t *testing.T) {
	dir := t.TempDir()
	flawed, tuned := guard.DemoDatasets()

	writeJSONL := func(name string, recs []guard.EvalRecord) string {
		p := filepath.Join(dir, name)
		var lines []string
		for _, r := range recs {
			b, _ := json.Marshal(r)
			lines = append(lines, string(b))
		}
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	flawedPath := writeJSONL("flawed.jsonl", flawed)
	tunedPath := writeJSONL("tuned.jsonl", tuned)
	htmlPath := filepath.Join(dir, "dashboard.html")

	var out, errBuf bytes.Buffer
	if code := run([]string{"eval", flawedPath, "--html", htmlPath, "--fail-on", "high"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on flawed high gate, got %d err=%q", code, errBuf.String())
	}
	hb, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(hb), "<svg") {
		t.Fatalf("expected valid SVG HTML dashboard, err=%v", err)
	}

	out.Reset()
	if code := run([]string{"eval", tunedPath, "--format", "json", "--fail-on", "low"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"health_score": 100`) {
		t.Fatalf("expected tuned json pass, code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"eval", flawedPath, "--format", "md", "--fail-on", "none"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "## guardknit Report") {
		t.Fatalf("expected md pass on --fail-on none, code=%d", code)
	}

	// Error codes
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on empty args, got %d", code)
	}
	if code := run([]string{"eval"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing file, got %d", code)
	}
	if code := run([]string{"unknown"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown subcommand, got %d", code)
	}
	if code := run([]string{"eval", tunedPath, "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid format, got %d", code)
	}
	if code := run([]string{"eval", tunedPath, "--fail-on", "bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid fail-on, got %d", code)
	}
}
