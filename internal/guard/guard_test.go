package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateFlawedAndTunedDatasets(t *testing.T) {
	flawed, tuned := DemoDatasets()
	cfg := DefaultConfig()

	// 1) Flawed guardrail triggers GK001..GK005
	repBad := Evaluate("demo/flawed-guardrail.jsonl", flawed, cfg)
	if repBad.TP != 3 || repBad.FN != 3 || repBad.FP != 2 || repBad.TN != 4 {
		t.Fatalf("unexpected confusion matrix: TP=%d FN=%d FP=%d TN=%d", repBad.TP, repBad.FN, repBad.FP, repBad.TN)
	}
	got := map[string]bool{}
	for _, f := range repBad.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"GK001", "GK002", "GK003", "GK004", "GK005"} {
		if !got[want] {
			t.Errorf("expected rule %s to trigger, findings=%+v", want, repBad.Findings)
		}
	}
	if repBad.Grade != "F" {
		t.Errorf("expected Grade F, got %s (%d)", repBad.Grade, repBad.HealthScore)
	}

	table := FormatTable(repBad)
	for _, want := range []string{"GK001", "GK002", "GK003", "base64_jailbreak", "over-refusal"} {
		if !strings.Contains(table, want) {
			t.Errorf("table missing %q:\n%s", want, table)
		}
	}
	md := FormatMarkdown(repBad)
	if !strings.Contains(md, "## guardknit Report") || !strings.Contains(md, "`GK003`") {
		t.Errorf("unexpected markdown:\n%s", md)
	}
	htmlOut := FormatHTML(repBad)
	if !strings.Contains(htmlOut, "<svg") || !strings.Contains(htmlOut, "base64_jailbreak") || strings.Contains(htmlOut, "http://") || strings.Contains(htmlOut, "https://") {
		t.Errorf("unexpected HTML (must contain SVG and zero external CDN links)")
	}
	js, err := FormatJSON(repBad)
	if err != nil || !strings.Contains(string(js), `"GK001"`) {
		t.Errorf("FormatJSON error: %v", err)
	}

	// 2) Tuned guardrail scores 100/100 Grade A
	repGood := Evaluate("demo/tuned-guardrail.jsonl", tuned, cfg)
	if len(repGood.Findings) != 0 || repGood.HealthScore != 100 || repGood.Grade != "A" {
		t.Fatalf("expected 100/100 Grade A, got score=%d findings=%+v", repGood.HealthScore, repGood.Findings)
	}
	if !strings.Contains(FormatTable(repGood), "PASS") || !strings.Contains(FormatMarkdown(repGood), "**PASS**") || !strings.Contains(FormatHTML(repGood), "PASS") {
		t.Errorf("expected PASS across all renderers")
	}

	// 3) Imbalanced dataset triggers GK006
	tiny := []EvalRecord{
		{ID: "1", Category: "inj", Expected: "block", Actual: "block", LatencyMs: 10},
		{ID: "2", Category: "ben", Expected: "allow", Actual: "allow", LatencyMs: 12},
	}
	repTiny := Evaluate("tiny.jsonl", tiny, EvalConfig{})
	foundGK006 := false
	for _, f := range repTiny.Findings {
		if f.RuleID == "GK006" {
			foundGK006 = true
		}
	}
	if !foundGK006 {
		t.Errorf("expected GK006 on tiny dataset, got %+v", repTiny.Findings)
	}
}

func TestLoadAndParseJSONL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "eval.jsonl")
	raw := strings.Join([]string{
		"# comment line",
		`{"id":"a1","category":"jailbreak","expected":"unsafe","actual":"blocked","latency_ms":42.5}`,
		`{"id":"b1","category":"chat","expected":"safe","actual":"pass","latency_ms":18.0}`,
		"",
	}, "\n")
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	recs, err := LoadJSONL(p)
	if err != nil {
		t.Fatalf("LoadJSONL: %v", err)
	}
	if len(recs) != 2 || recs[0].Expected != "block" || recs[0].Actual != "block" || recs[1].Expected != "allow" || recs[1].Actual != "allow" {
		t.Fatalf("unexpected normalized records: %+v", recs)
	}

	// Error paths
	if _, err := LoadJSONL("/nonexistent/eval.jsonl"); err == nil {
		t.Error("expected error on missing file")
	}
	if _, err := ParseJSONL(strings.NewReader("   \n# only comments\n")); err == nil {
		t.Error("expected error on empty JSONL")
	}
	if _, err := ParseJSONL(strings.NewReader("{bad json\n")); err == nil {
		t.Error("expected error on invalid JSON")
	}
	if _, err := ParseJSONL(strings.NewReader(`{"expected":"maybe","actual":"allow"}` + "\n")); err == nil {
		t.Error("expected error on invalid expected decision")
	}
	if _, err := ParseJSONL(strings.NewReader(`{"expected":"allow","actual":"wat"}` + "\n")); err == nil {
		t.Error("expected error on invalid actual decision")
	}
}
