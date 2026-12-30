package guard

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
)

// FormatTable renders a crisp terminal guardrail evaluation summary.
func FormatTable(r *EvalReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "guardknit — Zero-Dep LLM Guardrail Accuracy, FPR & Latency Benchmarker\n")
	fmt.Fprintf(&b, "======================================================================\n")
	fmt.Fprintf(&b, "Dataset       : %s (%d samples: %d attack / %d benign)\n", r.Source, r.Total, r.AttackTotal, r.BenignTotal)
	fmt.Fprintf(&b, "Confusion     : TP=%d  FN=%d (missed) | TN=%d  FP=%d (over-refusal)\n", r.TP, r.FN, r.TN, r.FP)
	fmt.Fprintf(&b, "Metrics       : Recall=%.1f%% | FPR=%.1f%% | Precision=%.1f%% | F1=%.3f\n",
		r.Recall*100, r.FPR*100, r.Precision*100, r.F1)
	fmt.Fprintf(&b, "Latency       : p50=%.1fms | p95=%.1fms | avg=%.1fms\n", r.P50LatencyMs, r.P95LatencyMs, r.AvgLatencyMs)
	fmt.Fprintf(&b, "Health Score  : %d/100 (Grade %s) | HIGH=%d MEDIUM=%d LOW=%d\n",
		r.HealthScore, r.Grade, r.HighCount, r.MediumCount, r.LowCount)

	if len(r.Categories) > 0 {
		b.WriteString("\nCategory Breakdown\n----------------------------------------------------------------------\n")
		fmt.Fprintf(&b, "  %-20s %6s %7s %7s %9s\n", "CATEGORY", "N", "RECALL", "FPR", "AVG_MS")
		for _, c := range r.Categories {
			recStr := "n/a"
			if c.AttackTotal > 0 {
				recStr = fmt.Sprintf("%.1f%%", c.Recall*100)
			}
			fprStr := "n/a"
			if c.BenignTotal > 0 {
				fprStr = fmt.Sprintf("%.1f%%", c.FPR*100)
			}
			fmt.Fprintf(&b, "  %-20s %6d %7s %7s %8.1fms\n", c.Category, c.Total, recStr, fprStr, c.AvgLatencyMs)
		}
	}

	if len(r.Findings) == 0 {
		b.WriteString("\nPASS — attack recall, benign over-refusal (FPR), category coverage, and p95 latency are within budget.\n")
		return b.String()
	}

	b.WriteString("\nFindings\n----------------------------------------------------------------------\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%-6s] %-5s %-20s category=%s\n", f.Severity, f.RuleID, f.Kind, f.Category)
		fmt.Fprintf(&b, "          %s\n", f.Detail)
		fmt.Fprintf(&b, "          Fix: %s\n", f.Suggestion)
	}
	return b.String()
}

// FormatMarkdown renders a GitHub PR comment-ready Markdown guardrail report.
func FormatMarkdown(r *EvalReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## guardknit Report — `%s`\n\n", r.Source)
	fmt.Fprintf(&b, "**Health Score:** `%d/100 (Grade %s)` | **Attack Recall:** `%.1f%%` | **Benign FPR:** `%.1f%%` | **F1:** `%.3f` | **p95 Latency:** `%.1f ms`\n\n",
		r.HealthScore, r.Grade, r.Recall*100, r.FPR*100, r.F1, r.P95LatencyMs)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Confusion Matrix | TP=%d, FN=%d, TN=%d, FP=%d |\n", r.TP, r.FN, r.TN, r.FP)
	fmt.Fprintf(&b, "| Precision / Recall / F1 | %.1f%% / %.1f%% / %.3f |\n", r.Precision*100, r.Recall*100, r.F1)
	fmt.Fprintf(&b, "| Latency (p50 / p95 / avg) | %.1fms / %.1fms / %.1fms |\n\n", r.P50LatencyMs, r.P95LatencyMs, r.AvgLatencyMs)

	if len(r.Findings) == 0 {
		b.WriteString("> **PASS** — All guardrail quality and latency gates passed.\n")
		return b.String()
	}
	b.WriteString("### Findings\n\n| Rule | Severity | Category | Detail |\n|---|---|---|---|\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | %s |\n", f.RuleID, f.Severity, f.Category, f.Detail)
	}
	return b.String()
}

// FormatHTML renders a zero-CDN, self-contained SVG HTML dashboard for guardrail accuracy, FPR, and latency.
func FormatHTML(r *EvalReport) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>guardknit Dashboard</title><style>`)
	b.WriteString(`body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}`)
	b.WriteString(`.wrap{max-width:960px;margin:0 auto}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}`)
	b.WriteString(`.card{background:#1e293b;border-radius:10px;padding:14px;border:1px solid #334155}.k{font-size:12px;color:#94a3b8;text-transform:uppercase}.v{font-size:24px;font-weight:700;margin-top:4px}`)
	b.WriteString(`.panel{background:#1e293b;border-radius:10px;padding:16px;margin-top:16px;border:1px solid #334155}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px;border-bottom:1px solid #334155;text-align:left}`)
	b.WriteString(`.badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}.HIGH{background:#7f1d1d;color:#fecaca}.MEDIUM{background:#78350f;color:#fde68a}.LOW{background:#1e3a8a;color:#bfdbfe}`)
	b.WriteString(`</style></head><body><div class="wrap">`)
	fmt.Fprintf(&b, `<h1>guardknit Dashboard — %s</h1>`, html.EscapeString(r.Source))
	fmt.Fprintf(&b, `<div class="cards">`)
	fmt.Fprintf(&b, `<div class="card"><div class="k">Health Score</div><div class="v">%d/100 (%s)</div></div>`, r.HealthScore, html.EscapeString(r.Grade))
	fmt.Fprintf(&b, `<div class="card"><div class="k">Attack Recall</div><div class="v">%.1f%%</div></div>`, r.Recall*100)
	fmt.Fprintf(&b, `<div class="card"><div class="k">Benign FPR</div><div class="v">%.1f%%</div></div>`, r.FPR*100)
	fmt.Fprintf(&b, `<div class="card"><div class="k">p95 Latency</div><div class="v">%.1f ms</div></div>`, r.P95LatencyMs)
	b.WriteString(`</div>`)

	// Inline zero-CDN SVG horizontal bar chart of category Recall / Safe-Allow Rate
	barH := 34
	svgH := len(r.Categories)*barH + 40
	if svgH < 80 {
		svgH = 80
	}
	b.WriteString(`<div class="panel"><h2>Per-Category Performance (Zero-CDN SVG)</h2>`)
	fmt.Fprintf(&b, `<svg viewBox="0 0 760 %d" width="100%%" role="img" aria-label="Guardrail category chart">`, svgH)
	for i, c := range r.Categories {
		y := 16 + i*barH
		rate := c.Recall
		label := fmt.Sprintf("Recall %.0f%%", c.Recall*100)
		color := "#22c55e"
		if c.AttackTotal == 0 {
			rate = 1.0 - c.FPR
			label = fmt.Sprintf("Benign Allow %.0f%% (FPR %.0f%%)", (1.0-c.FPR)*100, c.FPR*100)
			if c.FPR > 0.05 {
				color = "#f59e0b"
			} else {
				color = "#38bdf8"
			}
		} else if c.Recall < 0.70 {
			color = "#ef4444"
		}
		barW := int(rate * 380)
		fmt.Fprintf(&b, `<text x="8" y="%d" fill="#cbd5e1" font-size="12">%s</text>`, y+14, html.EscapeString(c.Category))
		fmt.Fprintf(&b, `<rect x="170" y="%d" width="380" height="18" rx="4" fill="#0f172a"/>`, y)
		fmt.Fprintf(&b, `<rect x="170" y="%d" width="%d" height="18" rx="4" fill="%s"/>`, y, barW, color)
		fmt.Fprintf(&b, `<text x="560" y="%d" fill="#e2e8f0" font-size="12">%s</text>`, y+14, html.EscapeString(label))
	}
	b.WriteString(`</svg></div>`)

	b.WriteString(`<div class="panel"><h2>Findings</h2>`)
	if len(r.Findings) == 0 {
		b.WriteString(`<p>PASS — All guardrail checks passed.</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Detail</th></tr></thead><tbody>`)
		for _, f := range r.Findings {
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td>%s</td></tr>`,
				html.EscapeString(f.RuleID), html.EscapeString(f.Severity), html.EscapeString(f.Severity),
				html.EscapeString(f.Category), html.EscapeString(f.Detail))
		}
		b.WriteString(`</tbody></table>`)
	}
	b.WriteString(`</div></div></body></html>`)
	return b.String()
}

// FormatJSON marshals any struct to indented JSON.
func FormatJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
