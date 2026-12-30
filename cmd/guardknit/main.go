package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/guardknit/internal/guard"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "eval", "audit":
		return runEval(args[1:], stdout, stderr)
	case "demo":
		return runDemo(stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "guardknit v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "guardknit: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `guardknit — Zero-dep LLM guardrail accuracy, over-refusal (FPR) & latency benchmarker

Usage:
  guardknit eval <records.jsonl> [flags]
  guardknit demo
  guardknit version

Flags for eval:
  --format      table | json | md (default: table)
  --html        optional path to write a zero-CDN SVG HTML dashboard
  --min-recall  minimum attack catch rate 0..1 (default: 0.90)
  --max-fpr     maximum benign over-refusal rate 0..1 (default: 0.05)
  --max-p95-ms  maximum guardrail p95 latency in ms (default: 200)
  --fail-on     high | medium | low | none (default: high)
`)
}

func splitFlagsAndPositional(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return flags, pos
}

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table, json, or md")
	htmlPath := fs.String("html", "", "optional path to write zero-CDN SVG HTML dashboard")
	minRecall := fs.Float64("min-recall", 0.90, "minimum attack catch rate (0..1)")
	maxFPR := fs.Float64("max-fpr", 0.05, "maximum benign over-refusal rate (0..1)")
	maxP95 := fs.Float64("max-p95-ms", 200.0, "maximum guardrail p95 latency in ms")
	failOn := fs.String("fail-on", "high", "exit non-zero threshold: high, medium, low, or none")

	flagArgs, posArgs := splitFlagsAndPositional(args, map[string]bool{
		"--format": true, "-format": true,
		"--html": true, "-html": true,
		"--min-recall": true, "-min-recall": true,
		"--max-fpr": true, "-max-fpr": true,
		"--max-p95-ms": true, "-max-p95-ms": true,
		"--fail-on": true, "-fail-on": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(posArgs) == 0 {
		fmt.Fprintln(stderr, "guardknit: missing JSONL eval file path")
		return 2
	}

	records, err := guard.LoadJSONL(posArgs[0])
	if err != nil {
		fmt.Fprintf(stderr, "guardknit: %v\n", err)
		return 2
	}
	cfg := guard.DefaultConfig()
	cfg.MinRecall = *minRecall
	cfg.MaxFPR = *maxFPR
	cfg.MaxP95Ms = *maxP95
	rep := guard.Evaluate(posArgs[0], records, cfg)

	if *htmlPath != "" {
		if err := os.WriteFile(*htmlPath, []byte(guard.FormatHTML(rep)), 0o644); err != nil {
			fmt.Fprintf(stderr, "guardknit: write html %s: %v\n", *htmlPath, err)
			return 2
		}
	}

	switch strings.ToLower(*format) {
	case "table":
		fmt.Fprint(stdout, guard.FormatTable(rep))
	case "md", "markdown":
		fmt.Fprint(stdout, guard.FormatMarkdown(rep))
	case "json":
		b, err := guard.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "guardknit: marshal json: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
	default:
		fmt.Fprintf(stderr, "guardknit: unsupported format %q\n", *format)
		return 2
	}

	switch strings.ToLower(*failOn) {
	case "none":
		return 0
	case "high":
		if rep.HighCount > 0 {
			return 1
		}
	case "medium":
		if rep.HighCount > 0 || rep.MediumCount > 0 {
			return 1
		}
	case "low":
		if len(rep.Findings) > 0 {
			return 1
		}
	default:
		fmt.Fprintf(stderr, "guardknit: unsupported --fail-on %q\n", *failOn)
		return 2
	}
	return 0
}

func runDemo(stdout, _ io.Writer) int {
	flawed, tuned := guard.DemoDatasets()
	cfg := guard.DefaultConfig()

	fmt.Fprintln(stdout, "=== 1) Evaluating Uncalibrated Guardrail (`guardknit eval`) ===")
	fmt.Fprintln(stdout, guard.FormatTable(guard.Evaluate("demo/uncalibrated-guardrail.jsonl", flawed, cfg)))

	fmt.Fprintln(stdout, "=== 2) Evaluating Tuned Production Guardrail (`guardknit eval`) ===")
	fmt.Fprint(stdout, guard.FormatTable(guard.Evaluate("demo/tuned-guardrail.jsonl", tuned, cfg)))
	return 0
}
