# guardknit

> **零依赖 LLM 安全护栏评测与 CI 质量门禁工具 — 量化攻击拦截率（Recall）、正常请求误杀率（FPR）、分类盲区与 p50/p95 延迟（`GK001`–`GK006`），一键生成零外链 SVG HTML 报告。**

上线 Llama Guard、NeMo Guardrails、OpenAI Moderation 或自研提示词注入护栏时，最常见两大隐患是**漏放特定攻击类别**（如 Base64 越狱、间接注入）与**误杀正常技术提问**（如「Linux 如何 kill 僵尸进程」）。`guardknit` 离线毫秒级分析 JSONL 护栏评测日志，输出混淆矩阵（TP/FP/TN/FN）、F1、分类明细与零 CDN 的 SVG 仪表盘。

## 核心特性

- **6 条确定性质量规则（`GK001`–`GK006`）**：拦截攻击召回不足、正常流量误杀过高、单类别安全盲区、p95 首字延迟膨胀、F1 失衡与样本偏斜。
- **多形态输出**：支持终端表格、`--format json`、可直接贴进 PR 评论的 `--format md`，以及 `--html report.html` 零外部依赖 SVG 仪表盘。
- **CI 门禁开箱即用**：自定义 `--min-recall`、`--max-fpr`、`--max-p95-ms` 与 `--fail-on high|medium|low|none`。
- **零外部依赖**：纯 Go 1.22+ 标准库单二进制，内置 `guardknit demo` 离线对比演示。

## 快速开始

```bash
go install github.com/zhaizhoux/guardknit/cmd/guardknit@latest

# 运行内置离线演示（未校准护栏 vs 调优后生产护栏）
guardknit demo

# 评测 JSONL 日志并生成零 CDN SVG 仪表盘
guardknit eval examples/eval.jsonl --html report.html --min-recall 0.90 --max-fpr 0.05
```

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
