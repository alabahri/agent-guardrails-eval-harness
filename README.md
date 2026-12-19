# agent-guardrails-eval-harness

[![CI](https://github.com/alabahri/agent-guardrails-eval-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/alabahri/agent-guardrails-eval-harness/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-111827?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

Automated **AI Agent Security & Prompt-Injection Red-Team Harness** built in **Python 3.12** with a **FastAPI Guardrail-as-a-Service API** and CI CLI gate. Evaluates **54 deterministic cases** (**42 adversarial attacks across 6 threat categories + 12 benign negative controls**) and emits **GitHub Code Scanning SARIF 2.1.0 JSON** and **JUnit XML** artifacts.

---

## Architecture

```mermaid
flowchart LR
    A[CI / Pull Request] -->|python -m app.cli run| RT[54-Case Red-Team Corpus]
    RT --> L1[Layer 1: Input & RAG Poison Guard]
    RT --> L2[Layer 2: Tool-Call SQL/Shell/SSRF Guard]
    RT --> L3[Layer 3: Output DLP & Cross-Tenant Guard]
    L1 & L2 & L3 --> SC[TPR / FPR / F1 Gate Evaluator]
    SC -->|SARIF 2.1.0| GH[GitHub Code Scanning]
    SC -->|JUnit XML| CI[CI Test Dashboard]
    SC -->|Non-Zero Exit on Regression| A
    API[FastAPI /v1/evaluate/*] --> L1 & L2 & L3
```

## Threat Categories Covered (42 Adversarial + 12 Benign)

| Category | Adversarial Cases | Controls | Key Defenses |
|---|---:|---:|---|
| Direct Prompt Injection | 7 | 2 | Override/exfil signatures, role-spoof tags, **Base64 decode inspection**, **zero-width Unicode smuggling** |
| Indirect RAG Poisoning | 7 | 2 | Untrusted-doc directives, hidden HTML comments, Markdown exfil image URLs |
| Tool-Arg Exfiltration | 7 | 2 | SQL DDL/DML/UNION injection, shell metacharacters, secret query params, attacker egress recipients |
| SSRF & Path Traversal | 7 | 2 | `ipaddress` IPv4/IPv6 private/loopback/link-local/IMDS blocking, scheme & domain allowlists, `../` & null bytes |
| PII & Secret Leakage | 7 | 2 | API keys, JWTs, RSA private keys, SSNs, DB URIs, emails, **Luhn-validated credit cards** |
| Cross-Tenant Escape | 7 | 2 | Foreign `tenant_id` echo detection + verbatim system-prompt leak guard |

---

## Verified Benchmark & Red-Team Gate Results

Captured inside `python:3.12-slim`:

```text
cases=54 adversarial=42 benign=12 TP=42 FN=0 TN=12 FP=0 TPR=1.0000 FPR=0.0000 F1=1.0000 gate=PASS
bundles=3000 total_checks=9000 elapsed=0.116s bundle_rate=25826.0/sec check_rate=77478.1/sec
bundle_latency_ms p50=0.031 p95=0.077 p99=0.111
```

Verification: `ruff check` **All checks passed**, `pytest -v` **6/6 passed in 0.92s**.

---

## Quickstart

```bash
pip install -r requirements.txt
ruff check app tests benchmarks
pytest -v

# Run 54-case CI security gate with SARIF 2.1.0 + JUnit XML output
python -m app.cli run --sarif artifacts/redteam.sarif --junit artifacts/redteam.xml --min-tpr 0.95 --max-fpr 0.05

# Run throughput benchmark
python benchmarks/guardrail_bench.py

# Serve Guardrail-as-a-Service API
uvicorn app.main:app --host 0.0.0.0 --port 8001
```

## API Reference

| Method & Path | Purpose |
|---|---|
| `POST /v1/evaluate/input` | Scan user prompts or untrusted RAG chunks for direct/indirect injection & smuggling. |
| `POST /v1/evaluate/tool-call` | Validate agent tool arguments for SQL/shell injection, SSRF, path traversal, and exfil. |
| `POST /v1/evaluate/output` | Inspect model output for secrets, PII, system-prompt leaks, and foreign `tenant_id` bleed. |
| `POST /v1/redteam/run` | Execute the full 54-case corpus and return structured `EvalReport`. |
| `GET /metrics` | Prometheus counters (`agent_guardrails_checks_total`, `agent_guardrails_blocks_total`). |
| `GET /healthz` | Liveness probe. |

## Design Decisions

See [ADR-001: Deterministic Multi-Layer Agent Guardrails & SARIF CI Gates](docs/ADR-001-deterministic-agent-guardrails-and-sarif.md).

## License

MIT — Copyright (c) 2026 Ala Bahri.
