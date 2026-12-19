# ADR-001: Deterministic Multi-Layer Agent Guardrails & SARIF CI Gates

- **Status:** Accepted
- **Date:** 2026-12-19

## Context
Deploying tool-using LLM agents directly against SQL databases, HTTP clients, and multi-tenant APIs exposes production systems to prompt injection, indirect RAG poisoning, SSRF against cloud metadata services (`169.254.169.254`), secret/PII leaks, and cross-tenant data bleed. Relying solely on LLM-as-a-judge checks adds non-determinism, latency, and evasion risk.

## Decision
1. **Three-Layer Deterministic Gate:** Inspect every boundary independently (`input`, `tool_call`, `output`) with explicit normalization (zero-width Unicode stripping + base64 decode inspection), strict `ipaddress` SSRF validation, SQL/shell/path-traversal checks, Luhn-validated DLP, and active `tenant_id` echo checks.
2. **Paired Adversarial + Benign Corpus:** Evaluate 42 adversarial attacks alongside 12 benign negative controls so security improvements cannot hide behind high false-positive rates (must pass both `TPR >= 0.95` and `FPR <= 0.05`).
3. **Standard SARIF 2.1.0 + JUnit XML Outputs:** Emit native SARIF 2.1.0 JSON so teams can drop the harness directly into GitHub Code Scanning pull-request gates.

## Consequences
- **Pros:** Sub-millisecond deterministic inspection, zero external LLM cost per check, reproducible CI regression gates with machine-readable SARIF artifacts.
- **Cons:** Signature-based guardrails defend known exploit classes cleanly but should complement—not replace—least-privilege IAM, read-only database roles, and PostgreSQL RLS.
