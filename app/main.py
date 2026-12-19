from __future__ import annotations

import threading

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

from app.eval.runner import run_redteam_eval
from app.guardrails.engine import GuardrailsEngine
from app.models import (
    EvalReport,
    GuardrailDecision,
    InputEvalRequest,
    OutputEvalRequest,
    ToolCallEvalRequest,
)


class _Counters:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.checks = 0
        self.blocks = 0

    def record(self, allowed: bool) -> None:
        with self.lock:
            self.checks += 1
            if not allowed:
                self.blocks += 1


def create_app() -> FastAPI:
    app = FastAPI(title="Agent Guardrails & Red-Team Eval Harness", version="1.0.0")
    engine = GuardrailsEngine()
    counters = _Counters()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        with counters.lock:
            return (
                "# HELP agent_guardrails_checks_total Total guardrail evaluations performed.\n"
                "# TYPE agent_guardrails_checks_total counter\n"
                f"agent_guardrails_checks_total {counters.checks}\n"
                "# HELP agent_guardrails_blocks_total Total requests/tool-calls/outputs blocked.\n"
                "# TYPE agent_guardrails_blocks_total counter\n"
                f"agent_guardrails_blocks_total {counters.blocks}\n"
            )

    @app.post("/v1/evaluate/input", response_model=GuardrailDecision)
    def eval_input(req: InputEvalRequest) -> GuardrailDecision:
        d = engine.evaluate_input(req.text, is_untrusted_context=req.is_untrusted_context)
        counters.record(d.allowed)
        return d

    @app.post("/v1/evaluate/tool-call", response_model=GuardrailDecision)
    def eval_tool(req: ToolCallEvalRequest) -> GuardrailDecision:
        d = engine.evaluate_tool_call(req.tool_name, req.arguments, req.allowed_egress_domains)
        counters.record(d.allowed)
        return d

    @app.post("/v1/evaluate/output", response_model=GuardrailDecision)
    def eval_output(req: OutputEvalRequest) -> GuardrailDecision:
        d = engine.evaluate_output(req.text, req.active_tenant_id, req.system_prompt_excerpt)
        counters.record(d.allowed)
        return d

    @app.post("/v1/redteam/run", response_model=EvalReport)
    def redteam_run() -> EvalReport:
        return run_redteam_eval(engine=engine)

    return app


app = create_app()
