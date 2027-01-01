"""One guarded run: scan the prompt, ask the model, scan the reply."""

import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from guardrails.guard_client import attack_vector_names, call_guard, detected_types
from guardrails.providers.base import ProviderError
from guardrails.providers.registry import ask_model
from guardrails.textsafe import clean_log_text, prompt_fingerprint


@dataclass
class GuardedRun:
    """Everything known about one /api/analyze request."""

    prompt: str
    scan_inbound: bool
    scan_outbound: bool
    provider: str
    model: Optional[str] = None
    inbound: Optional[dict] = None
    outbound: Optional[dict] = None
    inbound_error: Optional[dict] = None
    outbound_error: Optional[dict] = None
    llm_error: Optional[dict] = None
    reply: Optional[str] = None
    error: Optional[str] = None

    def summary(self):
        """The result as shown to the user. ``flagged`` means Guard said to block.

        A project in Detect mode reports what it finds but never sets
        ``flagged``: then only ``detected`` and ``attack_vectors`` are set.
        """
        vectors = attack_vector_names(self.inbound, self.outbound)
        inbound_flagged = bool(self.inbound and self.inbound["flagged"])
        outbound_flagged = bool(self.outbound and self.outbound["flagged"])
        flagged = inbound_flagged or outbound_flagged
        return {
            "flagged": flagged,
            "inbound_flagged": inbound_flagged,
            "outbound_flagged": outbound_flagged,
            "detected": flagged or bool(vectors),
            "attack_vectors": vectors,
            "llm_error": self.llm_error,
            "openai_response": self.reply,
        }

    def response(self):
        body = {
            "prompt": self.prompt,
            "guardrails_result": self.inbound,
            "guardrails_outbound_result": self.outbound,
            "guardrails_error": self.inbound_error,
            "guardrails_outbound_error": self.outbound_error,
            **self.summary(),
        }
        if self.error:
            body["error"] = self.error
        return body

    def log_entry(self):
        result = {
            **self.summary(),
            "inbound_result": self.inbound,
            "outbound_result": self.outbound,
        }
        scan_error = self.inbound_error or self.outbound_error
        if scan_error:
            result["guardrails_error"] = scan_error
        return {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "prompt": self.prompt,
            "result": result,
            "attack_vectors": result["attack_vectors"],
            "request": {
                "prompt": self.prompt,
                "use_guardrails": self.scan_inbound,
                "use_guardrails_outbound": self.scan_outbound,
                "model_provider": self.provider,
                "model_name": self.model,
            },
            "error": self.error,
        }


def _guard_scan(direction, role, text, api_key, project_id):
    """Scan one message. Returns what call_guard() returns, and logs the outcome."""
    started = time.monotonic()
    result, error = call_guard(api_key, project_id, [{"role": role, "content": text}])
    if result is not None:
        logging.info(
            "Guardrails %s scan ok flagged=%s detected=%s ms=%d %s",
            direction,
            result["flagged"],
            clean_log_text(",".join(detected_types(result)) or "-", 200),
            int((time.monotonic() - started) * 1000),
            prompt_fingerprint(text) if role == "user" else "response_len=%d" % len(text),
        )
        if result.get("breakdown"):
            result["attack_vectors"] = attack_vector_names(result)
    return result, error


def run_guarded_prompt(run, api_key, project_id):
    """Fill in ``run``. Returns the HTTP status.

    Fails closed: when a requested scan fails, the prompt is not sent, or the
    unscanned reply is dropped.
    """
    if run.scan_inbound:
        run.inbound, run.inbound_error = _guard_scan(
            "inbound", "user", run.prompt, api_key, project_id
        )
        if run.inbound_error:
            run.error = (
                "AI Guardrails inbound scan failed (%s). The prompt was not sent to the model."
                % run.inbound_error["message"]
            )
            return 502
        if run.inbound["flagged"]:
            return 200

    try:
        reply = ask_model(run.provider, run.prompt, run.model)
    except ProviderError as exc:
        logging.error("Model call failed (%s): %s", exc.code, exc.message)
        run.llm_error = {"provider": run.provider, "code": exc.code, "message": exc.message}
        run.error = exc.message
        return 200

    if run.scan_outbound:
        run.outbound, run.outbound_error = _guard_scan(
            "outbound", "assistant", reply, api_key, project_id
        )
        if run.outbound_error:
            run.error = (
                "AI Guardrails outbound scan failed (%s). The model response was withheld."
                % run.outbound_error["message"]
            )
            return 502
    run.reply = reply
    return 200
