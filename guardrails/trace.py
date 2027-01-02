"""What is shown, returned and stored about a run: the trace, and the older fields."""

import uuid
from datetime import datetime

from guardrails import expectation
from guardrails.documents import with_places
from guardrails.guard_client import short_names
from guardrails.outbound import as_curl
from guardrails.pipeline import attack_vectors, detection_view
from guardrails.providers.registry import MODEL_PROVIDERS
from guardrails.verdicts import verdict_of_stages

TRACE_VERSION = 1
# An unscanned reply never leaves the server, not even in the recorded requests.
NOT_SHOWN = "[not shown: this reply could not be scanned]"


class RunReport:
    """The views of one finished run. They share the id and the time."""

    def __init__(self, run):
        self.run = run
        self.id = str(uuid.uuid4())
        self.time = datetime.now().astimezone()
        self.trace = self._trace()

    # -- the trace --------------------------------------------------------------

    def _trace(self):
        run, request = self.run, self.run.request
        stages = [guard_view(run.inbound), self._model_view(), guard_view(run.outbound)]
        if run.outbound.status == "error":
            _hide_reply(stages)
        verdict = verdict_of_stages(stages)
        return {
            "version": TRACE_VERSION,
            "id": self.id,
            "created_at": self.time.isoformat(timespec="seconds"),
            "mode": "scan_only" if request.scan_only else "full",
            "on_personal_data": "mask" if request.mask_personal_data else "block",
            "compare": run.compare,
            "scenario": request.scenario and expectation.view(
                request.scenario, verdict, stages, request.scan_only),
            "input": {"messages": request.messages, "tools": request.tools,
                      "documents": with_places(request.documents, request.messages)},
            "verdict": verdict,
            "stopped_at": next(
                (s["id"] for s in stages if s["status"] in ("block", "error")), None),
            "total_ms": run.total_ms,
            "attack_vectors": attack_vectors(run),
            "stages": stages,
            "delivered": self._delivered(),
            "withheld": self._withheld(),
            "error": run.error,
        }

    def _model_view(self):
        stage, result = self.run.model, self.run.model.result
        return {
            "id": stage.id,
            "kind": stage.kind,
            "status": stage.status,
            "ms": stage.exchange.ms if stage.exchange else None,
            "provider": stage.provider,
            "provider_name": MODEL_PROVIDERS[stage.provider].NAME,
            "model": result.model if result else self.run.request.model,
            "finish_reason": result.finish_reason if result else None,
            "truncated": result.truncated if result else False,
            "tool_calls": result.tool_calls if result else [],
            "error": stage.error,
            **_exchange_view(stage.exchange),
        }

    def _delivered(self):
        """What the user gets. ``reason`` says why there is nothing, or what was changed."""
        run, result = self.run, self.run.model.result
        nothing = {"text": None, "segments": [], "tool_calls": []}
        if run.request.scan_only:
            return {**nothing, "reason": "scan_only"}
        for stage in (run.inbound, run.outbound):
            if stage.stops:
                reason = "blocked_" + stage.id if stage.status == "block" else "scan_error"
                return {**nothing, "reason": reason}
        if result is None:
            return {**nothing, "reason": "model_error"}
        if run.outbound.status == "mask":
            return {
                "text": run.outbound.messages[-1]["content"],
                "segments": _delivered_pieces(run.outbound),
                "tool_calls": result.tool_calls,
                "reason": "masked",
            }
        pieces = [{"text": result.text, "type": None, "masked": False}] if result.text else []
        return {"text": result.text, "segments": pieces, "tool_calls": result.tool_calls,
                "reason": "delivered"}

    def _withheld(self):
        """The reply that was kept back or changed, for the presenter. None without one."""
        result, status = self.run.model.result, self.run.outbound.status
        if result is None or status not in ("block", "mask"):
            return None
        return {
            "text": result.text,
            "tool_calls": result.tool_calls if status == "block" else [],
            "reason": "blocked_outbound" if status == "block" else "masked",
        }

    # -- the fields /api/analyze had before the trace --------------------------

    def summary(self):
        """``flagged`` means that a scan stopped the run. Something that was only
        reported or masked sets ``detected`` and ``attack_vectors``."""
        run = self.run
        inbound = run.inbound.status == "block"
        outbound = run.outbound.status == "block"
        vectors = self.trace["attack_vectors"]
        return {
            "flagged": inbound or outbound,
            "inbound_flagged": inbound,
            "outbound_flagged": outbound,
            "detected": inbound or outbound or bool(vectors),
            "attack_vectors": vectors,
            "llm_error": run.model.error,
            "openai_response": self.trace["delivered"]["text"] or None,
        }

    def response(self):
        """The answer of /api/analyze: the trace, and the older fields next to it."""
        run = self.run
        body = {
            "prompt": run.request.prompt,
            "guardrails_result": _guard_answer(run.inbound),
            "guardrails_outbound_result": _guard_answer(run.outbound),
            "guardrails_error": run.inbound.error,
            "guardrails_outbound_error": run.outbound.error,
            **self.summary(),
            "trace": with_curl(self.trace),
        }
        if run.error:
            body["error"] = run.error
        return body

    def log_entry(self):
        """The run as store_run() takes it."""
        run, request = self.run, self.run.request
        result = {
            **self.summary(),
            "inbound_result": _guard_answer(run.inbound),
            "outbound_result": _guard_answer(run.outbound),
        }
        scan_error = run.inbound.error or run.outbound.error
        if scan_error:
            result["guardrails_error"] = scan_error
        return {
            "id": self.id,
            "timestamp": self.time.strftime("%Y-%m-%d %H:%M:%S"),
            "prompt": request.prompt,
            "result": result,
            "attack_vectors": result["attack_vectors"],
            "request": {
                "prompt": request.prompt,
                "use_guardrails": run.inbound.status != "off",
                "use_guardrails_outbound": run.outbound.status != "off",
                "model_provider": request.provider,
                "model_name": request.model,
                "mode": self.trace["mode"],
                "on_personal_data": self.trace["on_personal_data"],
                "scenario": self.trace["scenario"],
            },
            "error": run.error,
            "verdict": self.trace["verdict"],
            "provider": None if request.scan_only else request.provider,
            "model": None if request.scan_only else self.trace["stages"][1]["model"],
            "total_ms": run.total_ms,
            "trace": self.trace,
        }


def guard_view(stage):
    """One scan, with all its evidence."""
    scan = stage.scan
    return {
        "id": stage.id,
        "kind": stage.kind,
        "status": stage.status,
        "ms": stage.exchange.ms if stage.exchange else None,
        "mode": scan.mode if scan else None,
        "flagged": scan.flagged if scan else None,
        "request_uuid": scan.request_id if scan else (stage.error or {}).get("request_id"),
        "detectors": [detection_view(stage, d) for d in scan.detectors] if scan else [],
        "spans": [
            {"start": span.start, "end": span.end, "type": span.type,
             "message_id": index, "target": stage.target_at(index)}
            for index, span in stage.spans
        ],
        "texts": stage.texts,
        "error": stage.error,
        **_exchange_view(stage.exchange),
    }


def _exchange_view(exchange):
    if exchange is None:
        return {"request": None, "response": None}
    return {"request": exchange.request_view(), "response": exchange.response_view()}


def _delivered_pieces(stage):
    """The masked reply in pieces that are ready to show."""
    last = len(stage.messages) - 1
    pieces = next(text["segments"] for text in stage.texts if text["message_id"] == last)
    return [
        {"text": p["text"] if p["replacement"] is None else p["replacement"],
         "type": p["type"], "masked": p["replacement"] is not None}
        for p in pieces
    ]


def _hide_reply(stages):
    _inbound, model, outbound = stages
    if model["status"] != "run":
        return  # the scanned reply came from the caller
    model["tool_calls"] = []
    model["response"] = {**model["response"], "body": NOT_SHOWN}
    body = outbound["request"]["body"]
    messages = [*body["messages"][:-1], {"role": "assistant", "content": NOT_SHOWN}]
    outbound["request"] = {**outbound["request"], "body": {**body, "messages": messages}}
    if outbound["response"]:
        outbound["response"] = {**outbound["response"], "body": NOT_SHOWN}


def _guard_answer(stage):
    """Guard's answer with the short detector names that older pages read. The answer
    exactly as it arrived is in the trace."""
    if stage.scan is None:
        return None
    return {**stage.scan.raw, "attack_vectors": short_names(stage.types)}


def with_curl(trace):
    """The trace with a ready command next to every recorded request.

    It is not stored: it only repeats the request.
    """
    if not trace:
        return None
    stages = []
    for stage in trace["stages"]:
        request = stage.get("request")
        if request:
            stage = {**stage, "request": {**request, "curl": as_curl(request)}}
        stages.append(stage)
    return {**trace, "stages": stages}
