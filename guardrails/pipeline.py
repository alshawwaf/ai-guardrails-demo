"""One guarded run: scan the prompt, ask the model, scan the reply."""

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any

from guardrails.guard_client import Detection, ScanError, ScanResult, screen, short_names
from guardrails.outbound import Exchange, log_reason
from guardrails.providers.base import ChatResult, ProviderError
from guardrails.providers.registry import ask
from guardrails.spans import Span, locate, masked_text, merge, repeats, segments
from guardrails.textsafe import clean_log_text, prompt_fingerprint

_TARGETS = {"user": "prompt", "tool": "tool_result", "assistant": "history"}


@dataclass(frozen=True)
class GuardAccess:
    """Key and project of AI Guardrails, read once for a run."""

    api_key: str
    project_id: str = ""


@dataclass(frozen=True)
class RunRequest:
    """What a caller of /api/analyze asked for."""

    prompt: str  # the last user text; the title of the run
    messages: list[dict]
    provider: str
    model: str | None = None
    tools: list[dict] = field(default_factory=list)
    documents: list[dict] = field(default_factory=list)  # documents.py; their text is in messages
    scenario: dict | None = None  # the entry of the library this run shows
    scan_inbound: bool = False
    scan_outbound: bool = False
    scan_only: bool = False
    mask_personal_data: bool = False


@dataclass
class GuardStage:
    """One scan. ``status`` is off, skip, pass, detect, mask, block or error."""

    id: str
    status: str = "off"
    messages: list[dict] = field(default_factory=list)  # as they go on: masked if need be
    scan: ScanResult | None = None
    error: dict | None = None
    exchange: Exchange | None = None
    spans: list[tuple] = field(default_factory=list)  # (message index, Span)
    texts: list[dict] = field(default_factory=list)
    kind = "guard"

    @property
    def stops(self):
        """True when the run ends at this stage."""
        return self.status in ("block", "error")

    def target_of(self, detection):
        """What a detection is about: prompt, reply, tool_result, history, system or tool."""
        if detection.tool_id is not None:
            return "tool"
        return self.target_at(self.message_index(detection))

    def target_at(self, index):
        """Whose text a message is: prompt, reply, tool_result, history or system."""
        role = self.messages[index]["role"]
        if role == "assistant" and index == len(self.messages) - 1:
            return "reply"
        return _TARGETS.get(role, "system")

    def message_index(self, found):
        """Guard names the message. An answer that does not is about the last one."""
        index = found.message_id
        last = len(self.messages) - 1
        return index if index is not None and 0 <= index <= last else last

    @property
    def types(self):
        """The types of everything this scan found."""
        return [hit.type for hit in self.scan.hits] if self.scan else []


@dataclass
class ModelStage:
    """The model call. ``status`` is off, skip, run or error."""

    provider: str
    status: str = "skip"
    result: ChatResult | None = None
    error: dict | None = None
    exchange: Exchange | None = None
    id = "model"
    kind = "llm"


@dataclass
class GuardedRun:
    """A request and everything that happened to it."""

    request: RunRequest
    inbound: GuardStage
    model: ModelStage
    outbound: GuardStage
    error: str | None = None
    total_ms: int = 0
    compare: dict | None = None  # which side of a comparison this is

    @property
    def http_status(self):
        """502 when a requested scan failed, else 200."""
        return 502 if "error" in (self.inbound.status, self.outbound.status) else 200


def run_guarded(request, guard):
    """Run the request. Fails closed: when a requested scan fails or blocks, the prompt
    is not sent to the model, or the reply is not delivered."""
    run = _planned(request)
    started = time.perf_counter()
    try:
        _run_stages(run, guard)
    finally:
        run.total_ms = round((time.perf_counter() - started) * 1000)
    return run


def run_comparison(request, guard):
    """The same request twice: without any scan, and with both. Returns the two runs."""
    variants = [
        replace(request, scan_inbound=False, scan_outbound=False, mask_personal_data=False),
        replace(request, scan_inbound=True, scan_outbound=True),
    ]
    # A local model answers one prompt at a time; two would only slow each other down.
    workers = 1 if request.provider == "ollama" else 2
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return tuple(pool.map(lambda variant: run_guarded(variant, guard), variants))


def _planned(request):
    """A run in which nothing happened yet: every wanted stage is "skip"."""
    inbound, outbound = request.scan_inbound, request.scan_outbound
    if request.scan_only:
        # A conversation that ends with the assistant is a reply to be judged.
        outbound = request.messages[-1]["role"] == "assistant"
        inbound = not outbound
    return GuardedRun(
        request=request,
        inbound=GuardStage("inbound", "skip" if inbound else "off"),
        model=ModelStage(request.provider, "off" if request.scan_only else "skip"),
        outbound=GuardStage("outbound", "skip" if outbound else "off"),
    )


def _run_stages(run, guard):
    request, messages = run.request, run.request.messages
    if run.inbound.status != "off":
        _scan(run, run.inbound, messages, request.tools, guard)
        messages = run.inbound.messages
        if run.inbound.stops or request.scan_only:
            return
    if run.model.status != "off":
        _ask_model(run, messages)
        if run.model.result is None:
            return
        messages = [*messages, run.model.result.as_message()]
    if run.outbound.status != "off":
        # Tool definitions are screened in every request that has them: once is enough.
        tools = request.tools if run.inbound.status == "off" else []
        _scan(run, run.outbound, messages, tools, guard)


def _ask_model(run, messages):
    stage, request = run.model, run.request
    try:
        stage.result = ask(request.provider, messages, request.model, request.tools or None)
    except ProviderError as exc:
        logging.error("Model call of %s failed (%s): %s", request.provider, exc.code,
                      log_reason(exc.exchange, exc.message))
        stage.status, stage.exchange = "error", exc.exchange
        stage.error = {"provider": request.provider, "code": exc.code, "message": exc.message}
        run.error = exc.message
        return
    stage.status, stage.exchange = "run", stage.result.exchange


_FAILED_SCAN_EFFECT = {
    "inbound": "The prompt was not sent to the model.",
    "outbound": "The model response was withheld.",
}


def _scan(run, stage, messages, tools, guard):
    stage.messages = messages
    try:
        stage.scan = screen(messages, guard.api_key, guard.project_id, tools=tools)
    except ScanError as exc:
        stage.status, stage.error, stage.exchange = "error", exc.details, exc.exchange
        effect = "" if run.request.scan_only else " " + _FAILED_SCAN_EFFECT[stage.id]
        run.error = "AI Guardrails %s scan failed (%s).%s" % (stage.id, exc.message, effect)
        return
    stage.exchange = stage.scan.exchange
    all_located = _locate_matches(stage)
    stage.status = _decide(run, stage, all_located)
    _cut_texts(stage)
    last_text = messages[-1]["content"]
    logging.info(
        "Guardrails %s scan ok status=%s flagged=%s detected=%s ms=%d %s",
        stage.id,
        stage.status,
        stage.scan.flagged,
        clean_log_text(",".join(stage.types) or "-", 200),
        stage.exchange.ms,
        "response_len=%d" % len(last_text)
        if messages[-1]["role"] == "assistant" else prompt_fingerprint(last_text),
    )


def _locate_matches(stage):
    """Fill in stage.spans. False when the place of a match is not certain."""
    complete = True
    for match in stage.scan.matches:
        index = stage.message_index(match)
        span = locate(stage.messages[index]["content"], match)
        if span:
            stage.spans.append((index, span))
        complete = complete and span is not None
    return complete


def _decide(run, stage, all_located):
    hits = stage.scan.hits
    if stage.scan.flagged:
        can_mask = (run.request.mask_personal_data and all_located and _only_personal_data(stage)
                    and not _found_in_tool_calls(stage))
        return "mask" if can_mask else "block"
    if stage.id == "outbound" and run.inbound.status != "off":
        # Guard looks at the prompt again next to the reply. The first scan reported that.
        reported = {(run.inbound.message_index(hit), hit.type)
                    for hit in run.inbound.scan.hits if hit.tool_id is None}
        hits = [hit for hit in hits if (stage.message_index(hit), hit.type) not in reported]
    return "detect" if hits else "pass"


def is_personal_data(detector_type):
    """True for the detector types that Mask can hide."""
    return detector_type == "pii" or detector_type.startswith("pii/")


def _only_personal_data(stage):
    """True when hiding the located personal data removes every reason for the block."""
    places = {(index, span.type) for index, span in stage.spans}
    hits = stage.scan.hits
    return bool(hits) and all(
        is_personal_data(hit.type)
        and hit.tool_id is None
        and (stage.message_index(hit), hit.type) in places
        # Only the text is masked. The arguments of a tool call would go out unchanged.
        and not stage.messages[stage.message_index(hit)].get("tool_calls")
        # A prompt that already went to the model cannot be masked any more.
        and (stage.id == "inbound" or stage.target_of(hit) == "reply")
        for hit in hits
    )


def _found_values(stage):
    """The personal data that was found, each as (text, type)."""
    return list(dict.fromkeys(
        (stage.messages[index]["content"][span.start:span.end], span.type)
        for index, span in stage.spans if is_personal_data(span.type)))


def _goes_on(stage, index):
    """True when a message is still to be sent. Before a reply, everything has been sent already."""
    return stage.id == "inbound" or index == len(stage.messages) - 1


def _found_in_tool_calls(stage):
    """True when a found value also stands in the arguments of a tool call, which are not masked."""
    arguments = [text for index, message in enumerate(stage.messages) if _goes_on(stage, index)
                 for call in message.get("tool_calls") or []
                 for text in _texts_in(call["function"]["arguments"])]
    return any(repeats(text, value, kind)
               for value, kind in _found_values(stage) for text in arguments)


def _texts_in(arguments):
    """The names and values in the arguments of a tool call, without the escapes of JSON."""
    try:
        waiting = [json.loads(arguments)]
    except ValueError:
        return [arguments]
    texts = []
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            waiting += [*value, *value.values()]
        elif isinstance(value, list):
            waiting += value
        else:
            texts.append(str(value))
    return texts


def _add_repeats(stage):
    """Find the same personal data wherever else it stands. Guard may name one place only, and
    a text that is called masked must not still hold the value."""
    found = _found_values(stage)
    for index, message in enumerate(stage.messages):
        # The operator wrote the system prompt.
        if not _goes_on(stage, index) or message["role"] in ("system", "developer"):
            continue
        for value, kind in found:
            known = [span for at, span in stage.spans if at == index]
            stage.spans += [
                (index, span) for span in repeats(message["content"], value, kind)
                if not any(k.start < span.end and span.start < k.end for k in known)]


def _cut_texts(stage):
    """Texts with something found in them, in pieces; and the masked messages."""
    masked = stage.status == "mask"
    if masked:
        _add_repeats(stage)
    messages = list(stage.messages)
    for index in sorted({index for index, _span in stage.spans}):
        found: list[Span] = [
            span for at, span in stage.spans
            if at == index and (not masked or is_personal_data(span.type))
        ]
        pieces = segments(messages[index]["content"], merge(found), mask=masked)
        stage.texts.append(
            {"message_id": index, "target": stage.target_at(index), "segments": pieces})
        if masked:
            changed: dict[str, Any] = {**messages[index], "content": masked_text(pieces)}
            messages[index] = changed
    stage.messages = messages


def attack_vectors(run):
    """Short names of everything the scans detected, once each."""
    return short_names(run.inbound.types + run.outbound.types)


def detection_view(stage, detection: Detection):
    """One entry of 'detectors' in the trace."""
    return {
        **detection.as_dict(),
        "name": short_names([detection.type])[0],
        "target": stage.target_of(detection),
    }
