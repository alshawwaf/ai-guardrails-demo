"""Prompts, guided scenes, the gateway logs for them and the TLS check."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from flask_login import login_required

from aiguard import scenes as _scenes
from aiguard.errors import AiguardError

from ..errors import BadInput, ok_response
from ..guards import (
    api,
    gateway_context,
    is_connected,
    match_logs,
    provider_field,
    start_job,
    use_session,
    user_id,
)
from ..inputs import ID_RE, choice_field, request_body, text_field
from ..limits import rate_limit
from ..status import status_payload
from . import bp

PROMPT_MAX_CHARS = 20000


def _result_payload(sess: Any, results: Sequence[Any]) -> List[Dict[str, Any]]:
    out = []
    for r in results:
        rd = r.to_dict()
        rd["diagnosis"] = sess.diagnose(r)
        out.append(rd)
    return out


def gateway_name(sess: Any) -> Optional[str]:
    return sess.gateway.name if sess.gateway is not None else None


@bp.route("/api/prompt", methods=["POST"])
@login_required
@api
def api_prompt():
    ctx = gateway_context()
    data = request_body()
    text = text_field(data, "text", label="The prompt", required=True, max_len=PROMPT_MAX_CHARS,
                      multiline=True) or ""
    if not text.strip():
        raise BadInput("The prompt is required", field="text")
    provider = provider_field(data)
    expect = choice_field(data, "expect", ("block", "allow"), label="Expected result",
                          default="block")
    prompt_id = text_field(data, "prompt_id", label="The prompt id", max_len=64,
                           pattern=ID_RE) or "custom"
    if prompt_id != "custom":
        try:
            _scenes.get_prompt(prompt_id)
        except AiguardError:
            prompt_id = "custom"
    _owner, _entry, sess = use_session("send the prompt", create=True)
    rate_limit("prompt", "prompt")
    ctx.refresh_provider_keys(sess)
    result = sess.run_prompt(text, provider=provider, expect=expect, prompt_id=prompt_id)
    warnings: List[str] = []
    if is_connected(sess):
        failure = match_logs(sess)
        if failure:
            warnings.append(failure if failure.startswith("Could not read the gateway logs")
                            else "Could not read the gateway logs: %s" % failure)
    rd = result.to_dict()
    diag = sess.diagnose(result)
    rd["diagnosis"] = diag
    ctx.record(rd, gateway=gateway_name(sess), kind="prompt", user=user_id(), diagnosis=diag,
               log=sess.log)
    return ok_response({"result": rd, "diagnosis": diag, "warnings": warnings,
                        "summary": sess.summary(), "gateway": gateway_name(sess),
                        "connected": is_connected(sess), "local_ip": sess.local_ip})


@bp.route("/api/scene", methods=["POST"])
@login_required
@api
def api_scene():
    ctx = gateway_context()
    data = request_body()
    scene_id = text_field(data, "scene_id", label="The scene", required=True, max_len=64,
                          pattern=ID_RE) or ""
    scene = _scenes.get_scene(scene_id)
    if not scene.prompts:
        raise BadInput("This scene is for a prompt you type yourself",
                       fix=["Type your prompt in the box and press Send"])
    provider = provider_field(data)
    owner, entry, sess = use_session("start the scene", create=True)
    rate_limit("scene", "scene")
    user = user_id()

    def run(job):
        ctx.refresh_provider_keys(sess)
        results = sess.run_scene(scene.id, provider=provider, progress_cb=job.progress_cb)
        job.update("correlate", "running", None, "Looking for the matching gateway logs")
        if is_connected(sess):
            failure = match_logs(sess)
            if failure:
                job.update("correlate", "warning", 100,
                           failure if failure.startswith("Could not read the gateway logs")
                           else "Could not read the gateway logs: %s" % failure)
            else:
                job.update("correlate", "done", 100, "Gateway logs checked")
        else:
            job.update("correlate", "skipped", 100, "Not connected: gateway logs not checked")
        out = _result_payload(sess, results)
        gw_name = gateway_name(sess)
        for rd in out:
            ctx.record(rd, gateway=gw_name, kind="scene:%s" % scene.id, user=user,
                       diagnosis=rd.get("diagnosis"), log=sess.log)
        return {"scene": scene.to_dict(), "results": out, "summary": sess.summary(),
                "closing_line": sess.closing_line(scene.id, results)}

    steps = [{"id": p.id, "title": p.text if len(p.text) <= 90 else p.text[:87].rstrip() + "..."}
             for p in scene.prompts]
    steps.append({"id": "correlate", "title": "Find the gateway logs (SmartConsole)"})
    return start_job(owner, entry, "scene", run, steps=steps, label="scene %s" % scene.id)


@bp.route("/api/correlate", methods=["POST"])
@login_required
@api
def api_correlate():
    _owner, _entry, sess = use_session("look for the logs again", connected=True)
    rate_limit("correlate", "log search")
    failure = match_logs(sess)
    return ok_response({"results": _result_payload(sess, list(sess.results)),
                        "summary": sess.summary(), "warnings": [failure] if failure else [],
                        "correlate_error": sess.correlate_error})


@bp.route("/api/tls-check", methods=["POST"])
@login_required
@api
def api_tls_check():
    """TLS handshake towards a provider through the gateway (no prompt is sent)."""
    data = request_body()
    provider = provider_field(data)
    _owner, _entry, sess = use_session("check again", create=True)
    rate_limit("tls-check", "TLS check")
    return ok_response({"tls": sess.tls_check(provider), "provider": provider})


@bp.route("/api/results/clear", methods=["POST"])
@login_required
@api
def api_clear_results():
    """Start a new demo: forget the prompts sent so far, keep the connection, the key and
    the installed policy. What is in the app's Logs stays there."""
    owner, entry, sess = use_session("clear the results")
    sess.clear_results()
    gateway_context().jobs.forget(owner, "scene")
    return ok_response({"status": status_payload(owner, entry)})


@bp.route("/api/discard", methods=["POST"])
@login_required
@api
def api_discard():
    """Discard the unpublished changes of this browser's management session."""
    owner, entry, sess = use_session("discard", connected=True)
    return ok_response({"discarded": sess.discard(), "status": status_payload(owner, entry)})


@bp.route("/api/scenes", methods=["GET"])
@login_required
@api
def api_scenes():
    return ok_response({"scenes": _scenes.list_scenes(),
                        "providers": gateway_context().providers()})
