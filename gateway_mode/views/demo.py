"""Prompts, guided scenes, the gateway logs for them and the TLS check."""

from __future__ import annotations

from flask_login import login_required

from aiguard import scenes as _scenes
from aiguard.errors import AiguardError

from ..errors import BadInput, ok_response
from ..guards import (
    api,
    gateway_context,
    provider_field,
    start_job,
    use_session,
    user_id,
)
from ..inputs import ID_RE, choice_field, request_body, text_field
from ..limits import rate_limit
from ..services.demo import SceneRun, match_logs, result_views, send_prompt, tls_text
from ..status import status_payload
from . import bp

PROMPT_MAX_CHARS = 20000


@bp.route("/api/prompt", methods=["POST"])
@login_required
@api
def api_prompt():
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
    return ok_response(send_prompt(gateway_context(), sess, text, provider=provider,
                                   expect=expect, prompt_id=prompt_id, user=user_id()))


@bp.route("/api/scene", methods=["POST"])
@login_required
@api
def api_scene():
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
    run = SceneRun(gateway_context(), sess, scene, provider=provider, user=user_id())
    return start_job(owner, entry, "scene", run.run, steps=run.steps(),
                     label="scene %s" % scene.id,
                     target={"scene_id": scene.id, "provider": provider})


@bp.route("/api/correlate", methods=["POST"])
@login_required
@api
def api_correlate():
    """Look for the gateway logs again. With ``scene_id`` and the ``result_ids`` of its run the
    answer has the ``closing_line`` too: a log that was found can turn it into the scene's own."""
    data = request_body()
    scene_id = text_field(data, "scene_id", label="The scene", max_len=64, pattern=ID_RE)
    result_ids = data.get("result_ids") or []
    if not isinstance(result_ids, list):
        raise BadInput("result_ids must be a list", field="result_ids")
    _owner, _entry, sess = use_session("look for the logs again", connected=True)
    rate_limit("correlate", "log search")
    failure = match_logs(sess)
    run = [r for r in sess.results if r.id in result_ids]
    return ok_response({"results": result_views(sess, list(sess.results)),
                        "closing_line": sess.closing_line(scene_id, run) if scene_id else "",
                        "summary": sess.summary(), "warnings": [failure] if failure else [],
                        "correlate_error": sess.correlate_error})


@bp.route("/api/tls-check", methods=["POST"])
@login_required
@api
def api_tls_check():
    """TLS handshake towards a provider through the gateway (no prompt is sent). It opens a
    connection to that provider, so the page only asks for it when the user does."""
    data = request_body()
    provider = provider_field(data)
    _owner, _entry, sess = use_session("check again", create=True)
    rate_limit("tls-check", "TLS check")
    tls = sess.tls_check(provider)
    return ok_response({"tls": tls, "text": tls_text(tls), "provider": provider})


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
