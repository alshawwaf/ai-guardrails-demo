"""Send prompts and guided scenes, and match them to the gateway logs."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from aiguard.errors import AiguardError

from ..context import GatewayContext
from ..guards import is_connected
from ..jobs import Job

TITLE_MAX_CHARS = 90


def gateway_name(sess: Any) -> Optional[str]:
    return sess.gateway.name if sess.gateway is not None else None


def match_logs(sess: Any) -> Optional[str]:
    """Match the results to the gateway logs; the reason it failed, or None."""
    try:
        failure = sess.correlate()
    except AiguardError as exc:
        return exc.what
    if isinstance(failure, dict) and failure.get("what"):
        return str(failure["what"])
    return None


def _not_read(failure: str) -> str:
    lead = "Could not read the gateway logs"
    return failure if failure.startswith(lead) else "%s: %s" % (lead, failure)


def result_view(sess: Any, result: Any) -> Dict[str, Any]:
    return dict(result.to_dict(), diagnosis=sess.diagnose(result))


def result_views(sess: Any, results: Sequence[Any]) -> List[Dict[str, Any]]:
    return [result_view(sess, r) for r in results]


def send_prompt(ctx: GatewayContext, sess: Any, text: str, *, provider: str, expect: str,
                prompt_id: str, user: str) -> Dict[str, Any]:
    """Send one prompt and describe what happened to it."""
    ctx.refresh_provider_keys(sess)
    result = sess.run_prompt(text, provider=provider, expect=expect, prompt_id=prompt_id)
    failure = match_logs(sess) if is_connected(sess) else None
    view = result_view(sess, result)
    ctx.record(view, gateway=gateway_name(sess), kind="prompt", user=user,
               diagnosis=view["diagnosis"], log=sess.log)
    return {"result": view, "diagnosis": view["diagnosis"],
            "warnings": [_not_read(failure)] if failure else [],
            "summary": sess.summary(), "gateway": gateway_name(sess),
            "connected": is_connected(sess), "local_ip": sess.local_ip}


class SceneRun(object):
    """One guided scene, run as a background job (``run`` is the job function)."""

    def __init__(self, ctx: GatewayContext, sess: Any, scene: Any, *, provider: str,
                 user: str) -> None:
        self.ctx = ctx
        self.sess = sess
        self.scene = scene
        self.provider = provider
        self.user = user

    def steps(self) -> List[Dict[str, Any]]:
        steps = [{"id": p.id, "title": _shorten(p.text)} for p in self.scene.prompts]
        steps.append({"id": "correlate", "title": "Find the gateway logs (SmartConsole)"})
        return steps

    def run(self, job: Job) -> Dict[str, Any]:
        sess, scene = self.sess, self.scene
        self.ctx.refresh_provider_keys(sess)
        results = sess.run_scene(scene.id, provider=self.provider, progress_cb=job.progress_cb)
        self._match(job)
        views = result_views(sess, results)
        for view in views:
            self.ctx.record(view, gateway=gateway_name(sess), kind="scene:%s" % scene.id,
                            user=self.user, diagnosis=view["diagnosis"], log=sess.log)
        return {"scene": scene.to_dict(), "results": views, "summary": sess.summary(),
                "closing_line": sess.closing_line(scene.id, results)}

    def _match(self, job: Job) -> None:
        job.update("correlate", "running", None, "Looking for the matching gateway logs")
        if not is_connected(self.sess):
            job.update("correlate", "skipped", 100, "Not connected: gateway logs not checked")
            return
        failure = match_logs(self.sess)
        if failure:
            job.update("correlate", "warning", 100, _not_read(failure))
        else:
            job.update("correlate", "done", 100, "Gateway logs checked")


def _shorten(text: str) -> str:
    if len(text) <= TITLE_MAX_CHARS:
        return text
    return text[:TITLE_MAX_CHARS - 3].rstrip() + "..."
