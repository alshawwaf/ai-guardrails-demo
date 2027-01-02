"""``aiguard demo``: send the prompts and show what the gateway did."""

from __future__ import annotations

from ... import probe as _probe
from ... import scenes as _scenes
from ...errors import AiguardError
from ..run import _Run


def cmd_demo(run: _Run) -> int:
    s = run.open()
    prov = run.setup_provider()
    guided = bool(run.arg("guided"))
    run.banner()
    dot = " %s " % run.c.g("dot")
    last = run.state.last()
    info = _probe.provider_info(prov)
    model = run.arg("model") or info.get("model")
    if run.provider_key_set or info.get("key_configured"):
        key_kind = "real key"
    else:
        key_kind = "dummy key"
    gw_name = run.arg("gateway") or last.get("gateway")
    bits = [str(gw_name)] if gw_name else []
    profile = run.last_profile()
    if profile:
        bits.append("profile %s" % profile)
    bits += ["provider %s (%s)" % (prov, model), key_kind]
    run.section(6 if guided else None, 6, "Live demo", dot.join(bits))
    if key_kind == "dummy key":
        run.note("No %s key: the provider answers 401 to what gets through; blocks show the same. "
                 "Pass --provider-key-env VAR or set %s for real answers." % (prov, info.get("env")))
    run.tls_check(prov)
    connected = run.connect_for_logs()
    if connected:
        run.last_install()
    prompt = run.arg("prompt")
    if prompt is not None:
        if not str(prompt).strip():
            raise AiguardError("--prompt is empty", code="cli.empty_prompt",
                               fix=["Pass the text to send: --prompt \"...\""],
                               state="Nothing was sent.")
        run.p()
        run.p("  %s %s" % (run.st(run.c.g("arrow"), "magenta"), run.bold("Your prompt")))
        run.stage = "send your prompt"
        r = s.run_prompt(str(prompt), provider=prov, expect=run.arg("expect") or "block",
                         prompt_id="custom")
        if connected:
            run.correlate()
        run.show_result(r)
    else:
        if run.arg("scene"):
            scenes = [_scenes.get_scene(run.args.scene)]
        else:
            scenes = list(_scenes.SCENES)
        for scene in scenes:
            run.play_scene(scene, explicit=bool(run.arg("scene")), provider=prov,
                           connected=connected)
    return run.finish_demo(connected)
