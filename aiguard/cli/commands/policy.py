"""Commands that check, change or restore the policy: setup, preflight, plan, apply, rollback
and fix.
"""

from __future__ import annotations

from ... import redact as _redact
from ...errors import AiguardError, ApprovalError, PlanError
from ...plan import undo_preview
from ..exitcodes import EXIT_BLOCKED, EXIT_ERROR, EXIT_MISMATCH, EXIT_OK
from ..helpers import _unique
from ..progress import _Progress
from ..run import _Run


def cmd_setup(run: _Run) -> int:
    run.open()
    run.banner()
    total = 6
    run.section(1, total, "Connect to management")
    run.connect(wizard=True)
    run.section(2, total, "Discover gateways")
    gw = run.pick_gateway(wizard=True)
    run.section(3, total, "Preflight")
    report = run.preflight()
    report = run.offer_https_fix(gw, report)
    if not report.ok:
        run.p()
        given = True if run.arg("continue_anyway") else (None if run.c.interactive else False)
        if not run.ask_yes_no("Continue anyway? The demo will probably not block anything",
                              default=False, given=given):
            run.p()
            run.p("  Stopped before any change. Fix the blocking checks above, then run "
                  "aiguard setup again.")
            run.log.info("cli", "setup stopped at preflight", blocking=[c.id for c in report.blocking()])
            return EXIT_BLOCKED
    prov = run.setup_provider()
    run.section(4, total, "Build the demo policy")
    options = run.plan_options(gw, wizard=True)
    plan = run.build_plan(options)
    run.p()
    if not run.approve(plan):
        return run.cancelled()
    run.section(5, total, "Publish and install")
    res = run.apply(plan)
    ok = True
    if res.installed and not run.arg("skip_enforcement"):
        ok = run.enforcement(prov)
    run.p()
    if res.rollback_id:
        run.p("  Undo everything later with  %s" % run.bold("aiguard rollback %s" % res.rollback_id))
    if ok:
        run.p("  Ready. Start the demo with  %s" % run.bold("aiguard demo --guided"))
    else:
        run.p("  Setup finished, but the gateway did not block the test prompt yet. Check the "
              "reasons above, then try: aiguard demo --scene injection")
    run.p("  Everything above is in %s" % run.log.path)
    return EXIT_OK if ok else EXIT_MISMATCH


def cmd_preflight(run: _Run) -> int:
    run.open()
    run.banner()
    run.connect()
    run.pick_gateway()
    run.p()
    report = run.preflight()
    if not report.ok:
        if "https-inspection" in report.fixable():
            run.p("  Next: %s   (asks for approval)" % run.bold("aiguard fix https-inspection"))
        elif "https-rule" in report.fixable():
            run.p("  Next: %s   (asks for approval)"
                  % run.bold("aiguard fix https-inspection --add-rule"))
        return EXIT_BLOCKED
    run.p("  Next: %s to review the change, or %s" % (run.bold("aiguard plan"),
                                                     run.bold("aiguard setup")))
    return EXIT_OK


def cmd_plan(run: _Run) -> int:
    run.open()
    run.banner()
    run.connect()
    gw = run.pick_gateway()
    run.p()
    options = run.plan_options(gw, wizard=False)
    plan = run.build_plan(options)
    if run.verbose:
        run.show_api_calls(plan)
    run.p()
    run.p("  Read-only: nothing was written. To apply exactly this plan:")
    run.p("    %s" % run.bold(run.apply_command(plan.plan_id)))
    return EXIT_OK


def cmd_apply(run: _Run) -> int:
    run.open()
    run.banner()
    run.connect()
    gw = run.pick_gateway()
    prov = run.setup_provider()
    run.p()
    options = run.plan_options(gw, wizard=False)
    plan = run.build_plan(options)
    wanted = run.arg("plan_id")
    if wanted and str(wanted).strip().lower() != plan.plan_id:
        raise ApprovalError(
            "The plan changed since it was reviewed",
            why="You reviewed plan %s; with the current objects and options the plan is %s."
                % (_redact.redact(str(wanted))[:24], plan.plan_id),
            fix=["Check the plan above. If it is what you want: %s" % run.apply_command(plan.plan_id),
                 "Use the same options as for aiguard plan, so the same plan is rebuilt"],
            state="Nothing was changed.")
    run.p()
    if not run.approve(plan):
        return run.cancelled()
    run.section(None, 0, "Publish and install")
    res = run.apply(plan)
    ok = True
    if res.installed and not run.arg("skip_enforcement"):
        ok = run.enforcement(prov)
    run.p()
    if res.rollback_id:
        run.p("  Undo later with  %s" % run.bold("aiguard rollback %s" % res.rollback_id))
    run.p("  %s" % (res.message or "Done."))
    return EXIT_OK if ok else EXIT_MISMATCH


def cmd_rollback(run: _Run) -> int:
    s = run.open()
    run.banner()
    info = run.connect() or {}
    rid = run.arg("rollback_id")
    server = info.get("server") or run.arg("server") or run.state.last().get("server")
    install = not run.arg("no_install")
    point = (run.state.get_rollback(rid) if rid else
             s.latest_rollback(install=install) if s.client is not None else None)
    if point is None:
        raise PlanError(
            ("Rollback point %s was not found" % rid) if rid else
            "There is nothing to roll back on %s" % server,
            code="plan.rollback_not_found",
            why="Rollback points are kept in %s." % run.state.path,
            fix=["List them: aiguard status",
                 "Or remove the objects in SmartConsole (their comments say \"Created by AI Guard "
                 "Demo Kit\")"],
            state="Nothing was changed.")
    dot = " %s " % run.c.g("dot")
    run.p()
    run.p("  %s %s  %s" % (run.bold("Rollback"), run.bold(str(point.get("id"))), dot.join(
        str(x) for x in (point.get("summary"), point.get("created_at"), point.get("status")) if x)))
    for undo in undo_preview(point):
        run.p("    %s %s %s" % (run.st("-", "red"), str(undo["command"] or "undo").ljust(22),
                                undo["describe"]))
        if undo["note"]:
            run.p("    %s %s" % (run.st(run.c.g("warn"), "amber"), undo["note"]))
    run.p("    %s %s" % (run.st(run.c.g("to"), "blue"),
                         "publish and install-policy" if install else
                         "publish (the policy is not installed, so the gateway keeps enforcing "
                         "the demo policy until you install it)"))
    if not run.arg("yes"):
        if not run.ask_yes_no("Undo these changes now?", default=False):
            return run.cancelled()
    run.stage = "rollback %s" % point.get("id")
    progress = _Progress(run)
    res = s.rollback(str(point.get("id")), progress_cb=progress, install=install)
    run._clear_live()
    for w in _unique(res.warnings):
        run.p("  %s %s" % (run.st(run.c.g("warn"), "amber"), w))
    if not res.ok:
        run.render_error(res.error or AiguardError(res.message or "Rollback failed"),
                         header="rollback %s" % point.get("id"))
        return EXIT_ERROR
    run.p()
    run.line("ok" if res.complete else "warn", "Rolled back" if res.complete else
             "Partly rolled back", str(point.get("id")), res.message or "")
    left = (run.state.get_rollback(point.get("id")) or {}).get("objects")
    # With --no-install the user knows that the installation is still to do.
    return EXIT_OK if res.complete or (not install and not left) else EXIT_MISMATCH


def cmd_fix(run: _Run) -> int:
    run.open()
    run.banner()
    run.connect()
    gw = run.pick_gateway()
    add_rule = bool(run.arg("add_rule"))
    learning = str(getattr(gw, "https_deployment_mode", "") or "").lower() == "learning"
    if gw.blade("https_inspection") is True and not add_rule and not learning:
        run.p()
        run.line("ok", "HTTPS Inspection", "already on for %s" % gw.name,
                 "if the provider traffic is still not inspected: aiguard fix https-inspection "
                 "--add-rule (adds an Inspect rule for this computer); aiguard preflight checks it")
        return EXIT_OK
    if learning:
        run.line("warn", "HTTPS Inspection", "Learning mode on %s" % gw.name,
                 "the plan sets Full mode")
    if gw.blade("https_inspection") is None:
        run.line("warn", "HTTPS Inspection", "state unknown", "the plan turns it on")
    status = run.https_fix(gw, add_rule=add_rule)
    if status == "unsupported":
        return EXIT_BLOCKED
    if status == "applied":
        run.p("  Next: %s, then %s" % (run.bold("aiguard trust-ca"), run.bold("aiguard preflight")))
    return EXIT_OK
