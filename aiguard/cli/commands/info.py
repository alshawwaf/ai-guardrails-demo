"""Commands that only show something: logs, status and version."""

from __future__ import annotations

import json
import platform
from pathlib import Path
from typing import List, Optional

from ... import __version__
from ... import envdefaults as _envdefaults
from ... import paths as _paths
from ... import runlog as _runlog
from ...errors import AiguardError
from ...state import FINISHED_POINTS_SHOWN, open_and_recent, shown_status
from ..exitcodes import EXIT_OK
from ..helpers import _preview
from ..run import _Run


def _read_jsonl(path: Path) -> List[dict]:
    out: List[dict] = []
    try:
        with open(str(path), "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        return []
    return out


def _latest_report(home: Path) -> Optional[Path]:
    d = _paths.reports_dir(home, create=False)
    try:
        files = [p for p in d.glob("*.html") if p.is_file()]
    except OSError:
        return None
    if not files:
        return None
    return max(files, key=lambda p: (p.stat().st_mtime, p.name))


def cmd_logs(run: _Run) -> int:
    path = _runlog.latest_log(run.home)
    if path is None:
        run.p("  No logs yet in %s" % _paths.logs_dir(run.home, create=False))
        return EXIT_OK
    if run.arg("path"):
        run.c.print(str(path))
        return EXIT_OK
    errors_only = bool(run.arg("errors"))
    n = run.arg("lines") or (200 if errors_only or run.arg("json") else 80)
    n = max(1, int(n))
    if errors_only or run.arg("json"):
        records = _read_jsonl(path.with_suffix(".jsonl"))
        if errors_only:
            records = [r for r in records if str(r.get("level")) in ("WARN", "ERROR", "HINT")]
        records = records[-n:]
        if run.arg("json"):
            for rec in records:
                run.c.print(json.dumps(rec, ensure_ascii=False))
            return EXIT_OK
        run.p("  %s %s" % (run.dim(run.c.g("rule") * 2), path))
        if not records:
            run.p("  No warnings or errors in this log.")
        for rec in records:
            level = str(rec.get("level") or "")
            color = {"ERROR": "red", "WARN": "amber", "HINT": "blue"}.get(level)
            run.p("  %s %s %s %s" % (run.dim(("line %s" % rec.get("line")).ljust(10)),
                                     run.st(level.ljust(5), color) if color else level.ljust(5),
                                     str(rec.get("component") or "").ljust(9), rec.get("msg") or ""))
            fields = rec.get("fields") or {}
            for key in ("server_said", "why", "fix", "state"):
                if fields.get(key):
                    value = fields[key]
                    text = "; ".join(str(x) for x in value) if isinstance(value, list) else str(value)
                    run.p("  %s%s %s" % (" " * 27, run.dim(key.ljust(11)), _preview(text, 160)))
        return EXIT_OK
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise AiguardError("Could not read %s" % path, code="cli.read_failed", server_said=str(exc),
                           fix=["Check the file permissions"], state="Nothing was changed.")
    run.p("  %s %s %s" % (run.dim(run.c.g("rule") * 2), path, run.dim(run.c.g("rule") * 8)))
    for ln in lines[-n:]:
        run.c.print("  " + ln)
    run.p("  %s" % run.dim("Never written to the log: API keys, passwords, session IDs, secrets "
                           "found in prompts."))
    return EXIT_OK


def _status_env(run: _Run, dot: str) -> None:
    """The connection defaults from the environment (lab installer's .env), if any."""
    env = run.env
    bits: List[str] = []
    if env.server:
        bits.append("%s:%s" % (env.server, env.port or 443))
    elif env.port:
        bits.append("port %s" % env.port)
    if env.server_type:
        bits.append(env.server_type)
    if env.domain:
        bits.append("domain %s" % env.domain)
    if env.server_name:
        bits.append("certificate name %s" % env.server_name)
    if env.gateway:
        bits.append("gateway %s" % env.gateway)
    if bits:
        run.line("info", "Defaults from the environment", dot.join(bits), "flags win")
    if env.ca_file:
        path = Path(env.ca_file).expanduser()
        if path.is_file():
            run.line("info", "CA file (environment)", str(path))
        else:
            run.line("warn", "CA file (environment)", "%s (missing)" % path,
                     "connecting stops until %s names a PEM file" % _envdefaults.ENV_CA_FILE)
    if env.fingerprint_sha1:
        run.line("info", "Installer saw SHA-1", env.fingerprint_sha1,
                 "compare with: api fingerprint")
    run.env_problems()


def cmd_status(run: _Run) -> int:
    run.banner()
    last = run.state.last()
    dot = " %s " % run.c.g("dot")
    run.section(None, 0, "Status")
    run.line("info", "Version", __version__)
    run.line("info", "Home", str(run.home))
    _status_env(run, dot)
    if last.get("server"):
        conn = ["%s:%s" % (last.get("server"), last.get("port") or 443)]
        if last.get("server_type"):
            conn.append(str(last["server_type"]))
        if last.get("domain"):
            conn.append("domain %s" % last["domain"])
        conn.append("API key" if last.get("auth") != "password" else "user %s" % last.get("user"))
        run.line("info", "Last management server", dot.join(conn))
        if last.get("gateway"):
            run.line("info", "Last gateway", str(last["gateway"]))
        if last.get("ca_file"):
            if Path(str(last["ca_file"])).expanduser().is_file():
                run.line("info", "CA file", str(last["ca_file"]))
            else:
                run.line("warn", "CA file", "%s (missing)" % last["ca_file"],
                         "no longer exists; the next run ignores it")
        if last.get("project_id") or last.get("profile_name"):
            run.line("info", "Demo policy", dot.join(str(x) for x in (
                last.get("profile_name"), ("project %s" % last["project_id"])
                if last.get("project_id") else None,
                "moderation on" if last.get("moderation") else "moderation off") if x))
    else:
        run.line("info", "Last management server", "none yet", "run aiguard setup")
    try:
        points = run.state.list_rollbacks()
    except Exception:  # noqa: BLE001 - informational
        points = []
    if points:
        run.p()
        run.p("  %s  %s" % (run.bold("Rollback points"), run.dim("newest last; undo: aiguard "
                                                                 "rollback ID")))
        shown, hidden = open_and_recent(points, FINISHED_POINTS_SHOWN)
        if hidden:
            run.p("    %s" % run.dim("%d finished rollback point%s not shown"
                                     % (hidden, "" if hidden == 1 else "s")))
        for point in shown:
            run.p("    %s  %s  %s  %s" % (run.bold(str(point.get("id"))),
                                          str(point.get("created_at") or "")[:19],
                                          shown_status(point, bool(run.state.user_of(point))).ljust(12),
                                          point.get("summary") or ""))
    for path in run.state.damaged_files():
        run.line("warn", "Damaged state file", str(path),
                 "its rollback points are not listed; delete the file when you no longer need it")
    log = _runlog.latest_log(run.home)
    report = _latest_report(run.home)
    run.p()
    run.line("info", "Latest log", str(log) if log else "none")
    run.line("info", "Latest report", str(report) if report else "none")
    if run.arg("connect") or run.arg("api_key_env") or (run.arg("user") and run.arg("password_env")):
        s = run.open()
        run.p()
        run.connect(quiet=True)
        gw = run.pick_gateway()
        st = s.status()
        # moderation_on also counts a rollback point that still has the moderation step
        on = True if st.get("moderation_on") else st.get("moderation_enabled")
        run.line("info", "Moderation", {True: "on", False: "off"}.get(on, "unknown"))
        run.line("info", "AI Security", run._ai_cell(gw)[0])
    return EXIT_OK


def cmd_version(run: _Run) -> int:
    run.c.print("aiguard %s  (AI Guard Demo Kit)" % __version__)
    run.c.print(run.dim("Python %s %s %s" % (platform.python_version(), run.c.g("dot"),
                                             platform.platform())))
    return EXIT_OK
