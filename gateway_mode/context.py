"""What the console keeps per app: settings access, the session store and the jobs."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import weakref
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from aiguard import envdefaults as _envdefaults
from aiguard import probe as _probe
from aiguard import redact as _redact
from aiguard import validate as _validate
from aiguard.errors import AiguardError

from . import store as _store
from .inputs import CTRL_RE
from .jobs import JobRegistry
from .lock import ProcessLock, is_reloader_child
from .webtext import web_text

_LOG = logging.getLogger("gateway_mode")

EXT_KEY = "gateway_mode"
SHUTDOWN_WAIT_SECONDS = 8.0     # docker stop waits 10 s before SIGKILL


# Settings keys (decrypted by app.get_setting) and environment fallbacks.
PROVIDER_SETTINGS: Dict[str, Tuple[str, ...]] = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY",),
    "azure": ("AZURE_OPENAI_API_KEY",),
}
LAKERA_KEY_SETTING = ("DEMO_API_KEY", "LAKERA_API_KEY")
LAKERA_PROJECT_SETTING = ("DEMO_PROJECT_ID", "LAKERA_PROJECT_ID")


def _setting_value(get_setting: Optional[Callable[..., Any]], names: Sequence[str]) -> str:
    for i, name in enumerate(names):
        value = None
        if get_setting is not None and i == 0:
            try:
                value = get_setting(name)
            except Exception:  # noqa: BLE001 - settings are optional for gateway mode
                value = None
        if not value:
            value = os.environ.get(name)
        if value and str(value).strip():
            return str(value).strip()
    return ""


def mask_hint(value: Optional[str]) -> str:
    """Display hint for a saved secret: ``****`` + last 4 (``****`` when short)."""
    if not value:
        return ""
    value = str(value)
    if len(value) < 8:
        return "****"
    return "****" + value[-4:]


_RESULT_KEYS = ("expect", "matched", "evidence", "reason", "category_source", "confidence_label",
                "provider", "host", "http_status", "content_type", "ms", "inspected", "issuer",
                "log_match", "prompt_id")


def _log_entry(rd: Dict[str, Any], *, gateway: Optional[str], kind: str, user: Optional[str],
               diagnosis: Optional[List[str]]) -> Dict[str, Any]:
    """One prompt result in the shape of the app's Logs."""
    verdict = str(rd.get("verdict") or "")
    blocked = verdict == "BLOCKED"
    category = rd.get("category") or None
    error = rd.get("error") if isinstance(rd.get("error"), dict) else {}
    result = {key: rd.get(key) for key in _RESULT_KEYS}
    result.update(flagged=blocked, verdict=verdict, category=category, gateway=gateway,
                  result_id=rd.get("id"),
                  diagnosis=[web_text(reason) for reason in diagnosis or []])
    return {
        "timestamp": rd.get("sent_at"),
        "prompt": rd.get("prompt") or "",
        "verdict": verdict,
        "category": category if blocked else None,
        "attack_vectors": [category or "AI Agent Security"] if blocked else [],
        "result": result,
        "request": {
            "mode": "gateway", "kind": kind, "provider": rd.get("provider"),
            "model": rd.get("model"), "prompt_id": rd.get("prompt_id"),
            "expect": rd.get("expect"), "gateway": gateway, "user": user,
        },
        "error": error.get("what") if verdict == "ERROR" else None,
    }


class GatewayContext(object):
    """Per-app state: settings access, the session store and the job registry."""

    def __init__(self, *, home: Path, ca_dir: Path,
                 get_setting: Optional[Callable[..., Any]] = None,
                 record_log: Optional[Callable[[dict], Any]] = None) -> None:
        self.home = Path(home)
        self.ca_dir = Path(ca_dir)
        self.get_setting = get_setting
        self.record_log = record_log
        self.jobs = JobRegistry()
        self.store = _store.SessionStore(home=self.home, ca_dir=self.ca_dir,
                                         is_busy=self.jobs.is_busy, on_create=self.load_settings,
                                         protected=self.protected_paths,
                                         max_per_user=_store.max_sessions())
        self._lock = ProcessLock(self.ca_dir.parent / "console.lock")
        self.other_process = False      # another process serves the same instance folder
        self._stop = threading.Event()
        self._shut = False
        self._reaper: Optional[threading.Thread] = None
        # Which Settings keys each engine Session already got (sha256 only, never the key).
        self._applied: "weakref.WeakKeyDictionary[Any, Dict[str, str]]" = (
            weakref.WeakKeyDictionary())

    # ------------------------------------------------------------------ settings

    def setting(self, *names: str) -> str:
        return _setting_value(self.get_setting, names)

    def saved_lakera_key(self) -> str:
        return self.setting(*LAKERA_KEY_SETTING)

    def saved_key_view(self, sess: Any = None) -> Dict[str, Any]:
        """May ``sess`` use the Guard API key saved in Settings? It goes into the threat
        profile, so the administrator of the management server can read it. It is therefore
        only used on the server the operator configured, never on one a visitor typed."""
        key = self.saved_lakera_key()
        defaults = self.env_defaults()
        client = getattr(sess, "client", None)
        reason = None
        if not key:
            reason = "No key is saved in Settings."
        elif not defaults.server:
            reason = ("The key saved in Settings is only used on the management server set in "
                      "%s, and none is set." % _envdefaults.ENV_SERVER)
        elif client is None:
            reason = "Connect to the management server first."
        elif not defaults.is_server(client.server, client.port):
            reason = ("The key saved in Settings is only used on %s. You are connected to "
                      "another management server." % defaults.server)
        return {"exists": bool(key), "usable": reason is None, "hint": mask_hint(key),
                "reason": reason}

    def saved_project_id(self) -> str:
        return self.setting(*LAKERA_PROJECT_SETTING)

    def _azure_endpoint(self) -> Optional[str]:
        endpoint = self.setting("AZURE_OPENAI_ENDPOINT")
        if not endpoint:
            return None
        try:
            host, port, _path = _validate.https_url(endpoint)
        except ValueError:
            return None
        if ":" in host:
            host = "[%s]" % host
        return "https://%s" % host if port == 443 else "https://%s:%d" % (host, port)

    def provider_keys(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for name, names in PROVIDER_SETTINGS.items():
            if name == "azure" and not self._azure_endpoint():
                continue
            value = self.setting(*names)
            if value:
                out[name] = value
        return out

    def refresh_provider_keys(self, sess: Any) -> None:
        """Give the engine the LLM keys saved in Settings (memory only); clear removed ones."""
        keys = self.provider_keys()
        endpoint = self._azure_endpoint()
        if endpoint:
            sess.provider_base_urls["azure"] = endpoint
            deployment = self.setting("AZURE_OPENAI_DEPLOYMENT")
            if deployment and not CTRL_RE.search(deployment):
                sess.models["azure"] = deployment
        applied = self._applied.setdefault(sess, {})
        for name in PROVIDER_SETTINGS:
            if name == "azure" and not endpoint:
                continue
            value = keys.get(name) or ""
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest() if value else ""
            if applied.get(name, "") == digest:
                continue
            sess.set_provider_key(name, value)
            applied[name] = digest

    def load_settings(self, sess: Any) -> None:
        """Called once per new engine Session: provider keys + the direct Lakera key
        (used only to label blocked prompts with a category)."""
        self.refresh_provider_keys(sess)
        key = self.saved_lakera_key()
        if key:
            url = ((os.environ.get("DEMO_API_URL") or "").strip()
                   or (os.environ.get("LAKERA_API_URL") or "").strip() or None)
            if url and not url.lower().startswith("https://"):
                url = None
            try:
                sess.set_direct_lakera(key, self.saved_project_id() or None, url=url, check=False)
            except AiguardError as exc:
                sess.log.warn("web", "the Lakera key saved in Settings was not used",
                              error=exc.what)

    def providers(self) -> List[Dict[str, Any]]:
        keys = self.provider_keys()
        out = []
        for name in _probe.STANDARD_PROVIDERS + ("azure",):
            p = _probe.PROVIDERS.get(name) or {}
            if name == "azure" and "azure" not in keys:
                continue
            out.append({"name": name, "label": p.get("label", name), "model": p.get("model"),
                        "host": p.get("host"), "key": "saved" if name in keys else "dummy"})
        return out

    # ------------------------------------------------------------------ environment

    def env_defaults(self) -> "_envdefaults.Defaults":
        """The connection defaults from the environment, read now (see envdefaults)."""
        return _envdefaults.from_env()

    def protected_paths(self) -> List[str]:
        """Files the session store must never delete: the installer's management CA."""
        path = self.env_defaults().ca_file
        return [path] if path else []

    def env_ca(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """(facts, problem) for ``AIGUARD_MGMT_CA_FILE``: facts (path, name, sha1,
        subject_cn) when it is a readable certificate file without a private key, else the
        reason it is not used (None, None when the variable is not set)."""
        path = self.env_defaults().ca_file
        if not path:
            return None, None
        try:
            return _envdefaults.inspect_ca_file(path), None
        except _envdefaults.CaFileError as exc:
            return None, str(exc)

    def defaults_view(self) -> Dict[str, Any]:
        """Display-safe defaults for the pages and ``status`` (none of them is a secret;
        the CA file is named without its directory)."""
        d = self.env_defaults()
        ca: Optional[Dict[str, Any]] = None
        note = None
        if d.ca_file:
            info, problem = self.env_ca()
            ca = {"file_name": Path(d.ca_file).name or d.ca_file, "usable": info is not None,
                  "subject_cn": (info or {}).get("subject_cn"), "sha1": (info or {}).get("sha1"),
                  "problem": problem}
            if info is not None:
                note = "Management certificate provided by the installer: %s, SHA-1 %s" % (
                    info.get("subject_cn") or ca["file_name"], info.get("sha1"))
        seen = None
        if d.fingerprint_sha1 and not (ca and ca.get("sha1") == d.fingerprint_sha1):
            seen = ("The installer saw the management certificate with SHA-1 %s. Compare it "
                    "with api fingerprint on the server." % d.fingerprint_sha1)
        return {"server": d.server, "port": d.port, "server_type": d.server_type,
                "domain": d.domain, "server_name": d.server_name, "gateway": d.gateway,
                "fingerprint_sha1": d.fingerprint_sha1, "ca": ca, "ca_note": note,
                "fingerprint_note": seen, "problems": list(d.problems),
                "mgmt_lock": d.mgmt_lock}

    # ------------------------------------------------------------------ demo log

    def record(self, rd: Dict[str, Any], *, gateway: Optional[str], kind: str,
               user: Optional[str], diagnosis: Optional[List[str]] = None,
               log: Any = None) -> None:
        """Send one prompt result to the app's Logs / Dashboard (record_gateway_log)."""
        if self.record_log is None or not isinstance(rd, dict):
            return
        try:
            self.record_log(_redact.redact_obj(_log_entry(
                rd, gateway=gateway, kind=kind, user=user, diagnosis=diagnosis)))
        except Exception as exc:  # noqa: BLE001 - the demo result stands without the app log
            if log is not None:
                try:
                    log.warn("web", "could not add the result to the app's Logs",
                             error=type(exc).__name__)
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------------ lifecycle

    def claim_instance(self) -> None:
        """At start: remove the CA files a killed process left behind, unless another
        process serves this instance folder and may be using them."""
        if not is_reloader_child() and not self._lock.acquire():
            self.other_process = True
            _LOG.error("Gateway Mode runs in more than one process on %s. Sessions are kept "
                       "in memory, so users will lose their connection. Run the app with one "
                       "worker process.", self.ca_dir.parent)
            return
        self.store.purge_ca_dir()

    def retry_claim(self) -> None:
        """Take the lock once the other process has ended. During an update the new process
        often starts before the old one stops, and the warning must not outlive that. The
        CA files stay: a request may be saving one right now."""
        if self.other_process and self._lock.acquire():
            self.other_process = False
            _LOG.warning("The other process on %s has ended. Gateway Mode runs in one process "
                         "now.", self.ca_dir.parent)

    def start_reaper(self, interval: float = 60.0) -> None:
        if self._reaper is not None:
            return

        # The Management API ends idle sessions after its timeout (10 minutes by default); the
        # console keeps them for its own idle time instead.
        work = (("claim", self.retry_claim), ("sweep", self.store.sweep),
                ("keepalive", self.store.keepalive_all))
        reported = set()

        def loop() -> None:
            while not self._stop.wait(interval):
                for name, step in work:     # one that fails does not keep the others from running
                    try:
                        step()
                    except Exception as exc:  # noqa: BLE001 - keep sweeping
                        if (name, type(exc)) not in reported:
                            reported.add((name, type(exc)))
                            _LOG.warning("the %s of the sessions failed", name, exc_info=exc)

        self._reaper = threading.Thread(target=loop, name="aiguard-web-reaper", daemon=True)
        self._reaper.start()

    def shutdown(self, wait: float = SHUTDOWN_WAIT_SECONDS) -> None:
        """Stop the reaper, give running jobs ``wait`` seconds to finish, then close every
        session (a session still in the middle of an operation first discards what it has
        not published). Runs once (atexit; SIGTERM raises SystemExit so atexit runs)."""
        if self._shut:
            return
        self._shut = True
        self._stop.set()
        try:
            self.jobs.wait_all(wait)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.store.close_all(discard_busy=True)
        except Exception:  # noqa: BLE001
            pass
        self._lock.release()
