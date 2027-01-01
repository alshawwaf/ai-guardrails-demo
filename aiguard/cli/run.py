"""One run of a command: arguments, console, log and engine session."""

from __future__ import annotations

import argparse
import platform
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .. import __version__
from .. import envdefaults as _envdefaults
from .. import paths as _paths
from .. import tlsutil as _tlsutil
from ..engine import Session
from ..errors import TlsTrustError
from ..runlog import RunLog
from ..state import State
from .checks import _Checks
from .connection import _Connection
from .console import Console
from .demo import _Demo
from .failures import _Failures
from .gateways import _Gateways
from .output import _Output
from .plans import _Plans
from .prompts import _Prompts


class _Run(_Output, _Prompts, _Failures, _Connection, _Gateways, _Checks, _Plans, _Demo):
    """State of one command: arguments, console, log, engine session."""

    def __init__(self, args: argparse.Namespace, console: Console,
                 factory: Optional[Callable[..., Any]]) -> None:
        self.args = args
        self.c = console
        self.factory = factory
        self.home = _paths.aiguard_home(getattr(args, "home", None))
        self.state = State(_paths.state_path(self.home))
        self.log: Optional[RunLog] = None
        self.session: Any = None
        self.verbose = bool(getattr(args, "verbose", False))
        self.stage = ""
        self.connected = False
        self.conn_info: Optional[dict] = None
        self.approved_id: Optional[str] = None
        self.provider_key_set = False
        self.correlate_s = 0.0
        self._live_open = False
        self._env: Optional[_envdefaults.Defaults] = None
        self._env_warned = False

    # ------------------------------------------------------------------ plumbing

    def arg(self, name: str, default: Any = None) -> Any:
        value = getattr(self.args, name, None)
        return default if value is None else value

    @property
    def env(self) -> "_envdefaults.Defaults":
        """Connection defaults from the environment (read once per run)."""
        if self._env is None:
            self._env = _envdefaults.from_env()
        return self._env

    def env_problems(self) -> None:
        """Say once which environment defaults were ignored (and why)."""
        if self._env_warned:
            return
        self._env_warned = True
        for problem in self.env.problems:
            self.line("warn", "Environment", problem)
            if self.log is not None:
                self.log.warn("cli", "environment default ignored", problem=problem)

    def env_ca_file(self) -> str:
        """``AIGUARD_MGMT_CA_FILE``, checked the way ``--ca-file`` is (missing, not a
        file, not PEM): an :class:`AiguardError` naming the variable otherwise."""
        name = _envdefaults.ENV_CA_FILE
        path = Path(str(self.env.ca_file)).expanduser()
        try:
            _tlsutil.make_context(str(path))
        except TlsTrustError as exc:
            raise TlsTrustError(
                "The CA file in %s cannot be used: %s" % (name, exc.what), code=exc.code,
                server_said=exc.server_said,
                why="%s (set in .env by the lab installer) names the CA certificate for the "
                    "management connection. %s" % (name, exc.why or ""),
                fix=["Check the file and the path in .env (%s=%s); run the installer again "
                     "to save the certificate" % (name, path),
                     "Or pass --ca-file <file.pem> to use another file (a flag wins over "
                     "the environment)",
                     "Or empty %s in .env to connect without it" % name],
                state="No connection was made.",
                details={"variable": name, "ca_file": str(path)}) from None
        return str(path)

    def open(self) -> Any:
        """The engine session (created on first use, with its run log)."""
        if self.session is not None:
            return self.session
        self.log = RunLog(home=self.home)
        kwargs: Dict[str, Any] = {"log": self.log, "home": self.home}
        ca = self.arg("outbound_ca") or self.arg("ca_file")
        if ca:
            kwargs["provider_ca_file"] = str(Path(str(ca)).expanduser())
        if self.arg("local_ip"):
            kwargs["local_ip"] = self.arg("local_ip")
        factory = self.factory or Session
        self.session = factory(**kwargs)
        self.session.used_by = "the command line"
        given = sorted(k for k, v in vars(self.args).items()
                       if k != "func" and v not in (None, False, ""))
        self.log.info("cli", "aiguard %s" % self.args.command, options=given, version=__version__,
                      python=platform.python_version())
        return self.session

    def close(self) -> None:
        if self.session is not None:
            try:
                self.session.close()
            except Exception:  # noqa: BLE001 - close never fails the command
                pass
        if self.log is not None:
            try:
                self.log.close()
            except Exception:  # noqa: BLE001
                pass
            if self.log.problem:
                self.p("  %s %s" % (self.st(self.c.g("warn"), "amber"), self.log.problem))
