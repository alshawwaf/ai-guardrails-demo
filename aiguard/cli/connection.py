"""Connect to the management server."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import envdefaults as _envdefaults
from ..errors import AiguardError

_SERVER_KIND = {"SMS": "Security Management Server", "MDS": "Multi-Domain Server"}


class _Connection(object):
    """Part of ``_Run``: the management connection."""

    def connect(self, *, wizard: bool = False, quiet: bool = False,
                optional: bool = False) -> Optional[dict]:
        """Log in (``optional``: an empty hidden answer skips and returns None)."""
        session = self.open()
        last = self.state.last()
        self.env_problems()
        used_env: List[str] = []
        server, stype = self._ask_server(last, used_env, wizard=wizard)
        # What was remembered belongs to one server.
        last_here = last if server == str(last.get("server") or "") else {}
        options = self._server_options(server, last_here, used_env, wizard=wizard)
        options["ca_file"] = self._ca_file_to_use(last_here, used_env, quiet=quiet)
        credentials = self._credentials(last_here, wizard=wizard, quiet=quiet, optional=optional)
        if optional and not (credentials.get("api_key") or credentials.get("password")):
            return None

        self.stage = "connect to %s:%s" % (server, options["port"])
        info = session.connect(server, **options, **credentials)
        credentials.clear()     # drop the references early
        self.connected = True
        self.conn_info = info
        try:
            self.state.set_last(server_type=info.get("server_type"))
        except (ValueError, TypeError, OSError):
            pass
        self._show_connection(info, quiet=quiet)
        self._compare_certificate(server, info)
        if info.get("server_type") == "MDS" and not options["domain"]:
            info = self._pick_domain(info, wizard=wizard, quiet=quiet)
        if wizard and stype and info.get("server_type") in ("SMS", "MDS") and \
                stype != info.get("server_type"):
            self.line("warn", "Server type", "the server reports %s" % info.get("server_type"))
        return info

    def _ask_server(self, last: dict, used_env: List[str], *,
                    wizard: bool) -> Tuple[str, Optional[str]]:
        """The address and, when it was given or asked for, the type of the server."""
        env = self.env
        server = self.arg("server")
        stype = (self.arg("server_type") or "").upper() or None
        if wizard:
            stype = self.ask_choice("Server type", ["SMS", "MDS"],
                                    default=self._default_type(server, last), given=stype)
            server = self.ask_text("Management address", default=env.server or last.get("server"),
                                   given=server)
        if not server and env.server:
            server = env.server
            used_env.append(_envdefaults.ENV_SERVER)
        server = server or last.get("server")
        if not server:
            raise AiguardError(
                "No management server was given", code="cli.no_server",
                fix=["Pass --server <address> (and --port if the API is not on 443)",
                     "Or run aiguard setup once: it remembers the server (never the key)"],
                state="Nothing was changed.")
        return str(server).strip(), stype

    def _default_type(self, server: Optional[str], last: dict) -> str:
        env, last_type = self.env, str(last.get("server_type") or "").upper()
        if env.server_type and env.applies_to(server or env.server):
            return env.server_type
        return last_type if last_type in ("SMS", "MDS") else "SMS"

    def _server_options(self, server: str, last_here: dict, used_env: List[str], *,
                        wizard: bool) -> Dict[str, Any]:
        """Port, domain and certificate name."""
        env = self.env
        env_on = env.applies_to(server)     # the environment describes its own server only

        def pick(name: str, value: Any, var: str) -> Any:
            """The flag (given empty: none), else the environment's value (for its server),
            else the value remembered for this server."""
            given = getattr(self.args, name, None)
            if given is not None:
                return given if str(given).strip() else None
            if env_on and value:
                used_env.append(var)
                return value
            return last_here.get(name)

        port = pick("port", env.port, _envdefaults.ENV_PORT) or 443
        if wizard:
            port = self.ask_text("Port", default=str(port), given=self.arg("port"),
                                 validate=lambda v: None if v.isdigit() and 0 < int(v) < 65536
                                 else "A port is a number from 1 to 65535.")
        domain = pick("domain", env.domain, _envdefaults.ENV_DOMAIN)
        if str(domain or "").strip().lower() == "system data":
            domain = None
        return {"port": int(port), "domain": domain,
                "server_name": pick("server_name", env.server_name, _envdefaults.ENV_SERVER_NAME)}

    def _ca_file_to_use(self, last_here: dict, used_env: List[str], *, quiet: bool) -> Optional[str]:
        given = getattr(self.args, "ca_file", None)
        remembered = None
        if given is not None:
            ca_file = given if str(given).strip() else None
        elif self.env.ca_file:
            # for the management connection only; any server (it only adds trust)
            ca_file = self.env_ca_file()       # checked like --ca-file; stops when unusable
            used_env.append(_envdefaults.ENV_CA_FILE)
            if not quiet:
                self.line("info", "CA file", ca_file, "from %s" % _envdefaults.ENV_CA_FILE)
        else:
            ca_file = remembered = last_here.get("ca_file")
        if used_env and self.log is not None:
            self.log.info("cli", "defaults from the environment", variables=sorted(set(used_env)))
        return self._remembered_ca(str(remembered), quiet=quiet) if remembered else ca_file

    def _remembered_ca(self, ca_file: str, *, quiet: bool) -> Optional[str]:
        if Path(ca_file).expanduser().is_file():
            if not quiet:
                self.line("info", "CA file", ca_file, "from the last run")
            return ca_file
        # Remembered from an earlier run (or a web console upload) and gone since: connect
        # without it rather than stop; a CA that is really needed is asked for by the
        # certificate error.
        self.line("warn", "CA file", "%s no longer exists" % ca_file,
                  "ignored; pass --ca-file to use another")
        if self.log is not None:
            self.log.warn("cli", "the remembered CA file no longer exists; ignored", ca_file=ca_file)
        return None

    def _credentials(self, last_here: dict, *, wizard: bool, quiet: bool,
                     optional: bool) -> Dict[str, Optional[str]]:
        """``api_key``, or ``user`` and ``password``: from the variables that were named, else
        asked for."""
        skip = {"allow_empty": optional, "note": "Enter to skip" if optional else ""}
        if self.arg("api_key_env"):
            key = self.env_secret("--api-key-env", self.args.api_key_env, "the Management API key")
            if not quiet:
                self.line("ok", "API key", "from $%s" % self.args.api_key_env,
                          "kept in memory, never written")
            return {"api_key": key}
        if self.arg("user"):
            user = self.args.user
            password = (self.env_secret("--password-env", self.args.password_env, "the password",
                                        keep_tail=False) if self.arg("password_env") else
                        self.ask_secret("Password for %s" % user, keep_tail=False, **skip))
            return {"user": user, "password": password}

        last_user = last_here.get("user")
        by_password = last_here.get("auth") == "password" and bool(last_user)
        if wizard:
            by_password = self.ask_choice(
                "Authenticate with", ["API key", "username + password"],
                default="username + password" if by_password else "API key") != "API key"
        if not by_password:
            return {"api_key": self.ask_secret("API key for log matching" if optional else "API key",
                                               **skip)}
        user = self.ask_text("Username", default=last_user) if wizard else str(last_user)
        return {"user": user, "password": self.ask_secret("Password", keep_tail=False, **skip)}

    def _compare_certificate(self, server: str, info: dict) -> None:
        """Warn when the certificate is not the one the lab installer wrote down."""
        env = self.env
        seen = str(info.get("fingerprint_sha1") or "").upper()
        if not (env.applies_to(server) and env.fingerprint_sha1 and seen) or seen == env.fingerprint_sha1:
            return
        self.line("warn", "Certificate", "differs from what the installer saw",
                  "%s %s; compare with: api fingerprint" % (
                      _envdefaults.ENV_FINGERPRINT_SHA1, env.fingerprint_sha1))
        if self.log is not None:
            self.log.warn("cli", "the certificate differs from the one the installer saw",
                          fingerprint_sha1=seen, installer=env.fingerprint_sha1)

    def _show_connection(self, info: dict, *, quiet: bool) -> None:
        kind = _SERVER_KIND.get(str(info.get("server_type")), "Management server")
        dot = self.c.g("dot")
        release = info.get("release") or "unknown release"
        api = info.get("api_version")
        ms = info.get("ms") or 0
        if quiet:
            self.line("ok", "Connected", "%s %s %s %s %s %s %d ms" % (
                info.get("server") or "", dot, kind, dot, release, dot, ms))
            return
        self.line("ok", "Connected", "%s %s %s%s %s %d ms" % (
            kind, dot, release, (" (API %s)" % api) if api else "", dot, ms))
        fp = info.get("fingerprint_sha1") or info.get("fingerprint_sha256")
        if fp:
            self.line("ok", "Certificate", "verified %s SHA-1 %s" % (dot, fp),
                      "compare with: api fingerprint")
        if info.get("read_only"):
            self.line("warn", "Session", "read-only", "this login cannot change the policy")
        else:
            self.line("ok", "Session", "aiguard-demo", "changes are made only after you type APPROVE")
        if info.get("domain") and str(info.get("domain")).lower() != "system data":
            self.line("ok", "Domain", str(info["domain"]))

    def _pick_domain(self, info: dict, *, wizard: bool, quiet: bool) -> dict:
        domains = [str(d) for d in info.get("domains") or [] if d]
        if not domains:
            try:
                domains = self.open().list_domains()
            except AiguardError as exc:
                self.line("warn", "Domains", "could not be listed: %s" % exc.what)
                domains = []
        if not domains:
            self.line("warn", "Domain", "System Data", "pass --domain NAME to work in a domain")
            return info
        if not (wizard or self.c.interactive):
            self.line("warn", "Domain", "System Data",
                      "pass --domain NAME (%s)" % ", ".join(domains[:6]))
            return info
        if not quiet:
            self.p("    %s" % self.dim("Domains: %s" % ", ".join(
                "%d %s" % (i, d) for i, d in enumerate(domains, 1))))
        choice = self.ask_choice("Domain", domains, default=domains[0])
        self.stage = "switch to domain %s" % choice
        new = self.open().select_domain(choice)
        self.conn_info = new
        self.line("ok", "Domain", choice)
        return new

    def connect_for_logs(self) -> bool:
        if self.arg("no_logs"):
            return False
        last = self.state.last()
        if not (self.arg("server") or self.env.server or last.get("server")):
            self.line("skip", "Gateway logs", "not matched", "no management server known (aiguard "
                                                              "setup or --server)")
            return False
        has_env = bool(self.arg("api_key_env") or (self.arg("user") and self.arg("password_env")))
        if not has_env and not self.c.interactive:
            self.line("skip", "Gateway logs", "not matched",
                      "pass --api-key-env VAR to match results to SmartConsole logs")
            return False
        try:
            info = self.connect(quiet=True, optional=not has_env)
        except AiguardError as err:
            self.line("warn", "Gateway logs", "not matched: %s" % err.what,
                      ("log line %s" % err.log_line) if err.log_line else "")
            return False
        if info is None:
            self.line("skip", "Gateway logs", "not matched", "skipped")
            return False
        return True
