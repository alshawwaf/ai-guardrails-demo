"""Connect to the management server."""

from __future__ import annotations

from pathlib import Path
from typing import Any, List, Optional

from .. import envdefaults as _envdefaults
from ..errors import AiguardError

_SERVER_KIND = {"SMS": "Security Management Server", "MDS": "Multi-Domain Server"}


class _Connection(object):
    """Part of ``_Run``: the management connection."""

    def connect(self, *, wizard: bool = False, quiet: bool = False,
                optional: bool = False) -> Optional[dict]:
        """Log in (``optional``: an empty hidden answer skips and returns None)."""
        s = self.open()
        last = self.state.last()
        env = self.env
        self.env_problems()
        used_env: List[str] = []
        server = self.arg("server")
        stype = (self.arg("server_type") or "").upper() or None
        if wizard:
            last_type = str(last.get("server_type") or "").upper()
            type_default = (env.server_type if env.server_type and env.applies_to(server or
                                                                                  env.server)
                            else last_type if last_type in ("SMS", "MDS") else "SMS")
            stype = self.ask_choice("Server type", ["SMS", "MDS"], default=type_default,
                                    given=stype)
            server = self.ask_text("Management address", default=env.server or last.get("server"),
                                   given=server)
        if not server and env.server:
            server = env.server
            used_env.append(_envdefaults.ENV_SERVER)
        if not server:
            server = last.get("server")
        if not server:
            raise AiguardError(
                "No management server was given", code="cli.no_server",
                fix=["Pass --server <address> (and --port if the API is not on 443)",
                     "Or run aiguard setup once: it remembers the server (never the key)"],
                state="Nothing was changed.")
        server = str(server).strip()
        same = server == str(last.get("server") or "")
        # port, domain and certificate name from the environment describe its server only
        env_on = env.applies_to(server)

        def pick(name: str, value: Any, var: str, remembered: Any) -> Any:
            """The flag (given empty: none), else the environment's value (for its server),
            else the value remembered for this server."""
            given = getattr(self.args, name, None)
            if given is not None:
                return given if str(given).strip() else None
            if env_on and value:
                used_env.append(var)
                return value
            return remembered

        port = pick("port", env.port, _envdefaults.ENV_PORT,
                    last.get("port") if same else None) or 443
        if wizard:
            port = int(self.ask_text("Port", default=str(port), given=self.arg("port"),
                                     validate=lambda v: None if v.isdigit() and 0 < int(v) < 65536
                                     else "A port is a number from 1 to 65535."))
        domain = pick("domain", env.domain, _envdefaults.ENV_DOMAIN,
                      last.get("domain") if same else None)
        if str(domain or "").strip().lower() == "system data":
            domain = None
        server_name = pick("server_name", env.server_name, _envdefaults.ENV_SERVER_NAME,
                           last.get("server_name") if same else None)
        ca_from_env = False
        given_ca = getattr(self.args, "ca_file", None)
        if given_ca is not None:
            ca_file = given_ca if str(given_ca).strip() else None
        elif env.ca_file:
            # for the management connection only; any server (it only adds trust)
            ca_file = self.env_ca_file()       # checked like --ca-file; stops when unusable
            ca_from_env = True
            used_env.append(_envdefaults.ENV_CA_FILE)
            if not quiet:
                self.line("info", "CA file", ca_file, "from %s" % _envdefaults.ENV_CA_FILE)
        else:
            ca_file = last.get("ca_file") if same else None
        if used_env and self.log is not None:
            self.log.info("cli", "defaults from the environment", variables=sorted(set(used_env)))
        if ca_file and not self.arg("ca_file") and not ca_from_env and \
                not Path(str(ca_file)).expanduser().is_file():
            # Remembered from an earlier run (or a web console upload) and gone since:
            # connect without it rather than stop; a CA that is really needed is asked
            # for by the certificate error.
            self.line("warn", "CA file", "%s no longer exists" % ca_file,
                      "ignored; pass --ca-file to use another")
            if self.log is not None:
                self.log.warn("cli", "the remembered CA file no longer exists; ignored",
                              ca_file=str(ca_file))
            ca_file = None
        if ca_file and not self.arg("ca_file") and not ca_from_env and not quiet:
            self.line("info", "CA file", str(ca_file), "from the last run")

        api_key: Optional[str] = None
        user: Optional[str] = None
        password: Optional[str] = None
        if self.arg("api_key_env"):
            api_key = self.env_secret("--api-key-env", self.args.api_key_env,
                                      "the Management API key")
            if not quiet:
                self.line("ok", "API key", "from $%s" % self.args.api_key_env,
                          "kept in memory, never written")
        elif self.arg("user"):
            user = self.args.user
            if self.arg("password_env"):
                password = self.env_secret("--password-env", self.args.password_env,
                                           "the password", keep_tail=False)
            else:
                password = self.ask_secret("Password for %s" % user, allow_empty=optional,
                                           note="Enter to skip" if optional else "",
                                           keep_tail=False)
        else:
            by_password = bool(same and last.get("auth") == "password" and last.get("user"))
            if wizard:
                how = self.ask_choice("Authenticate with", ["API key", "username + password"],
                                      default="username + password" if by_password else "API key")
            else:
                how = "username + password" if by_password else "API key"
            if how == "API key":
                api_key = self.ask_secret("API key" if not optional else "API key for log matching",
                                          allow_empty=optional,
                                          note="Enter to skip" if optional else "")
            else:
                user = (self.ask_text("Username", default=last.get("user") if same else None)
                        if wizard or not last.get("user") else str(last.get("user")))
                password = self.ask_secret("Password", allow_empty=optional,
                                           note="Enter to skip" if optional else "",
                                           keep_tail=False)
        if optional and not (api_key or password):
            return None

        self.stage = "connect to %s:%s" % (server, port)
        info = s.connect(server, port=int(port), api_key=api_key, user=user, password=password,
                         domain=domain, ca_file=ca_file, server_name=server_name)
        api_key = password = None   # noqa: F841 - drop the references early
        self.connected = True
        self.conn_info = info
        try:
            self.state.set_last(server_type=info.get("server_type"))
        except (ValueError, TypeError, OSError):
            pass
        self._show_connection(info, quiet=quiet)
        seen = str(info.get("fingerprint_sha1") or "").upper()
        if env_on and env.fingerprint_sha1 and seen and seen != env.fingerprint_sha1:
            self.line("warn", "Certificate", "differs from what the installer saw",
                      "%s %s; compare with: api fingerprint" % (
                          _envdefaults.ENV_FINGERPRINT_SHA1, env.fingerprint_sha1))
            if self.log is not None:
                self.log.warn("cli", "the certificate differs from the one the installer saw",
                              fingerprint_sha1=seen, installer=env.fingerprint_sha1)
        if info.get("server_type") == "MDS" and not domain:
            info = self._pick_domain(info, wizard=wizard, quiet=quiet)
        if wizard and stype and info.get("server_type") in ("SMS", "MDS") and \
                stype != info.get("server_type"):
            self.line("warn", "Server type", "the server reports %s" % info.get("server_type"))
        return info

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
