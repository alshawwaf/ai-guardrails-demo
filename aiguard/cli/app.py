"""Parse the command line, run the command and turn the outcome into an exit code.

What the exit codes mean is described in :mod:`aiguard.cli`.
"""

from __future__ import annotations

import sys
from typing import Any, Callable, Optional, Sequence

from ..errors import AiguardError
from .args import _UsageError, build_parser, _safe_usage_message, _secret_flag
from .console import Console, _reconfigure_stdio
from .exitcodes import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from .helpers import _Stop
from .run import _Run


def _refuse_secret_flag(console: Console, flag: str) -> None:
    warn = console.style(console.g("fail"), "red")
    console.print()
    console.print("  %s %s is not accepted." % (warn, flag))
    console.print("    Secrets are never taken from the command line (they end up in shell "
                  "history and process lists).")
    console.print("    Use instead:")
    for opt, text in (("--api-key-env VAR", "the Management API key, from environment variable VAR"),
                      ("--user NAME", "then the password is asked (hidden), or --password-env VAR"),
                      ("--lakera-key-env VAR", "the AI Agent Security (Guard) API key"),
                      ("--provider-key-env VAR", "the AI provider key (e.g. OpenAI)")):
        console.print("      %s %s" % (opt.ljust(24), text))
    console.print("    or leave it out and type the value when asked (input hidden).")


def main(argv: Optional[Sequence[str]] = None, *, console: Optional[Console] = None,
         session_factory: Optional[Callable[..., Any]] = None) -> int:
    """Run the ``aiguard`` command line; returns the exit code (see the module docstring)."""
    args_list = [str(a) for a in (sys.argv[1:] if argv is None else argv)]
    if console is None:
        _reconfigure_stdio()
        console = Console()
    bad = _secret_flag(args_list)
    if bad:
        _refuse_secret_flag(console, bad)
        return EXIT_USAGE
    parser = build_parser()
    try:
        args = parser.parse_args(args_list)
    except _UsageError as exc:
        console.print(exc.usage.rstrip())
        console.print("aiguard: error: %s" % _safe_usage_message(str(exc)))
        return EXIT_USAGE
    except SystemExit as exc:   # --help / --version
        code = exc.code
        if code is None:
            return EXIT_OK
        return code if isinstance(code, int) else EXIT_USAGE
    if getattr(args, "no_color", False):
        console.color = False
    func = getattr(args, "func", None)
    if func is None:
        console.print(parser.format_help().rstrip())
        return EXIT_USAGE
    run = _Run(args, console, session_factory)
    try:
        return int(func(run))
    except _Stop as stop:
        return stop.code
    except KeyboardInterrupt:
        return run.interrupted()
    except EOFError:
        return run.input_ended()
    except AiguardError as err:
        run.render_error(err, header=run.stage or None)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - every failure gets the five-field block
        return run.internal_error(exc)
    finally:
        run.close()
