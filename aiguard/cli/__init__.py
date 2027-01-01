"""``aiguard`` command line: ``python -m aiguard`` or the ``aiguard`` script.

Every command works through :class:`aiguard.engine.Session` (the same orchestration
the web console uses). The CLI adds prompts, approval, rendering and exit codes:

==========  =====================================================================
exit code   meaning
==========  =====================================================================
0           ok (also: the user cancelled before anything was written)
1           expectation mismatch (a demo prompt did not do what we expected, or the
            enforcement check after setup did not block the test prompt), or a rollback
            that is not finished (an object is still in use; run it again)
2           blocking preflight result / not supported (also: usage errors)
3           an :class:`~aiguard.errors.AiguardError` (rendered as the five-field
            block: What failed / Server said / Why / Fix / State + Details)
130         Ctrl-C (the open management session is discarded first)
==========  =====================================================================

Secrets are never taken from the command line: only from a hidden prompt
(:mod:`getpass`) or from an environment variable *named* on the command line
(``--api-key-env``, ``--password-env``, ``--lakera-key-env``, ``--provider-key-env``).
Flags such as ``--api-key`` / ``--password`` are refused before parsing, without
echoing their value.

Defaults from the environment (:mod:`aiguard.envdefaults`, written to ``.env`` by the lab
installer): when ``--server``, ``--port``, ``--server-type``, ``--domain``,
``--server-name``, ``--ca-file`` or ``--gateway`` is not given, ``AIGUARD_MGMT_SERVER``,
``AIGUARD_MGMT_PORT``, ``AIGUARD_MGMT_TYPE``, ``AIGUARD_MGMT_DOMAIN``,
``AIGUARD_MGMT_SERVER_NAME``, ``AIGUARD_MGMT_CA_FILE`` and ``AIGUARD_GATEWAY`` are used
before the remembered state and before asking; ``setup`` shows them as the default
answers. Flags always win. Port, type, domain and server name apply only to the
configured server; ``AIGUARD_MGMT_CA_FILE`` is checked like ``--ca-file`` and is for the
management connection only (the provider connections use ``--outbound-ca``).

Testing: :func:`main` takes ``console`` (a :class:`Console` whose ``input`` /
``secret`` / ``print`` can be scripted) and ``session_factory`` (called with the
``Session`` keyword arguments; tests use it to point the session at fake servers).

How this package is split: ``app`` holds :func:`main`, ``args`` the parser, ``commands`` one
function per command. The commands work through ``run._Run``, which is put together from one
class per topic (``output``, ``prompts``, ``failures``, ``connection``, ``gateways``,
``checks``, ``plans``, ``demo``).
"""

from __future__ import annotations

from .app import main
from .args import build_parser
from .console import Console
from .exitcodes import (EXIT_BLOCKED, EXIT_ERROR, EXIT_INTERRUPTED, EXIT_MISMATCH, EXIT_OK,
                        EXIT_USAGE)

__all__ = [
    "main",
    "Console",
    "build_parser",
    "EXIT_OK",
    "EXIT_MISMATCH",
    "EXIT_BLOCKED",
    "EXIT_ERROR",
    "EXIT_INTERRUPTED",
    "EXIT_USAGE",
]
