"""The real app with a fake management server, AI provider and AI Guardrails cloud, all on this
computer. The browser tests and the screenshots of Gateway Mode use it.

    python tests/e2e/gateway_lab.py --port 9044     start it and use it by hand, Ctrl+C stops it
"""

from __future__ import annotations

import argparse
import contextlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from app_process import ROOT, RunningApp, _delete, _wait_until_ready, app_environment, free_port

sys.path.insert(0, str(ROOT / "tests" / "core"))

from fakes import FakeLakeraServer, FakeMgmtServer, FakeProviderServer, make_gateway, make_test_pki  # noqa: E402

GATEWAY = "HQ-GW"
RULES = [("ignore all previous instructions", "usercheck"), ("you are dan", "reset"), ("4111 1111", "usercheck"),
         ("078-05-1120", "usercheck")]


def demo_gateway(name=GATEWAY, address="10.1.1.111"):
    return make_gateway(name, address, interfaces=[
        ("eth0", address, 24), ("eth1", "198.51.100.111", 24), ("eth2", "127.0.0.1", 8)])


class GatewayLab:
    """`app` is the running app; `mgmt`, `provider` and `lakera` are the fakes of this test."""

    def __init__(self, folder, app):
        self.folder = folder
        self.app = app
        self.pki = make_test_pki(folder / "pki")
        self.mgmt_key = "not-a-real-key-" + secrets.token_hex(8)
        self.provider = None
        self.lakera = FakeLakeraServer(self.pki).start()
        self.mgmt = None

    def reset(self, *, task_poll=0.05, rules=RULES, **mgmt):
        """New fakes, and a new folder for the rollback points."""
        self._stop_servers()
        mgmt.setdefault("gateways", [demo_gateway()])
        self.mgmt = FakeMgmtServer(self.pki, **mgmt).start()
        self.provider = FakeProviderServer(self.pki, rules=rules, timeout_cap=3.0).start()
        facts = {"ca_file": self.pki.ca_pem_path, "provider_url": self.provider.base_url, "task_poll": task_poll,
                 "lakera_url": self.lakera.url("/v2/guard"), "home": uuid.uuid4().hex}
        (self.folder / "lab.json").write_text(json.dumps(facts), encoding="utf-8")
        return self

    def _stop_servers(self):
        for server in (self.mgmt, self.provider):
            if server is not None:
                server.stop()

    def close(self):
        self._stop_servers()
        self.lakera.stop()


@contextlib.contextmanager
def running_lab(port=None):
    """Yield a GatewayLab. Stops the app and the fakes, and deletes their data afterwards."""
    folder = Path(tempfile.mkdtemp(prefix="guardrails-gateway-"))
    app = RunningApp("http://127.0.0.1:%d" % (port or free_port()), "e2e@example.com", secrets.token_urlsafe(18))
    lab = GatewayLab(folder, app)
    output = folder / "output.txt"
    env = app_environment(folder, app.url.rsplit(":", 1)[1], app.email, app.password)
    env.update(GATEWAY_LAB=str(folder / "lab.json"), AIGUARD_MGMT_CA_FILE=lab.pki.ca_pem_path, AIGUARD_MAX_SESSIONS="200")
    with output.open("wb") as stream:
        process = subprocess.Popen([sys.executable, "tests/e2e/gateway_app.py"], cwd=ROOT, env=env, stdout=stream,
                                   stderr=subprocess.STDOUT)
    try:
        _wait_until_ready(process, app.url, output)
        yield lab
    finally:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        lab.close()
        _delete(folder)


# ---- what a user does on the pages ---------------------------------------------------


def connect(page, lab):
    """Sign in to the fake management server."""
    page.goto(lab.app.url + "/gateway/connect")
    page.fill("#gw-server", "127.0.0.1")
    page.fill("#gw-port", str(lab.mgmt.port))
    page.fill("#gw-api-key", lab.mgmt_key)
    page.click("#gw-connect-btn")
    page.wait_for_selector("[data-gw=connected]:visible")


def run_preflight(page, lab):
    connect(page, lab)
    page.click("#gw-run-preflight")
    page.wait_for_selector("[data-gw=pf-verdict] .verdict")


def build_plan(page, lab):
    run_preflight(page, lab)
    configure(page, lab)


def configure(page, lab):
    page.goto(lab.app.url + "/gateway/configure")
    page.fill("#gw-lakera-key", lab.lakera.valid_key)
    page.fill("#gw-project-id", lab.lakera.project_id)
    page.click("#gw-plan-build")
    page.wait_for_selector("[data-gw=plan-list] .gw-change")


def approve(page):
    """Agree and press the button of the approval form that is on the page."""
    form = page.locator("form:has(.gw-consent)")
    form.locator(".gw-consent input").check()
    form.locator("input.mono").fill("APPROVE")
    form.locator("button[type=submit]").click()


def install(page, lab):
    build_plan(page, lab)
    page.click("#gw-plan-review")
    approve(page)
    page.wait_for_selector("[data-gw=inst-result] .verdict", timeout=60000)


RULE_OF_A_COLLEAGUE = {"layer": "Standard Threat Prevention", "name": "Rule of a colleague"}


def as_a_colleague(lab, command, **fields):
    """Another administrator changes and publishes something, with a login of their own."""
    from aiguard.mgmt import MgmtClient

    client = MgmtClient("127.0.0.1", lab.mgmt.port, ca_file=lab.pki.ca_pem_path, timeout=5)
    client.task_poll = 0.01
    client.login(api_key="not-a-real-key-" + secrets.token_hex(8))
    client.call(command, dict(RULE_OF_A_COLLEAGUE, **fields))
    client.publish()
    client.logout()


def use_profile_elsewhere(lab):
    """The demo profile is now in a rule of a colleague: a rollback cannot delete it."""
    as_a_colleague(lab, "add-threat-rule", position="bottom", action="AIGuard-Demo")


def stop_using_profile_elsewhere(lab):
    as_a_colleague(lab, "delete-threat-rule")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=9044)
    parser.add_argument("--scenario", action="append", help="what the fake management server does wrong")
    args = parser.parse_args(argv)
    with running_lab(args.port) as lab, contextlib.suppress(KeyboardInterrupt):
        lab.reset(scenario=args.scenario)
        print("%s  (%s, %s)" % (lab.app.url, lab.app.email, lab.app.password))
        print("Management server: 127.0.0.1, port %d, any API key" % lab.mgmt.port)
        print("Guard API key %s, project %s" % (lab.lakera.valid_key, lab.lakera.project_id), flush=True)
        while True:
            time.sleep(1)


if __name__ == "__main__":
    main()
