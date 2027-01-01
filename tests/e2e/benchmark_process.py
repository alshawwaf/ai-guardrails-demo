"""The app for the browser tests of the Benchmark page, with every vendor faked.

    python tests/e2e/benchmark_process.py 9043      keeps it running, for work on the page
"""

from __future__ import annotations

import contextlib
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from app_process import ROOT, RunningApp, _delete, _wait_until_ready, app_environment, free_port

sys.path.insert(0, str(ROOT / "tests" / "fakes"))
from demo_servers import FakeServers  # noqa: E402

MODELS = {
    "PromptInjection": ("protectai/deberta-v3-base-prompt-injection-v2",
                        "90c9989b1a342275dd0d1a95aad283c04e075671",
                        ("config.json", "tokenizer_config.json", "model.safetensors", "spm.model")),
}


def _put_models(cache):
    for repo, revision, files in MODELS.values():
        folder = cache / ("models--" + repo.replace("/", "--")) / "snapshots" / revision
        folder.mkdir(parents=True)
        for name in files:
            (folder / name).write_text("", encoding="utf-8")


@contextlib.contextmanager
def benchmark_app(port=None, guard=True, azure=True, models=True, delay_ms=0, fake_ports=(0, 0, 0),
                  script="tests/fakes/benchmark_app.py", **extra):
    """Yield a RunningApp. ``extra`` are more environment variables, as in benchmark_app.py."""
    folder = Path(tempfile.mkdtemp(prefix="guardrails-bench-"))
    app = RunningApp("http://127.0.0.1:%d" % (port or free_port()), "e2e@example.com", secrets.token_urlsafe(18))
    env = app_environment(folder, app.url.rsplit(":", 1)[1], app.email, app.password)
    env["HF_HUB_CACHE"] = str(folder / "models")
    if models:
        _put_models(folder / "models")
    with FakeServers(*fake_ports, delay_ms=delay_ms) as servers:
        if guard:
            env.update(servers.environment)
        if azure:
            env["AZURE_CONTENT_SAFETY_KEY"] = "fake-key-for-tests"
        env.update({name: str(value) for name, value in extra.items()})
        output = folder / "output.txt"
        with output.open("wb") as stream:
            process = subprocess.Popen([sys.executable, script],
                                       cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
        try:
            _wait_until_ready(process, app.url, output)
            yield app
        finally:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            _delete(folder)


if __name__ == "__main__":
    with benchmark_app(int(sys.argv[1]) if len(sys.argv) > 1 else None, delay_ms=150) as running:
        print("%s  %s  %s" % (running.url, running.email, running.password), flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            input("Press Enter to stop.\n")
