#!/usr/bin/env python3
"""Start an image and prove that it works. CI does this before an image is published.

    python scripts/smoke_test.py IMAGE

Needs Docker and nothing else: no keys, no internet. It starts a container with the
limits of docker-compose.yml and empty volumes, and checks that

* /health answers and the sign-in page is there, without an account;
* signing in works and the scenario library is in the image;
* gunicorn serves the app as an ordinary user who cannot change the code;
* torch is the CPU build and LLM Guard can be loaded;
* docker stop ends the app cleanly, and a backup can be made and restored.

The container and its volumes are removed at the end. Exit code 0 when everything holds,
1 with one line per problem otherwise.
"""

import argparse
import http.cookiejar
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

START_SECONDS = 180
STOP_SECONDS = 30
DATA_FOLDERS = ("instance", "logs", "backups", "models_cache")
# Runs inside the container. Prints one JSON object.
INSPECT = """
import glob, json, os, sys
commands = []
for path in glob.glob("/proc/[0-9]*/cmdline"):
    try:
        with open(path, "rb") as f:
            words = f.read().split(b"\\0")
        commands.append([os.stat(path).st_uid, b" ".join(words).decode("utf-8", "replace").strip()])
    except OSError:
        pass
import torch, llm_guard.input_scanners
print(json.dumps({
    "user": os.getuid(),
    "commands": commands,
    "code_writable": [p for p in ("/app", "/app/app.py", "/app/scripts") if os.access(p, os.W_OK)],
    "data_readonly": [p for p in sys.argv[1:] if not os.access(p, os.W_OK)],
    "torch": torch.__version__,
}))
"""


class SmokeTestError(Exception):
    """The test cannot go on."""


# ---------------------------------------------------------------------------
# The app, as a browser sees it
# ---------------------------------------------------------------------------


class Browser:
    """Keeps cookies, does not raise on an HTTP error."""

    def __init__(self, base_url):
        self.base_url = base_url
        cookies = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), cookies)

    def request(self, path, form=None):
        """(status, text) of a GET, or of a POST when ``form`` is given. Redirects are followed."""
        data = urllib.parse.urlencode(form).encode("ascii") if form is not None else None
        request = urllib.request.Request(self.base_url + path, data=data, headers={"Origin": self.base_url})
        try:
            with self._opener.open(request, timeout=30) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read().decode("utf-8", "replace")

    def json(self, path):
        status, text = self.request(path)
        try:
            return status, json.loads(text)
        except ValueError:
            return status, None


def web_problems(base_url, email, password):
    """What is wrong with the running app, as a list of sentences."""
    browser = Browser(base_url)
    problems = []

    status, health = browser.json("/health")
    if status != 200 or not isinstance(health, dict) or health.get("status") != "healthy":
        problems.append("/health answers HTTP %s and %r." % (status, health))
    status, page = browser.request("/login")
    if status != 200 or 'name="password"' not in page:
        problems.append("The sign-in page answers HTTP %s or has no password field." % status)
    status, _ = browser.json("/api/triggers")
    if status != 401:
        problems.append("/api/triggers answers HTTP %s without signing in, not 401." % status)

    status, page = browser.request("/login", {"email": email, "password": password})
    if status != 200 or 'name="password"' in page:
        return problems + ["Signing in does not work (HTTP %s)." % status]
    status, scenarios = browser.json("/api/triggers")
    if status != 200 or not scenarios:
        problems.append("The scenario library is empty (HTTP %s): its file is not in the image." % status)
    return problems


# ---------------------------------------------------------------------------
# The container
# ---------------------------------------------------------------------------


def docker(*args, check=True, env=None, timeout=300):
    """Run docker and return what it prints."""
    result = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                            env=dict(os.environ, **(env or {})), timeout=timeout)
    if check and result.returncode != 0:
        raise SmokeTestError("docker %s failed: %s" % (args[0], (result.stderr or result.stdout).strip()[-2000:]))
    return result.stdout.strip()


def inside_problems(facts):
    """What is wrong inside the container, from what INSPECT found."""
    problems = []
    servers = [user for user, command in facts["commands"] if "gunicorn" in command and "app:app" in command]
    if not servers:
        problems.append("The app is not served by gunicorn.")
    if facts["user"] == 0 or 0 in servers:
        problems.append("The app runs as root.")
    if facts["code_writable"]:
        problems.append("The app can change its own code: %s." % ", ".join(facts["code_writable"]))
    if facts["data_readonly"]:
        problems.append("The app cannot write its data: %s." % ", ".join(facts["data_readonly"]))
    if not facts["torch"].endswith("+cpu"):
        problems.append("torch %s is not the CPU build." % facts["torch"])
    return problems


class Container:
    """A container of the image with volumes of its own. Use it in a with statement."""

    def __init__(self, image):
        self.image = image
        self.name = "guardrails-smoke-" + secrets.token_hex(4)
        self.mounts = [part for folder in DATA_FOLDERS
                       for part in ("--volume", "%s-%s:/app/%s" % (self.name, folder, folder))]
        self.limits = ["--init", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        docker("rm", "--force", self.name, check=False)
        docker("volume", "rm", "--force", *("%s-%s" % (self.name, folder) for folder in DATA_FOLDERS), check=False)

    def start(self, email, password):
        """Start the app and wait until it answers. Returns its address."""
        # A name without a value: docker takes it from the environment, not from the command line.
        docker("run", "--detach", "--name", self.name, *self.limits, *self.mounts, "--publish", "127.0.0.1::9000",
               "--env", "DEFAULT_ADMIN_EMAIL", "--env", "DEFAULT_ADMIN_PASSWORD", self.image,
               env={"DEFAULT_ADMIN_EMAIL": email, "DEFAULT_ADMIN_PASSWORD": password})
        base_url = "http://" + docker("port", self.name, "9000/tcp").splitlines()[0]
        browser = Browser(base_url)
        deadline = time.monotonic() + START_SECONDS
        while time.monotonic() < deadline:
            if docker("inspect", "--format", "{{.State.Running}}", self.name) != "true":
                raise SmokeTestError("The container stopped while starting.")
            try:
                if browser.request("/health")[0] == 200:
                    return base_url
            except OSError:  # not listening yet
                pass
            time.sleep(1)
        raise SmokeTestError("The app did not answer within %d seconds." % START_SECONDS)

    def inspect(self):
        folders = ["/app/" + folder for folder in DATA_FOLDERS]
        return json.loads(docker("exec", self.name, "python", "-c", INSPECT, *folders).splitlines()[-1])

    def stop_problems(self):
        started = time.monotonic()
        docker("stop", "-t", str(STOP_SECONDS), self.name)
        code = docker("inspect", "--format", "{{.State.ExitCode}}", self.name)
        if code != "0":
            return ["The app did not stop cleanly: exit code %s after %.0f seconds." % (code, time.monotonic() - started)]
        return []

    def backup_and_restore(self):
        """Back up while the app runs, as the backup service does; restore after it stopped."""
        docker("exec", self.name, "python", "scripts/backup.py")
        problems = self.stop_problems()
        docker("run", "--rm", *self.limits, *self.mounts, self.image,
               "sh", "-c", "python scripts/restore.py --yes /app/backups/guardrails-*.tar.gz")
        return problems

    def log(self):
        result = subprocess.run(["docker", "logs", "--tail", "100", self.name], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", timeout=60)
        return result.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description="Start an image and prove that it works.")
    parser.add_argument("image", help="the image to test, for example ai-guardrails-demo:test")
    args = parser.parse_args(argv)
    email, password = "smoke-test@example.com", secrets.token_urlsafe(24)

    with Container(args.image) as container:
        try:
            problems = web_problems(container.start(email, password), email, password)
            problems += inside_problems(container.inspect())
            problems += container.backup_and_restore()
        except (SmokeTestError, OSError, subprocess.TimeoutExpired, ValueError) as error:
            problems = [str(error)]
        if problems:
            print("The log of the container:\n%s\n" % container.log())
    for problem in problems:
        print("FAIL  %s" % problem)
    if not problems:
        print("OK    %s starts, serves, stops and restores a backup" % args.image)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
