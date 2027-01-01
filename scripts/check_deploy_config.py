#!/usr/bin/env python3
"""Check the rules that keep a deployment safe. CI runs this before an image is built.

What is checked, and why:

* docker-compose.yml is what Dokploy starts. All data must be in named volumes
  (Dokploy deletes the code folder on every deploy), no port may be published (the
  app trusts one proxy there, so a direct client could forge its address), and no
  variable may be required (the installer does not set new ones).
* The network keeps the definition it always had, or Compose tries to recreate it and the
  first deploy over an older version fails with the app stopped.
* docker-compose.override.yml publishes the port, for this computer only unless APP_BIND
  says otherwise, and there the app must trust no proxy.
* docker-compose.prod.yml adds nginx as the only way in.
* nginx sets every header the app trusts, in every place that forwards to the app.
* The Dockerfile builds with the classic builder and its first FROM is a literal
  image name (both for the lab installer), and the image does not run as root.
* .dockerignore lets the app's data files into the image and keeps secrets out.

Usage (needs PyYAML; no Docker needed without the --*-json options):

    python scripts/check_deploy_config.py --self-test
    # and what Docker Compose makes of the files:
    docker compose -f docker-compose.yml config --format json > base.json
    docker compose config --format json > local.json
    docker compose -f docker-compose.yml -f docker-compose.prod.yml config --format json > prod.json
    python scripts/check_deploy_config.py --base-json base.json --local-json local.json --prod-json prod.json

Exit code 0 when every rule holds, 1 with one line per problem otherwise.
"""

import argparse
import copy
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "ghcr.io/alshawwaf/ai-guardrails-demo"
LOOPBACK = ("127.0.0.1", "::1")
DATA_FOLDERS = {
    "instance": "/app/instance",
    "logs": "/app/logs",
    "backups": "/app/backups",
    "models": "/app/models_cache",
}
# Settings that decide where data goes: fixed, or a value in .env moves it out of the volumes.
DATA_SETTINGS = {
    "INSTANCE_DIR": "/app/instance",
    "LOGS_DIR": "/app/logs",
    "HF_HOME": "/app/models_cache",
    "AIGUARD_HOME": "/app/logs/aiguard",
}
# What scripts/backup.py needs to know about .env. It gets nothing else from there.
BACKUP_SETTINGS = {
    "DATABASE_URL": "${DATABASE_URL:-}",
    "DB_PATH": "${DB_PATH:-}",
    "SETTINGS_ENCRYPTION_KEY": "${SETTINGS_ENCRYPTION_KEY:+set}",
}
LOCAL_PORT = "${APP_BIND:-127.0.0.1}:${APP_PORT:-9000}:9000"
NETWORK = {"driver": "bridge", "name": "guardrails-network"}
# Header -> the only value nginx may send for it ('""' removes the header).
PROXY_HEADERS = {
    "Host": "$host",
    "X-Forwarded-For": "$proxy_add_x_forwarded_for",
    "X-Forwarded-Proto": "$scheme",
    "X-Forwarded-Host": "$http_host",
    "X-Forwarded-Port": '""',
}
MUST_SHIP = (
    "app.py",
    "secure_settings.py",
    "guardrails/scenarios/library.json",
    "guardrails/scenarios/system_prompts.json",
    "guardrails/scenarios/walkthroughs.json",
    "guardrails/samples/files/01-code-help.json",
    "aiguard/templates/ai-agent-security.json",
    "static/vendor/chart.umd.js",
    "templates/base.html",
    "certs/outbound-ca.crt",
    "requirements.txt",
    "requirements-torch.txt",
    "scripts/entrypoint.sh",
    "scripts/gunicorn.conf.py",
    "scripts/backup.py",
    "scripts/restore.py",
)
MUST_NOT_SHIP = (
    ".env",
    ".env.local",
    ".git/config",
    "instance/.settings_key",
    "logs/application.log",
    "backups/guardrails-20000101-000000.tar.gz",
    "models_cache/model.bin",
    "nginx/ssl/server.key",
    "certs/server.key",
    "certs/server.pem",
    "tests/conftest.py",
)


# ---------------------------------------------------------------------------
# Compose files
# ---------------------------------------------------------------------------


def _environment(service):
    """The environment of a service as a dict, from either YAML form."""
    env = service.get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) if "=" in item else (item, None) for item in env)
    return {name: None if value is None else str(value) for name, value in env.items()}


def _mounts(service):
    """(source, target) of every volume of a service, from the short or the long form."""
    for mount in service.get("volumes") or []:
        if isinstance(mount, dict):
            yield str(mount.get("source", "")), mount.get("target", "")
        else:
            source, _, rest = mount.partition(":")
            yield source, rest.split(":")[0]


def _host_ip(port):
    """The host address a port is published on; '' for all addresses."""
    if isinstance(port, dict):
        return port.get("host_ip") or ""
    parts = re.sub(r"\$\{[^}]*\}", "N", str(port)).rsplit(":", 2)
    return parts[0].strip("[]") if len(parts) == 3 else ""


def _data_problems(where, service, folders):
    problems = []
    mounts = list(_mounts(service))
    for source, target in mounts:
        if re.match(r"[./~]|[A-Za-z]:", source):
            problems.append("%s mounts the folder %s. Dokploy deletes the code folder on every deploy; "
                            "use a named volume." % (where, source))
        if target == "/app":
            problems.append("%s mounts something over /app, which hides the code of the image." % where)
    for name in folders:
        if (name, DATA_FOLDERS[name]) not in mounts:
            problems.append("%s must mount the volume %s at %s." % (where, name, DATA_FOLDERS[name]))
    return problems


def _web_problems(where, web):
    """Rules for the web service of docker-compose.yml, as written or as resolved."""
    problems = _data_problems(where, web, DATA_FOLDERS)
    env = _environment(web)
    if web.get("ports"):
        problems.append("%s publishes a port. It trusts one proxy, so a client that reaches it directly "
                        "could forge its address." % where)
    if env.get("APP_PORT") != "9000":
        problems.append("%s must set APP_PORT to 9000, the port Dokploy forwards to." % where)
    for name, value in DATA_SETTINGS.items():
        if env.get(name) != value:
            problems.append("%s must fix %s to %s, or .env could move the data out of the volume."
                            % (where, name, value))
    if str(web.get("image", "")).split(":")[0] != IMAGE or web.get("build"):
        problems.append("%s must run the published image %s." % (where, IMAGE))
    if web.get("init") is not True:
        problems.append("%s needs init: true, so a stop signal reaches the app." % where)
    return problems


def base_problems(text):
    """Problems in docker-compose.yml."""
    where = "docker-compose.yml: web"
    config = yaml.safe_load(text)
    services = config.get("services", {})
    web = services.get("web")
    if web is None:
        return ["docker-compose.yml: the service web is missing."]
    problems = _web_problems(where, web)

    if _environment(web).get("TRUSTED_PROXY_HOPS") not in ("1", "${TRUSTED_PROXY_HOPS:-1}"):
        problems.append("%s must default to TRUSTED_PROXY_HOPS 1, or all visitors share one sign-in limit." % where)
    if web.get("env_file") != [{"path": ".env", "required": False}]:
        problems.append("%s must read .env and start without it." % where)
    grace = re.fullmatch(r"(\d+)s", str(web.get("stop_grace_period", "")))
    if not grace or int(grace.group(1)) < 30:
        problems.append("%s needs a stop_grace_period of at least 30s, for Gateway Mode to sign out." % where)
    # Older Dokploy versions ignore merge keys and add routing only to a list of labels.
    if re.search(r"^\s*<<\s*:", text, re.M):
        problems.append("docker-compose.yml uses a YAML merge key (<<), which older Dokploy versions ignore.")
    if not isinstance(web.get("labels"), list) or not isinstance(web.get("networks"), list):
        problems.append("%s must write labels and networks as lists, for Dokploy to add its own." % where)
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for name in sorted(set(re.findall(r"(?<!\$)\$\{(\w+):?\?", code))):
        problems.append("docker-compose.yml requires %s. The Dokploy installer does not set it, so give it "
                        "a default." % name)

    backup = services.get("backup")
    if backup is None:
        problems.append("docker-compose.yml: the service backup is missing.")
    else:
        problems += _data_problems("docker-compose.yml: backup", backup, ("instance", "logs", "backups"))
        if backup.get("profiles"):
            problems.append("docker-compose.yml: backup must run by default.")
        if backup.get("env_file"):
            problems.append("docker-compose.yml: backup must not read .env, which holds every key.")
        for name, value in BACKUP_SETTINGS.items():
            if _environment(backup).get(name) != value:
                problems.append("docker-compose.yml: backup must set %s to %s." % (name, value))

    if (config.get("networks") or {}).get("guardrails-network") != NETWORK:
        problems.append("docker-compose.yml: guardrails-network must stay exactly %s. Compose removes a network "
                        "whose definition changed, which fails while an old container uses it." % NETWORK)

    volumes = config.get("volumes") or {}
    for name in DATA_FOLDERS:
        if (volumes.get(name) or {}).get("name") != "${VOLUME_PREFIX:-ai-guardrails-demo}-%s" % name:
            problems.append("docker-compose.yml: the volume %s needs its fixed name; "
                            "scripts/migrate_to_volumes.sh fills it in advance." % name)

    for name in ("redis", "redis-commander"):
        service = services.get(name)
        if service is None:
            continue
        if not service.get("profiles"):
            problems.append("docker-compose.yml: %s must be off by default (profiles)." % name)
        for port in service.get("ports") or []:
            if name == "redis" or _host_ip(port) not in LOOPBACK:
                problems.append("docker-compose.yml: %s must not be reachable from other computers (port %s)."
                                % (name, port))
        if "REDIS_PASSWORD" not in json.dumps(service.get("environment")):
            problems.append("docker-compose.yml: %s must use REDIS_PASSWORD." % name)
    if "nginx" in services:
        problems.append("docker-compose.yml: nginx belongs in docker-compose.prod.yml.")
    return problems


def local_problems(name, text):
    """Problems in a file that publishes the port: docker-compose.override.yml and docker-compose.dev.yml."""
    web = yaml.safe_load(text).get("services", {}).get("web") or {}
    problems = []
    if web.get("ports") != [LOCAL_PORT]:
        problems.append("%s must publish %s. Without an address Docker opens the port to the whole "
                        "network, past firewalls such as ufw." % (name, LOCAL_PORT))
    if _environment(web).get("TRUSTED_PROXY_HOPS") != "0":
        problems.append("%s must set TRUSTED_PROXY_HOPS to 0: clients connect "
                        "directly and could forge their address." % name)
    return problems


def prod_problems(text):
    """Problems in docker-compose.prod.yml, which puts nginx in front."""
    services = yaml.safe_load(text).get("services", {})
    web = services.get("web") or {}
    problems = []
    if web.get("ports"):
        problems.append("docker-compose.prod.yml: web must not publish a port; nginx is the only way in.")
    if _environment(web).get("TRUSTED_PROXY_HOPS") != "1":
        problems.append("docker-compose.prod.yml: web must set TRUSTED_PROXY_HOPS to 1, or all visitors "
                        "share one sign-in limit.")
    if "nginx" not in services:
        problems.append("docker-compose.prod.yml: the service nginx is missing.")
    return problems


def resolved_problems(base, local, prod):
    """The same rules on what "docker compose config --format json" printed for each set of files."""
    problems = []
    web = {}
    for where, config, hops in (("base", base, "1"), ("local", local, "0"), ("prod", prod, "1")):
        web[where] = config.get("services", {}).get("web")
        if web[where] is None:
            return problems + ["compose (%s): the service web is missing." % where]
        found = _environment(web[where]).get("TRUSTED_PROXY_HOPS")
        if found != hops:
            problems.append("compose (%s): TRUSTED_PROXY_HOPS is %r, expected %r." % (where, found, hops))
    for where in ("base", "prod"):
        problems += _web_problems("compose (%s): web" % where, web[where])
    if not web["local"].get("ports"):
        problems.append("compose (local): web publishes no port.")
    if any(_host_ip(port) not in LOOPBACK for port in web["local"].get("ports") or []):
        problems.append("compose (local): web is open to the whole network.")
    services = {where: set(config["services"]) for where, config in (("base", base), ("prod", prod))}
    if services["base"] != {"web", "backup"}:
        problems.append("compose (base): expected web and backup only, found %s." % ", ".join(sorted(services["base"])))
    if "nginx" not in services["prod"]:
        problems.append("compose (prod): the service nginx is missing.")
    return problems


# ---------------------------------------------------------------------------
# nginx
# ---------------------------------------------------------------------------


def _parse_nginx(text):
    """nginx config text as a tree of {"words", "directives", "children"}."""
    text = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    root = {"words": ["main"], "directives": [], "children": []}
    stack, words = [root], []
    for token in re.findall(r'"[^"]*"|[{};]|[^\s{};"]+', text):
        if token == ";":
            stack[-1]["directives"].append(words)
            words = []
        elif token == "{":
            block = {"words": words, "directives": [], "children": []}
            stack[-1]["children"].append(block)
            stack.append(block)
            words = []
        elif token == "}":
            stack.pop()
            if not stack:
                raise ValueError("nginx: there is a } too many.")
        else:
            words.append(token)
    if len(stack) != 1:
        raise ValueError("nginx: a { is not closed.")
    return root


def uncomment_https(text):
    """nginx.conf with its ready-made HTTPS server switched on."""
    return re.sub(r"^(\s*)# (?=server \{|    \S|\}\s*$)", r"\1", text, flags=re.M)


def _check_headers(block, inherited, problems):
    # A level that sets any proxy header of its own inherits none from above.
    own = {d[1].lower(): " ".join(d[2:]) for d in block["directives"] if d and d[0] == "proxy_set_header"}
    headers = own or inherited
    if any(d and d[0] == "proxy_pass" for d in block["directives"]):
        for name, value in PROXY_HEADERS.items():
            found = headers.get(name.lower())
            if found != value:
                problems.append("nginx: %s must send %s as %s (found: %s)."
                                % (" ".join(block["words"]), name, value, found or "nothing"))
    for child in block["children"]:
        _check_headers(child, headers, problems)


def nginx_problems(conf, locations):
    """Problems in nginx.conf with locations.conf, for the HTTP and the HTTPS server."""
    include = re.compile(r"^\s*include\s+/etc/nginx/locations\.conf;", re.M)
    problems = []
    for label, text, servers in (("HTTP", conf, 1), ("HTTPS", uncomment_https(conf), 2)):
        try:
            tree = _parse_nginx(include.sub(lambda _: locations, text))
        except ValueError as exc:
            problems.append("%s (%s)" % (exc, label))
            continue
        http = [b for b in tree["children"] if b["words"] == ["http"]]
        found = [b for b in http[0]["children"] if b["words"] == ["server"]] if http else []
        forwarding = [s for s in found if any(
            d and d[0] == "proxy_pass" for loc in s["children"] for d in loc["directives"])]
        if len(forwarding) != servers:
            problems.append("nginx: %d of %d expected servers forward to the app (%s)."
                            % (len(forwarding), servers, label))
        _check_headers(tree, {}, problems)
    if not re.search(r"^\s*server web:9000 resolve;", conf, re.M) or not re.search(r"^\s*resolver 127\.0\.0\.11\b", conf, re.M):
        problems.append("nginx: the app's address must be looked up again (resolver, resolve); it changes when "
                        "the container is stopped and started.")
    if "strict-transport-security" in (conf + locations).lower():
        problems.append("nginx: the app sends Strict-Transport-Security itself; a second one contradicts it.")
    return sorted(set(problems))


# ---------------------------------------------------------------------------
# Dockerfile and .dockerignore
# ---------------------------------------------------------------------------


def dockerfile_problems(text):
    problems = []
    if re.search(r"^#\s*syntax\s*=", text, re.M | re.I):
        problems.append("Dockerfile: a syntax line needs BuildKit, which the lab host may not have.")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    instructions = [line.split(None, 1) for line in re.sub(r"\\\n", " ", code).splitlines() if line.strip()]
    first = instructions[0] if instructions else ["", ""]
    if first[0].upper() != "FROM" or "$" in first[1] or first[1].startswith("--"):
        problems.append("Dockerfile: the first instruction must be FROM with a literal image name; "
                        "scripts/lab_install.sh reads it.")
    for word, rest in instructions:
        if re.match(r"(--mount|--network|--security)\b", rest) or (
                word.upper() in ("COPY", "ADD") and re.search(r"--(chmod|link|parents|exclude)\b", rest)) or "<<" in rest:
            problems.append("Dockerfile: %s %s... needs BuildKit, which the lab host may not have." % (word, rest[:30]))
    users = [rest.strip() for word, rest in instructions if word.upper() == "USER"]
    if not users or users[-1].split(":")[0] in ("root", "0"):
        problems.append("Dockerfile: the image must not run as root (USER).")
    if not any(word.upper() == "HEALTHCHECK" and rest.strip().upper() != "NONE" for word, rest in instructions):
        problems.append("Dockerfile: the health check is missing.")
    steps = [" ".join(i) for i in instructions]
    torch = next((n for n, s in enumerate(steps) if "-r requirements-torch" in s), None)
    others = next((n for n, s in enumerate(steps) if re.search(r"-r requirements\.", s)), None)
    if torch is None or others is None or torch >= others:
        problems.append("Dockerfile: install requirements-torch first, in a step of its own; otherwise pip "
                        "downloads the GPU libraries.")
    copied = next((n for n, s in enumerate(steps) if s.startswith("COPY . ")), len(steps))
    if not any("chmod a+rX" in s for s in steps[copied:]):
        problems.append("Dockerfile: make the copied code readable (chmod a+rX), or a strict umask on the "
                        "building computer hides it from the app's user.")
    for step in steps:
        if "pip install" in step and not ("--require-hashes" in step and "--no-deps" in step):
            problems.append("Dockerfile: pip must install from the lock files only (--no-deps --require-hashes).")
    return problems


def _ignore_regex(pattern):
    """A .dockerignore pattern as a regular expression: it also covers everything below a match."""
    parts = re.split(r"(\*\*/|\*\*|\*|\?)", pattern.strip("/"))
    special = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("".join(special.get(part, re.escape(part)) for part in parts) + "(?:/.*)?")


def docker_ignores(text, path):
    """Whether Docker leaves ``path`` out of the build. The last pattern that matches decides."""
    ignored = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if _ignore_regex(line.lstrip("!")).fullmatch(path):
            ignored = not line.startswith("!")
    return ignored


def dockerignore_problems(text, files=()):
    """``files``: more paths that must be in the image, for example the files of the package."""
    problems = [".dockerignore keeps %s out of the image, but the app needs it." % path
                for path in sorted(set(MUST_SHIP) | set(files)) if docker_ignores(text, path)]
    return problems + [".dockerignore lets %s into the image." % path
                       for path in MUST_NOT_SHIP if not docker_ignores(text, path)]


# ---------------------------------------------------------------------------
# All rules, and proof that they catch the mistakes they are for
# ---------------------------------------------------------------------------


def _read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def package_files():
    """Every file of the app package, so a new data folder cannot be left out unnoticed."""
    return [p.relative_to(ROOT).as_posix() for p in (ROOT / "guardrails").rglob("*")
            if p.is_file() and "__pycache__" not in p.parts]


def repository_problems():
    return (base_problems(_read("docker-compose.yml"))
            + local_problems("docker-compose.override.yml", _read("docker-compose.override.yml"))
            + local_problems("docker-compose.dev.yml", _read("docker-compose.dev.yml"))
            + prod_problems(_read("docker-compose.prod.yml"))
            + nginx_problems(_read("nginx/nginx.conf"), _read("nginx/locations.conf"))
            + dockerfile_problems(_read("Dockerfile"))
            + dockerignore_problems(_read(".dockerignore"), package_files()))


def _resolved_examples():
    """Small stand-ins for the three "docker compose config" outputs, all correct."""
    web = {
        "image": IMAGE + ":latest",
        "init": True,
        "environment": dict(DATA_SETTINGS, APP_PORT="9000", TRUSTED_PROXY_HOPS="1"),
        "volumes": [{"type": "volume", "source": s, "target": t} for s, t in DATA_FOLDERS.items()],
    }
    base = {"services": {"web": web, "backup": {}}}
    local = copy.deepcopy(base)
    local["services"]["web"]["environment"]["TRUSTED_PROXY_HOPS"] = "0"
    local["services"]["web"]["ports"] = [
        {"host_ip": "127.0.0.1", "published": "9000", "target": 9000}]
    prod = copy.deepcopy(base)
    prod["services"]["nginx"] = {}
    return base, local, prod


def self_test():
    """Break copies of the files on purpose; every mistake must be reported."""
    failures = []

    def expect(label, problems, needle):
        if not any(needle in problem for problem in problems):
            failures.append("%s: expected a problem with %r, got %s" % (label, needle, problems))

    def changed(name, old, new):
        text = _read(name)
        if old not in text:
            failures.append("%s no longer contains %r; update the self-test" % (name, old))
        return text.replace(old, new, 1)

    def base(label, old, new, needle):
        expect(label, base_problems(changed("docker-compose.yml", old, new)), needle)

    base("data in the code folder", "- instance:/app/instance", "- ./instance:/app/instance", "named volume")
    base("code mounted over the image", "- models:/app/models_cache", "- .:/app", "hides the code")
    base("published port", 'expose: ["9000"]', 'ports: ["9000:9000"]', "publishes a port")
    base("no proxy trusted", "${TRUSTED_PROXY_HOPS:-1}", "${TRUSTED_PROXY_HOPS:-0}", "share one sign-in limit")
    base("data folder from .env", "LOGS_DIR: /app/logs", "LOGS_DIR: ${LOGS_DIR:-/app/logs}", "must fix LOGS_DIR")
    base("required variable", "${RATE_LIMIT_DAILY:-1000000}", "${RATE_LIMIT_DAILY:?set it}", "requires RATE_LIMIT_DAILY")
    base("labels as a map", "- com.aiguardrails.demo=true\n      - com.aiguardrails.service=web",
         "com.aiguardrails.service: web", "as lists")
    base("volume without its name", "name: ${VOLUME_PREFIX:-ai-guardrails-demo}-instance", "driver: local", "fixed name")
    base("redis on by default", "profiles: [redis, debug]", "labels: [x]", "off by default")
    base("redis page for everyone", "127.0.0.1:8082:8081", "8082:8081", "reachable from other computers")
    base("redis published", "user: redis", 'ports: ["127.0.0.1:6380:6379"]', "reachable from other computers")

    base("network that Compose would recreate", "    driver: bridge\n", "", "guardrails-network must stay")
    base("backup that looks in the wrong place", "DB_PATH: ${DB_PATH:-}", "DB_FILE: x", "backup must set DB_PATH")
    base("backup that holds the key", "${SETTINGS_ENCRYPTION_KEY:+set}", "${SETTINGS_ENCRYPTION_KEY:-}",
         "backup must set SETTINGS_ENCRYPTION_KEY")
    base("backup that holds every key", 'command: ["python", "scripts/backup.py", "--every", "24h"]', "env_file: .env",
         "must not read .env")

    for name in ("docker-compose.override.yml", "docker-compose.dev.yml"):
        expect("open port and a trusted proxy",
               local_problems(name, changed(name, 'HOPS: "0"', 'HOPS: "1"')), "TRUSTED_PROXY_HOPS to 0")
        expect("port open to the network",
               local_problems(name, changed(name, "${APP_BIND:-127.0.0.1}:", "")), "past firewalls")
    expect("nginx in front and no proxy trusted",
           prod_problems(changed("docker-compose.prod.yml", 'HOPS: "1"', 'HOPS: "0"')), "TRUSTED_PROXY_HOPS to 1")
    expect("second way in beside nginx",
           prod_problems(changed("docker-compose.prod.yml", "  web:\n", '  web:\n    ports: ["9000:9000"]\n')), "only way in")

    conf, locations = _read("nginx/nginx.conf"), _read("nginx/locations.conf")
    for name in ("X-Forwarded-Host  $http_host;", 'X-Forwarded-Port  "";', "X-Forwarded-For   $proxy_add_x_forwarded_for;"):
        expect("nginx without " + name.split()[0],
               nginx_problems(changed("nginx/nginx.conf", "proxy_set_header " + name, ""), locations), name.split()[0])
    expect("host without its port",
           nginx_problems(changed("nginx/nginx.conf", "$http_host;", "$host;"), locations), "X-Forwarded-Host")
    expect("one location with a header of its own",
           nginx_problems(conf, locations.replace("location / {", "location / {\n    proxy_set_header X-Extra 1;")),
           "location / must send Host")
    expect("address looked up once",
           nginx_problems(changed("nginx/nginx.conf", "web:9000 resolve;", "web:9000;"), locations), "looked up again")
    expect("a second HSTS header",
           nginx_problems(changed("nginx/nginx.conf", "    #     include /etc",
                                  "    #     add_header Strict-Transport-Security max-age=1;\n    #     include /etc"), locations),
           "Strict-Transport-Security")
    https = uncomment_https(conf)
    expect("HTTPS server that forwards nothing",
           nginx_problems(conf.replace("    #     include /etc/nginx/locations.conf;\n", ""), locations), "(HTTPS)")
    if https.count("server {") != 2:
        failures.append("the HTTPS server in nginx.conf could not be switched on")

    for label, old, new, needle in (
        ("variable in FROM", "FROM python:", "FROM ${BASE}:", "literal image name"),
        ("BuildKit cache", "RUN pip install", "RUN --mount=type=cache,target=/c pip install", "BuildKit"),
        ("BuildKit copy", "COPY . .", "COPY --chmod=0755 . .", "BuildKit"),
        ("root user", "USER app", "USER root", "as root"),
        ("no health check", "HEALTHCHECK", "LABEL", "health check"),
        ("torch not first", "-r requirements-torch.txt", "--upgrade pip", "GPU libraries"),
        ("code only root can read", "chmod a+rX", "chmod u+r", "readable"),
        ("no hashes", "--no-deps --require-hashes -r requirements.txt", "-r requirements.txt", "lock files only"),
    ):
        expect(label, dockerfile_problems(changed("Dockerfile", old, new)), needle)
    ignore = _read(".dockerignore")
    expect("library left out", dockerignore_problems(ignore + "\n**/scenarios\n"), "guardrails/scenarios/library.json")
    expect("package data left out", dockerignore_problems(ignore + "\nguardrails/samples/files\n"), "guardrails/samples")
    expect("settings in the image", dockerignore_problems(ignore.replace("**/.env.*", "")), ".env.local")

    good = _resolved_examples()
    if resolved_problems(*good):
        failures.append("resolved files: expected no problem, got %s" % resolved_problems(*good))
    published, proxied, unprotected, opened = (copy.deepcopy(good) for _ in range(4))
    del opened[1]["services"]["web"]["ports"][0]["host_ip"]
    expect("resolved: port open to the network", resolved_problems(*opened), "whole network")
    published[0]["services"]["web"]["ports"] = [{"published": "9000"}]
    expect("resolved: published port", resolved_problems(*published), "publishes a port")
    proxied[1]["services"]["web"]["environment"]["TRUSTED_PROXY_HOPS"] = "1"
    expect("resolved: open port and a trusted proxy", resolved_problems(*proxied), "compose (local)")
    unprotected[0]["services"]["web"]["volumes"][0] = {"type": "bind", "source": "/srv/code/instance",
                                                       "target": "/app/instance"}
    expect("resolved: data in a folder", resolved_problems(*unprotected), "named volume")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the Docker, Compose and nginx files.")
    for name in ("base", "local", "prod"):
        parser.add_argument("--%s-json" % name, metavar="FILE", help="what Docker Compose resolved (see the top of this file)")
    parser.add_argument("--self-test", action="store_true", help="also prove that the rules catch known mistakes")
    args = parser.parse_args(argv)
    resolved = [args.base_json, args.local_json, args.prod_json]
    if any(resolved) and not all(resolved):
        parser.error("give --base-json, --local-json and --prod-json together")

    problems = repository_problems()
    if all(resolved):
        problems += resolved_problems(*(json.loads(Path(p).read_text(encoding="utf-8")) for p in resolved))
    if args.self_test:
        problems += ["self-test: %s" % failure for failure in self_test()]
    for problem in problems:
        print("FAIL  %s" % problem)
    if not problems:
        print("OK    Docker, Compose and nginx files%s%s" % (
            ", as resolved by Docker Compose" if all(resolved) else "", ", self-test" if args.self_test else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
