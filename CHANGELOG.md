# Changelog

For the person who updates an installation. Read "Before you update" first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Before you update

1. **Move your data first, if the app runs in Docker.** Database and keys now live in Docker volumes, not in the code folder. Follow
   [Move existing data into volumes](docs/MOVE_DATA.md) **before** the first deploy. Afterwards it can be too
   late: on Dokploy the old data is deleted together with the old folder. If you merge this version yourself, switch off automatic
   deploys **before the merge**. Otherwise the merge can be the first deploy.
2. **Remove the line `RATE_LIMIT_STORAGE=redis...`** from `.env`. Redis is optional now and not started.
3. **Set a real password.** The example `change_me_please` no longer signs in. **If a value in `.env` contains `$`**, put it in single
   quotes. Docker Compose reads the file now, and would replace the part after the `$`.
4. **If you open the app through a proxy or a tunnel**, set `APP_ORIGIN` to the address you open.
5. **If pages of another site call the API**, name that site in `CORS_ORIGINS`. Before, every site was allowed.
6. **If you run it without Docker**, use Python 3.10, 3.11 or 3.12, and install with `make install`.
7. **If you used a preview of Gateway Mode**, add `GATEWAY_MODE_ENABLED=true`. It is off by default now. To use the Guard key saved on the
   Settings page there, also set `AIGUARD_MGMT_SERVER`.
8. **If other computers open port 9000 of `docker compose up` directly**, set `APP_BIND=0.0.0.0`. The port is open to the same computer only now.
   **With Dokploy, or with `-f docker-compose.yml` alone**, no port is open on the server any more, and `APP_BIND` does not change that.
   Point the domain at the service `web`, port 9000, also if you had set `APP_PORT`. A proxy or tunnel of your own has to join the Docker
   network `guardrails-network`.
9. **If you set `DB_PATH` to a relative path**, move the file. The path now starts at the folder of `app.py`, not at the instance folder. Without the
   move, the app starts with an empty database. Stop the app, move the file, start it again. The log names both places.
10. **If you started nginx with `--profile production`**, use `make prod`. That profile is gone. The daily backup runs without one now.

Everybody has to sign in once after the update. Saved keys, settings and logs are kept.

### Added

- Gateway Mode, off by default: show on a Check Point gateway how AI Agent Security stops a prompt. It works in the browser and, as `aiguard`,
  in a terminal. It asks before it changes anything, and can undo it. See [docs/GATEWAY_MODE.md](docs/GATEWAY_MODE.md).
- API keys saved on the Settings page are encrypted, also those you saved before.
- A library of 27 scenarios, with words for the presenter and the expected result of each. All of them can run as one job.
- New ways to run a prompt: mask personal data instead of blocking it, scan without a model, compare with and without protection, and use
  a conversation, documents or a system prompt.
- A scripted walk-through of an agent that uses tools.
- A record of every step for each run: what was sent, what came back, how long it took. Also at `/api/runs/<id>`.
- Checks that show what is set up and what is missing, and a test for each key.
- Recorded examples that work without a key. They are marked "Sample: not a live scan".
- Benchmarks that run in the background, and say what each product does not cover.
- Filters and search for Logs.
- A reference of the whole API at `/apidocs/`.
- A light and a dark theme. The pages load nothing from other sites.
- Daily backups, a restore script, and a script that moves existing data.
- A log of security events, `security.log`.
- New settings, all described in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

### Changed

For everybody:

- A scan that fails stops the run. Nothing goes to the model, and no reply is shown without its scan.
- The Dashboard no longer counts benchmark runs. "Clear" on the Benchmark page deletes only benchmark runs.
- A sign-in ends after 8 hours without use, and after 3 days at the latest.
- Changing the address of an Azure service on the Settings page asks for its key again.
- Keys are sent only to `https://` addresses, except on your own computer.
- The default models are `gpt-6-luna` for OpenAI, `claude-sonnet-5-6` for Anthropic and `gemini-3.6-flash` for Google. A model that you set
  yourself stays.
- In the menu, "Benchmarking" is now **Benchmark**, and "Configuration" is **Setup**.

For whoever runs the app:

- A setting that is empty in `.env` counts as not set. `RATE_LIMIT_DAILY` and `RATE_LIMIT_HOURLY` need a whole number of 1 or more.
- Relative paths in `INSTANCE_DIR`, `LOGS_DIR`, `BACKUP_DIR` and `DB_PATH` start at the folder of `app.py`, wherever you start the app.
- The image runs as a normal user, with one process and several threads. `GUNICORN_WORKERS` and `GUNICORN_BIND` do nothing now.
- Redis and Redis Commander no longer open a port. Inside the container the app always uses port 9000.
- `CORS_ORIGINS` is empty by default, counts only for `/api/`, and ignores `*`.
- The log file holds the length of a prompt and not its text. It is split at 5 MB, and five older files are kept.

For programs that use the API:

- `flagged` in the answer of `/api/analyze` now means that a scan stopped the run. A run with masked data has `flagged` false and `detected` true.
- After a block, the reply is no longer in `openai_response`, only in `withheld`. If the model fails, `openai_response` is null and
  `llm_error` holds the reason.
- A failed scan answers with HTTP 502. An unknown `model_provider` answers with 400. Errors are JSON with the field `error`.
- Starting the download of a model answers with 202.
- `/logout` needs POST.
- A call of `/api/analyze` without `model_provider` uses `DEFAULT_LLM_PROVIDER`, which is Ollama if nothing is set. Before, it was Azure OpenAI.
- The `score` of a benchmark entry is always null. Each product has its own scale.

### Removed

- The files `data/triggers.json` (now `guardrails/scenarios/`), `docker-compose-dev.yml` (now `docker-compose.dev.yml`), `scripts/backup_db.py`
  (now `scripts/backup.py`), `scripts/start_production.sh` and `scripts/warmup_models.py`. `/api/triggers` still answers.
- The pages for monitoring and for tests.
- The folder `demo_guides/`. See [docs/DEMO.md](docs/DEMO.md) and the guides in [docs/README.md](docs/README.md).
- The Compose profile `production`. nginx is in `docker-compose.prod.yml`.
- The documents `docs/PRODUCTION.md`, `docs/PRODUCTION_GUIDE.md` and `docs/DEVELOPER_GUIDE.md`. See [docs/README.md](docs/README.md).
- The Python packages `google-genai`, `azure-ai-contentsafety` and `azure-core`. The app calls these services directly.
