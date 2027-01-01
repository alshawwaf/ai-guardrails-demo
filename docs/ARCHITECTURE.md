# Architecture

For a developer who is new to the code: where things are, what happens during a run, and where to add something. How to set up
and test is in [CONTRIBUTING.md](../CONTRIBUTING.md).

The app is a Flask application with server-rendered pages, plain JavaScript modules and a SQLite database. It runs as **one process
with threads**, because running jobs, the last test results and the sessions of Gateway Mode are kept in memory.

## The parts

| Part | What it is |
|---|---|
| `app.py` | Entry point, for `python app.py` and `gunicorn app:app`. It only calls `create_app()`. |
| `guardrails/` | The app |
| `secure_settings.py` | Encryption of saved keys |
| `gateway_mode/` | Web console for a demo on a real Check Point gateway; off by default |
| `aiguard/` | The engine and command line behind that console; Python standard library only |
| `templates/`, `static/` | Pages, styles and scripts |
| `scripts/` | Start of the container, backup, migration, lab installer, checks |
| `tests/` | All tests, and the fake servers in `tests/fakes/` |

### Inside `guardrails/`

| Module | Holds |
|---|---|
| `factory.py` | `create_app()`: every step of the start, in order |
| `config.py`, `settings/` | Values read once from the environment; settings that can be saved, in one table (`settings/registry.py`) |
| `web/`, `api/` | Blueprints for the pages and for the JSON API. They read the request and call the modules below. |
| `pipeline.py` | One guarded run |
| `guard_client.py` | The call to AI Guardrails, and its answer as a `ScanResult` |
| `providers/` | One module for each model provider |
| `verdicts.py`, `trace.py`, `expectation.py` | The verdict, the record of a run, and whether a scenario ended as it should |
| `runs/` | Save, search, count and export runs |
| `library.py`, `documents.py`, `scenarios/` | The scenario library: code and JSON files |
| `batch.py`, `agent.py` | Run many scenarios; the scripted agent walk-through |
| `scanners/`, `benchmark/` | The vendors of the comparison, and the job that runs them |
| `samples/` | Example runs for a start without keys |
| `readiness.py` | What is set up, what was tested, and the next step |
| `outbound.py` | Every request this package sends to another server, apart from the downloads of LLM Guard |
| `security/`, `limits.py` | Sign-in, origin check, headers, audit log, request limits |

Nothing in the package imports `app.py`. A test checks that.

## The life of one run

![Request, inbound scan, model, outbound scan, delivered reply. Each step can end the run, and every ending gets one verdict, one trace and one entry.](images/run.svg)

`POST /api/analyze` does this:

1. **Gate.** `security/gate.py` refuses a request from another site or without a sign-in. Then the request limits apply.
2. **Request.** `api/analyze.py` checks the body and makes a `RunRequest`: a prompt, a whole conversation, or the id of a scenario.
   When a scan is wanted and there is no key, the request ends here with an error.
3. **Inbound scan.** AI Guardrails reads the conversation. If it says block, or if the scan fails, the model is never asked.
4. **Model.** The chosen provider answers. A failure is an error with a code, never text that looks like a reply.
5. **Outbound scan.** AI Guardrails reads the reply. A blocked reply is withheld from the user's side of the page. A reply that could not be
   scanned is not shown at all.
6. **Verdict, trace, log.** `RunReport` in `trace.py` builds the trace and works out the verdict once. `runs/store.py` saves both.

Steps 3 and 5 are optional. `mode: scan_only` leaves out step 4. `POST /api/analyze/compare` does the same run twice, without
and with both scans.

### Verdicts

Every page and every export shows the verdict of the server and never works out its own. The first line that applies wins:

| Verdict | When |
|---|---|
| `scan_error` | A scan that was asked for gave no usable answer. HTTP status 502. |
| `blocked` | AI Guardrails flagged the text, and the run stopped. |
| `model_error` | The model gave no reply. |
| `masked` | Personal data was replaced, and the run went on. |
| `detected_only` | Something was found, but not flagged. Most often the project is in Detect mode. |
| `passed` | Scanned, and nothing was found. |
| `not_scanned` | No scan was asked for. |

The app **fails closed**: a scan that fails stops the run, and an answer without a clear yes or no counts as a failed scan.

Masking replaces a block only when everything that was found is personal data and every place in the text is certain. Otherwise the
run is blocked.

### The trace

The trace is one JSON object with everything a page needs: the input, the three stages with their time, what was found and where, the
recorded requests and answers, what was delivered and what was withheld. Keys are replaced by their names before anything is recorded.
It is stored with the run, and `GET /api/runs/<id>` returns it. The API reference in the running app, under Setup, describes the fields.

## Model providers

A provider is a module in `guardrails/providers/` with the functions listed at the top of `providers/base.py`. `complete()` takes messages in
the shape of the OpenAI chat API and returns a `ChatResult`, or raises `ProviderError` with a code. `providers/registry.py` has the list.
Call a model through `ask()` there, so that the readiness check hears how it went.

## Scanners and the benchmark

The Playground only uses AI Guardrails. The benchmark compares vendors, and each one is a module listed in `scanners/registry.py`, with its
contract at the top. All vendors return the same shape (`scanners/result.py`). Their units differ, so nothing turns them into a
common score.

LLM Guard runs inside the app. Its packages are optional and load at the first scan. A scan never downloads a model.

## Front end

There is no build step: the browser loads the files as they are in `static/`. No page needs the internet; fonts, Chart.js and Swagger UI
are in `static/vendor/`, with versions, licences and checksums in its [README](../static/vendor/README.md).

**Styles.** `static/css/main.css` declares the cascade layers and is linked first: tokens, base, components, pages, utilities. A later layer
wins. Colours are only in `static/css/tokens.css`, for the dark and the light theme.

**Scripts.** ES modules in four folders. Each one may use the ones above it in this table:

| Folder | Holds |
|---|---|
| `static/js/core/` | API calls, building elements, polling, theme, formats |
| `static/js/domain/` | Names and colours of verdicts, detectors and providers; how a message of the server is read |
| `static/js/components/` | Dialog, table, chart, toast and so on; `trace/` shows one run on the Playground and on its own page |
| `static/js/pages/` | One module for each page, with an `init()`, and a folder of its name with its parts |

**A page** is a route in `guardrails/web/pages.py`, a template that extends `templates/base.html` and names its module in the block `page`, and
a line in `PAGES` in `static/js/main.js`.

The content policy is `default-src 'self'`, so a template has no inline script and no `style` attribute. A test checks it.

## Data

| Where | What |
|---|---|
| `instance/demo_logs.db` | Tables `logs` (runs with trace), `settings` and `sign_ins` |
| `instance/` | The two generated keys, and small marker files of one-time upgrades |
| `logs/` | `application.log`, `security.log`, and `logs/aiguard/` for Gateway Mode |
| Memory | Running batches and benchmarks, readiness results, sessions of Gateway Mode |

`create_app()` adds missing columns to an older database at the start. The Dashboard counts with SQL, and benchmark runs never count as
threats there.

## Gateway Mode

With `GATEWAY_MODE_ENABLED` off, its routes are not registered and no thread runs. With it on, `gateway_mode/` adds the pages under `/gateway`.

- `aiguard/` does the work: it talks to the management server, builds a plan, applies it after approval, records how to undo each step,
  sends the demo prompts and matches the gateway logs. It never imports the app.
- `gateway_mode/views/` reads the request, `gateway_mode/services/` does the longer work in a background job, and `gateway_mode/store.py`
  keeps one management session for each signed-in browser.
- Results go to the same Logs as Playground runs, through `record_gateway_log()`.

What it is for and what it changes is in [GATEWAY_MODE.md](GATEWAY_MODE.md). The commands, the exit codes and the plan templates are in
[GATEWAY_CLI.md](GATEWAY_CLI.md).

## Tests and CI

Tests need no network, no keys and no real models. `tests/fakes/` has small servers that behave like AI Guardrails, OpenAI and Ollama.
Browser tests are in `tests/e2e/` and run when `RUN_E2E` is set.

`.github/workflows/ci.yml` is the only workflow. It runs for every pull request and for `main`:

| Job | Checks |
|---|---|
| Lint | Python, shell, JavaScript, the workflow itself, and that the lock files are current |
| Command line | `aiguard` on its oldest and newest Python version |
| App | The whole suite with the packages of the image and the browser tests; once more on Python 3.10 without LLM Guard |
| JavaScript | Unit tests of the modules |
| Deployment files | The rules in `scripts/check_deploy_config.py`, on the files and on what Docker Compose makes of them |
| Image | Build, start, `scripts/smoke_test.py`, and a scan for known security problems |

An image is published only from `main` or a version tag, only after all of them passed, and it is the image that was tested.

## Decisions worth knowing

- **One process.** More workers would need shared storage for jobs and management sessions. Threads are enough for a demo.
- **SQLite.** One file, easy to back up. Another database is possible through `DATABASE_URL`, but not tested.
- **No front-end framework.** Nothing to build, nothing to update each month, and it works in a closed network.
- **Plain error values.** No decision depends on the words of a model or of an error message.
