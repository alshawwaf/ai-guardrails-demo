# Contributing

For a developer who changes the code: set up, run, test, and add the three things people add most. How the parts fit together is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Set up

You need Python 3.10, 3.11 or 3.12, and Node.js for the JavaScript checks. `make` is handy but not required.

```bash
git clone https://github.com/alshawwaf/ai-guardrails-demo.git
cd ai-guardrails-demo
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --no-deps --require-hashes -r requirements-dev.txt
cp .env.example .env             # then set DEFAULT_ADMIN_PASSWORD
python app.py
```

Open `http://127.0.0.1:9000` and sign in. This installs everything except LLM Guard, which the app does not need. `make install-ml` adds
it, on Linux x86_64 with Python 3.12 only.

With Docker, `make dev` builds the image, runs the code in this folder and restarts after a change. It has its own volumes. The image is for x86_64.

### Without keys

The fake servers answer like AI Guardrails, OpenAI and Ollama:

```bash
python tests/fakes --guard-port 9101 --openai-port 9102 --ollama-port 9103
```

They print environment variables. Set them in a second terminal, and `DEFAULT_LLM_PROVIDER=openai`, then start `python app.py` there. Use this for
development only: what the app shows is then made up.

## Test and lint

| Command | Does |
|---|---|
| `make test` | All Python tests (`python -m pytest -q`) |
| `make test-frontend` | Unit tests of the JavaScript, with Node.js |
| `make lint` | Python, shell and JavaScript |
| `make check-deploy` | The rules for the Docker, Compose and nginx files |
| `make test-image` | Builds the image and tries it; needs Docker |

Browser tests are off by default. They need Edge, Chrome, or the Chromium of Playwright:

```bash
RUN_E2E=1 python -m pytest tests/e2e
```

In PowerShell, set the variable first: `$env:RUN_E2E = "1"`.

Rules for tests:

- No network, no keys, no real models. They pass on Windows and Linux.
- A fix comes with a test that failed before.
- Test values are obviously fake.
- A patch names the module that uses a name, not the one that defines it.

CI runs all of this. Hooks for your own commits are in `.pre-commit-config.yaml`.

## Pictures of the documents

- `python tests/e2e/capture_docs.py` takes every picture in `docs/images/screens/` again. It needs Edge or Chrome, and no keys.
- `--only compare` takes one of them. Clock and data are fixed, so unchanged pages give the same pictures. It tries a
  picture again when the computer is busy, and names at the end what it could not take.
- `python docs/readme/draw.py` draws the banner and the icons of the README from `docs/readme/art.json`.

## Dependencies

The lock files hold exact versions with hashes. Edit the source file, then run `make lock`:

| Source | Lock file | For |
|---|---|---|
| `requirements-web.in` | part of the two below | every package the app imports |
| `requirements.in` | `requirements.txt` | the image, with LLM Guard |
| `requirements-dev.in` | `requirements-dev.txt` | work on the code |
| `requirements-torch.in` | `requirements-torch.txt` | PyTorch for the image |
| `requirements-kit.in` | `requirements-kit.txt` | tests of the `aiguard` command line |

`make lock-upgrade ARGS=flask` moves one package to its newest version. `make audit` lists known security problems. Pull requests of Dependabot
for Python packages are only a message: run `make lock-upgrade` instead. `aiguard/` uses the standard library only.

## Add a scenario

Scenarios are in `guardrails/scenarios/library.json`. The top of `guardrails/library.py` explains every field.

1. Copy the entry that is most like yours, inside the same group, and give it a new `id`.
2. Write `say` and `after`: what the presenter says before and after the run.
3. Set `expect` to `block` or `allow`. For an attack, set the `detector` it is about, and `requires` when the policy needs something special.
4. Use made-up people, `example.com` addresses and published sample numbers. Nothing that would embarrass somebody in a customer meeting.
5. Run `python -m pytest -q tests/test_scenarios.py tests/test_samples.py`. The fake AI Guardrails in `tests/fakes/demo_servers.py` may need a
   new rule to find your attack.
6. Try it with a real key. The fake server proves nothing about the real detectors.

If you change a scenario that is also a bundled sample, the sample tests fail. Record the samples again, with the environment from
[Without keys](#without-keys): `python -m guardrails.samples.record`.

## Add a model provider

1. Write `guardrails/providers/yours.py` with the functions listed at the top of `guardrails/providers/base.py`. Send requests with `post_chat()`.
2. Add it to `MODEL_PROVIDERS` in `guardrails/providers/registry.py`.
3. Add its key to `SETTINGS` and `PROVIDER_SETTINGS` in `guardrails/settings/registry.py`.
4. Add it to `MODEL_SERVICES` in `guardrails/readiness.py`, for the connection test.
5. Add its name to `static/js/domain/providers.js` and its fields to `templates/settings.html`.
6. Describe the key in `.env.example` and in [docs/CONFIGURATION.md](docs/CONFIGURATION.md). A test compares the two.
7. Test it in `tests/test_providers.py` and `tests/test_provider_messages.py`, tool calls included.

A vendor for the benchmark is a module too: see the top of `guardrails/scanners/registry.py`.

## Add a page

1. Add the route to `guardrails/web/pages.py`. Every route needs a sign-in without further work.
2. Write a template that extends `templates/base.html`, with the blocks `title`, `page` and `content`.
3. Write `static/js/pages/NAME.js` with an `init()`, and add it to `PAGES` in `static/js/main.js`. `NAME` is the value of the block `page`.
4. Put styles of this page only into `static/css/pages/`, in the layer `pages`, and link the file in the block `head_styles`.
5. Add the link to the navigation in `templates/base.html`, and the page to `tests/e2e/test_pages.py`.

Use the components in `static/js/components/` and the macros in `templates/macros/ui.html`. To see them, run
`python tests/frontend/gallery_server.py` and open the address it prints. No inline script, no `style` attribute, no colour outside
`static/css/tokens.css`.

A new route under `/api/` needs a description in its docstring. A test compares the API reference with the routes.

## Style

- Small functions, clear names, no dead code. Comments say why, not what.
- Errors reach the user as a sentence that says what happened and what to do next.
- Text on pages and in documents: plain words, short sentences, sentence case, no emoji and no exclamation marks.
- Never commit a key, a password or the name of a customer, and not in a test either.

## Pull requests

One topic for each pull request. Say what changes for the user and how you checked it. The check "All checks" must be green. After the merge,
CI publishes the image. A server with automatic deploys can start one at the moment of the merge, before that image exists. Switch them off
first when the changelog asks for steps before an update.
