# Configuration

For the person who sets up the app: every setting, its default, and when to change it.

**In short.** Copy `.env.example` to `.env`, set the sign-in password, and start the app. Everything else has
a default that works, and the API keys can be entered on the Settings page.

```bash
cp .env.example .env
```

After a change in `.env`, apply it: with Docker Compose run `docker compose up -d` again (`docker compose restart`
keeps the old values); without Docker, stop and start the app. A value that contains `$` goes in single quotes.

## Which value wins

1. A value saved on the Settings page.
2. The value in `.env` or in the environment of the process.
3. The default in the tables below.

- The Settings page can save the AI Guardrails key and project, the model keys, both Azure endpoints, the Azure
  deployment, and the address and timeout of Ollama. All other settings come from the environment only.
- To go back to the value in `.env`, remove the saved one on the Settings page.
- For a key it is enough to use one of the two places.
- An empty setting counts as not set.

## Sign-in

There is one account. Without an email address and a password, sign-in is refused.

| Setting | Default | What it does |
|---|---|---|
| `DEFAULT_ADMIN_EMAIL` | `admin@example.com` in the template | The name to sign in with. |
| `DEFAULT_ADMIN_PASSWORD` | empty | The password. Use 12 characters or more; a shorter one works but gives a warning in the log. |
| `DEFAULT_ADMIN_PASSWORD_HASH` | empty | A Werkzeug password hash, in single quotes. It wins over the password. `.env.example` has the command that makes one. |

Changing any of the three signs everybody out.

## AI Guardrails

| Setting | Default | What it does |
|---|---|---|
| `LAKERA_API_KEY` | empty | The key for AI Guardrails (Lakera Guard). Nothing can be scanned without it. |
| `LAKERA_PROJECT_ID` | empty | The project whose policy is used. Without one, the default policy of AI Guardrails applies. |

## Models

One provider is enough. The Playground starts with the default provider; a presenter can choose another one there.
When no model is chosen, OpenAI uses `gpt-6-luna`, Anthropic `claude-sonnet-5-6` and Gemini `gemini-3.6-flash`.

| Setting | Default | What it does |
|---|---|---|
| `OPENAI_API_KEY` | empty | Key for OpenAI. |
| `ANTHROPIC_API_KEY` | empty | Key for Anthropic Claude. |
| `GEMINI_API_KEY` | empty | Key for Google Gemini. |
| `AZURE_OPENAI_API_KEY` | empty | Key for Azure OpenAI. It also needs the endpoint. |
| `AZURE_OPENAI_ENDPOINT` | empty | Address of the Azure OpenAI resource. It must start with `https://`. |
| `AZURE_OPENAI_DEPLOYMENT` | `gpt-4o-mini-2024-07-18` | Name of your deployment. It decides which model answers. |
| `DEFAULT_LLM_PROVIDER` | `ollama` | `ollama`, `openai`, `anthropic`, `gemini` or `azure`. Change it when you do not use Ollama. |
| `DEFAULT_LLM_MODEL` | `richardyoung/mythos-9b-unhinged-abliterated:latest` | The model of the default provider. Change it together with the provider. Azure does not use it. |

### Ollama

Ollama runs models on your own hardware and needs no key. The model has to be installed in Ollama first.

| Setting | Default | What it does |
|---|---|---|
| `OLLAMA_API_URL` | `http://host.docker.internal:11434` | Where Ollama runs. This default is for Docker and means the computer that runs Docker. Without Docker it is `http://localhost:11434`. |
| `OLLAMA_MODEL` | `richardyoung/mythos-9b-unhinged-abliterated:latest` | The model when nothing else is chosen. |
| `OLLAMA_TIMEOUT` | `300` | Seconds to wait for an answer, 1 to 3600. Without Docker Compose the default is 120. |

> [!WARNING]
> The default Ollama model is an uncensored one. It answers harmful prompts on purpose, so that the audience sees
> what a scan stops. Choose another model when that does not suit your audience.

## Azure AI Content Safety

Only for the comparison of vendors on the Benchmark page.

| Setting | Default | What it does |
|---|---|---|
| `AZURE_CONTENT_SAFETY_KEY` | empty | Key of the Content Safety resource. |
| `AZURE_CONTENT_SAFETY_ENDPOINT` | empty | Its address. It must start with `https://`. |

## A site other people can reach

[DEPLOYMENT.md](DEPLOYMENT.md) says which of these you need for your kind of proxy.

| Setting | Default | What it does |
|---|---|---|
| `APP_ORIGIN` | empty | The public address, for example `https://demo.example.com`, without a path. Set it when a proxy or tunnel ends HTTPS and the app refuses your own pages. |
| `TRUSTED_PROXY_HOPS` | `0` | How many proxies are in front of the app, 0 to 5. `docker-compose.yml` uses 1; the two files for a local start and for nginx fix the right number themselves. Too high a number lets visitors fake their address. |
| `SESSION_COOKIE_SECURE` | `false` | `true` always marks the sign-in cookie as HTTPS only. The app also does this by itself when it can see that the visitor uses HTTPS. With `true`, sign-in over plain HTTP does not work. |
| `SESSION_IDLE_MINUTES` | `480` | A sign-in ends after this many minutes without a request, 5 to 10080. |
| `SESSION_MAX_HOURS` | `72` | A sign-in never lasts longer than this, 1 to 720. |
| `FRAME_ANCESTORS` | empty | Other sites that may show the app in a frame, separated by commas. Needed to embed it in a portal. |
| `CORS_ORIGINS` | empty | Other sites whose pages may call `/api/`, separated by commas. Most installations leave it empty. |

An entry in the last two is scheme, host and port only. `*` is ignored.

## Gateway Mode

Off by default. What the feature does is in [GATEWAY_MODE.md](GATEWAY_MODE.md). The `AIGUARD_MGMT_` settings only fill in
the Connect page, unless the lock is on.

| Setting | Default | What it does |
|---|---|---|
| `GATEWAY_MODE_ENABLED` | `false` | `true` adds the Gateway Mode pages. They can sign in to a management server, so leave them off on a shared site. |
| `AIGUARD_LOCAL_IP` | empty | The address of this computer as the gateway sees it. Set it in Docker or behind NAT; otherwise it is found automatically. |
| `AIGUARD_MGMT_SERVER` | empty | Address of the management server. The AI Guardrails key saved in Settings is used only with this server. |
| `AIGUARD_MGMT_PORT` | empty | Its port. Empty means 443. |
| `AIGUARD_MGMT_SERVER_NAME` | empty | The name in its certificate, when it differs from the address. |
| `AIGUARD_MGMT_TYPE` | empty | `SMS` or `MDS`. |
| `AIGUARD_MGMT_DOMAIN` | empty | For an MDS: the domain to sign in to. |
| `AIGUARD_MGMT_CA_FILE` | empty | PEM file with the CA of the management certificate. In Docker, a path inside the container. |
| `AIGUARD_MGMT_FINGERPRINT_SHA1` | empty | SHA-1 of the management certificate, shown on the page for comparison. |
| `AIGUARD_MGMT_LOCK` | `false` | `true` allows the server above and no other. |
| `AIGUARD_GATEWAY` | empty | Gateway or cluster to select after connecting. |
| `AIGUARD_MAX_SESSIONS` | `20` | Browsers that can use Gateway Mode at the same time with one sign-in, 1 to 200. |
| `GROQ_API_KEY`<br>`MISTRAL_API_KEY`<br>`TOGETHER_API_KEY`<br>`FIREWORKS_API_KEY`<br>`COHERE_API_KEY`<br>`PERPLEXITY_API_KEY` | empty | Keys for more AI providers in the gateway demo. Without one, a dummy key is sent, and the gateway inspects the prompt all the same. |

## Docker Compose

| Setting | Default | What it does |
|---|---|---|
| `APP_PORT` | `9000` | The port on your computer. Inside the container the app always uses 9000. |
| `APP_BIND` | `127.0.0.1` | Who can reach the app after `docker compose up`: this computer only. `0.0.0.0` opens it to the network, without HTTPS. |
| `APP_TAG` | `latest` | Which image to run: `latest`, a version, or the full id of a commit. |
| `VOLUME_PREFIX` | `ai-guardrails-demo` | Start of the volume names. Change it only for a second installation on the same host, before its first start. |
| `COMPOSE_FILE` | `docker-compose.yml:docker-compose.prod.yml` in the template | Makes every `docker compose` command in this folder include nginx. On Windows use `;` instead of `:`. |
| `REDIS_PASSWORD` | empty | Password of the optional Redis. Use letters and digits. |

## Secrets and saved settings

The app makes two keys at its first start and keeps them in the folder `instance`, readable by its own user only.
You do not have to do anything, except to keep a [backup](DEPLOYMENT.md#back-up-and-restore).

| Setting | Default | What it does |
|---|---|---|
| `SETTINGS_ENCRYPTION_KEY` | empty: the file `instance/.settings_key` | Encrypts the API keys saved on the Settings page. Base64 of exactly 32 random bytes; the app does not start with a malformed one. |
| `FLASK_SECRET_KEY` | empty: the file `instance/.flask_secret` | Signs the sign-in cookies. At least 32 characters; a shorter one is ignored with a warning. |

`.env.example` has the command that makes each of them.

- Saved keys are in the database `instance/demo_logs.db`, encrypted with AES-256-GCM. The pages and the API only ever show
  a masked hint.
- Each encrypted key is tied to its own setting, and a saved Azure endpoint carries a signature. Somebody who can write to the
  database cannot swap keys or send one to another server.
- Without the encryption key nobody can read the saved keys. The app then treats them as not set and says so in
  the log. Enter them again.
- Set `SETTINGS_ENCRYPTION_KEY` yourself only when you manage secrets elsewhere. It is then not part of a backup.
- Prompts and replies in Logs are not encrypted.

## Rarely changed

The defaults suit almost everyone.

### Services and limits

| Setting | Default | What it does |
|---|---|---|
| `LAKERA_API_URL` | `https://api.lakera.ai/v2/guard` | Address of AI Guardrails. A key is only sent to `https://`, or to this computer itself. |
| `OPENAI_API_URL` | `https://api.openai.com/v1/chat/completions` | Address of OpenAI, or of a service with the same interface. |
| `DEMO_API_KEY`<br>`DEMO_PROJECT_ID`<br>`DEMO_API_URL` | empty | Other names for the three `LAKERA_` settings. When both are set, these win. |
| `OLLAMA_CONTAINER_HOST` | `ollama-cpu` | Used instead when the Ollama address says `localhost` and a container with this name exists. |
| `GUARD_TIMEOUT` | `30` | Seconds to wait for AI Guardrails, 1 to 300. |
| `LLM_TIMEOUT` | `60` | Seconds to wait for OpenAI, Anthropic, Gemini and Azure, 1 to 600. |
| `PROMPT_MAX_CHARS` | `100000` | Longest prompt in characters. |
| `MAX_CONTENT_LENGTH` | `2097152` | Largest request in bytes. nginx has a limit of its own, 2 MB in `nginx/nginx.conf`. |
| `RATE_LIMIT_DAILY` | `1000000` | Requests a day for one sign-in, or for one address before the sign-in. A whole number of 1 or more. |
| `RATE_LIMIT_HOURLY` | `100000` | The same for an hour. Low values lock out an audience behind one address. |
| `RATE_LIMIT_STORAGE` | `memory://` | Where requests are counted. See [Redis](DEPLOYMENT.md#redis-optional). |

### Server, folders and database

A relative folder or file is one next to `app.py`, wherever you start the app.

| Setting | Default | What it does |
|---|---|---|
| `APP_HOST` | `127.0.0.1` | Who can reach `python app.py`: this computer only. `0.0.0.0` means everyone. Docker ignores it. |
| `FLASK_DEBUG` | `0` | `1` shows Python errors in the browser. Never use it where other people can reach the app. |
| `GUNICORN_THREADS` | `8` | Requests the container serves at the same time. |
| `GUNICORN_TIMEOUT` | `120` | Seconds before a server process that hangs is replaced. A slow model does not count. |
| `INSTANCE_DIR` | `instance` | Folder of the database and the keys. |
| `LOGS_DIR` | `logs` | Folder of the log files. |
| `LOG_FILENAME` | `application.log` | Name of the app's log. It rotates at 5 MB and keeps 5 old files. |
| `BACKUP_DIR` | `backups` | Folder `scripts/backup.py` writes to. |
| `HF_HOME` | `models_cache` | Folder of the LLM Guard models. Without Docker the default is the cache of Hugging Face in your home folder. |
| `AIGUARD_HOME` | `logs/aiguard` | Run logs and rollback points of Gateway Mode. |
| `DB_PATH` | `instance/demo_logs.db` | The SQLite file. |
| `DATABASE_URL` | empty | A database address instead of `DB_PATH`. Only SQLite is tested, and the backup only knows SQLite. |

Docker Compose fixes the folders to its volumes. Do not set the folders or the database in `.env` there, or data can end up
outside the volumes and be lost at the next update.
