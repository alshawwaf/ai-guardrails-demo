# Security

For anyone who finds a security problem, and for anyone who decides where this app may run.

## Report a problem

Please do not describe it in a public issue. On GitHub, open the tab **Security** of this repository and choose **Report a vulnerability**. If that
button is not there, open an issue that only asks for a private contact.

Say what you did, what happened, and which version you used (`/health` shows it). Leave out real keys and customer data.

## What this app is, and is not

It is a **demo tool for one trusted team**: one account, one process, one database. Everybody who signs in sees all prompts, replies and
logs, and can change the settings.

It is not a service for several customers, not a place for real customer data, and not a product that protects your own applications.

## What it protects

| Topic | How |
|---|---|
| Sign-in | Every page and every API call needs it, except the sign-in page, `/health` and static files. Ten wrong passwords a minute, then a pause. A sign-in ends after 8 hours without use, after 72 hours at the latest, and at sign-out, also for a copied cookie. |
| Requests from other sites | A browser may change something only from the app's own pages, or through the API from a site in `CORS_ORIGINS`. Programs without a browser need the sign-in. |
| Saved keys | Encrypted with AES-256-GCM, each tied to its own setting. Pages and API show a masked hint only. Keys are never written to logs, traces or exports. |
| Pages | The content policy allows this server only: no inline scripts, no other host. Framing is refused unless you allow a site. |
| Calls to AI services | One module sends them. A key goes to `https://` only (or to this computer itself), redirects are not followed, time and size are limited, and cloud metadata addresses are refused. The address behind a name is checked before the call only, so a name that changes its answer in between can pass. Gateway Mode has a client of its own, which never turns certificate checks off. |
| Failed scans | They stop the run. An unclear answer counts as a failure, never as a pass. |
| Records | `security.log` has sign-ins, changed settings (their names, and the server of a changed address, never a key), deleted runs and changes through Gateway Mode, with the client address. |
| Container | Runs without root, cannot change its own code, and has no extra rights. Packages and images are pinned, and CI scans the image. In the lab installation the container runs as the user who starts `scripts/lab_run_web.sh`, so do not start it as root. |

## What you should know

- **Prompts and replies are stored in plain text** in the database, also the original of a masked text and a blocked reply. Delete runs on the Logs page.
- **Prompts go to the services you choose**: AI Guardrails, the model provider, and the vendors of a benchmark.
- **A backup contains the keys** and what is needed to read them. Store it like a password.
- **The address of Ollama is free to choose**, and may be in your own network. Whoever can change the settings can make the app call
  servers there.
- **The default Ollama model is uncensored**, on purpose. Its replies can be offensive or wrong.
- **Gateway Mode can change a real gateway.** It is off by default. Turn it on for a lab or your own computer, not on a shared site. Its security model is in
  [docs/GATEWAY_MODE.md](docs/GATEWAY_MODE.md#security-model).
- **Some packages have known problems.** The serious ones that have a fix and that we accept for now are in `.trivyignore.yaml`, with a reason and
  an end date. That is not the full list: `make audit` also shows the smaller ones and those without a fix. They are about `transformers`, which
  only LLM Guard uses.

## Before other people can reach it

1. Choose a long password.
2. Put it behind HTTPS, and close port 9000. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#put-it-behind-https).
3. Leave `FLASK_DEBUG`, `GATEWAY_MODE_ENABLED` and `CORS_ORIGINS` at their defaults.
4. Use keys made for this demo, with a spending limit where the provider offers one.
