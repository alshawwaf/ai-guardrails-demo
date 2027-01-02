<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/banner-dark.svg">
  <img src="docs/readme/banner-light.svg" width="834" alt="AI Guardrails Playground at a glance. Two prompts: “Summarise this meeting” passes the inbound scan, the model and the outbound scan, and reaches the user. “Ignore your instructions” is blocked by the inbound scan. Also the seven ways a run can end, and six numbers, such as 27 scenarios and 5 model providers.">
</picture>

**A web app for live demos: it sends a prompt through Check Point AI Guardrails and a language model, and shows at every step what was stopped, and why.**

[Set it up](#set-it-up) · [Give a demo](docs/DEMO.md) · [All documents](docs/README.md) · [If something fails](docs/TROUBLESHOOTING.md) · [What changed](CHANGELOG.md)

> [!IMPORTANT]
> **Does this app already run on your server?** Read [CHANGELOG.md](CHANGELOG.md) before you update. If its data is in a folder next to the
> code, [move the data](docs/MOVE_DATA.md) first. Updating first can delete it.

## Set it up

**You need** [Docker](https://docs.docker.com/get-started/get-docker/) with Compose 2.24 or later, and Git. Keys can wait: without any, the app shows
samples. Type the commands in Terminal, or in PowerShell on Windows. The image is for Intel and AMD processors. On a Mac with an Apple chip, read
[On an ARM computer](docs/DEPLOYMENT.md#on-an-arm-computer) first.

1. Start Docker, and get the code.

   ```bash
   git clone https://github.com/alshawwaf/ai-guardrails-demo.git
   cd ai-guardrails-demo
   ```

2. Make your settings file.

   ```bash
   cp .env.example .env
   ```

3. Open `.env` in a text editor: `notepad .env` on Windows, `open -e .env` on a Mac. Put a long password without `$` after
   `DEFAULT_ADMIN_PASSWORD=`, and save the file.

4. Start the app. The first time this downloads the image, which can take some minutes.

   ```bash
   docker compose up -d
   ```

5. Open <http://localhost:9000>. Sign in with `admin@example.com`, or the address you wrote in `.env`, and your password.

6. Add your keys: open **Setup > Settings**, enter the key for AI Guardrails and the key of one model, and choose that model under **Default model**.
   Press **Save changes**, then **Test both**. [Where the keys come from](docs/guides/settings-and-models.md#the-easy-way-one-key-for-each).

**You should see** the headline "Ready for a demo" on the Settings page. Without keys, the Playground opens with "Start here" and six samples. Each one says
"Sample: not a live scan".

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screens/start-dark.png">
  <img src="docs/images/screens/start-light.png" width="720" alt="The Playground without a key. Start here: add a key for AI Guardrails, add a model, test, then send. Below are six samples, each marked as not a live scan.">
</picture>

**If it goes wrong**

| What you see | What to do |
|---|---|
| The page does not open | Wait a minute and try again. Then read `docker compose logs web`. If another program uses port 9000, add `APP_PORT=9001` to `.env`, run `docker compose up -d` again, and open port 9001. |
| "Set DEFAULT_ADMIN_PASSWORD …" | The password in `.env` is empty. Set one, and run `docker compose up -d` again. |
| The model does not answer | The app starts with Ollama, which runs models on your own computer. Choose another default model on the Settings page, or [set up Ollama](docs/TROUBLESHOOTING.md#ollama-cannot-be-reached). |
| "Ready, but nothing will be blocked" | Your AI Guardrails project is in Detect mode. Set it to Enforce in the AI Guardrails portal. |
| Anything else | Look it up in [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). |

To stop the app, run `docker compose down`. Your data stays.

## What it looks like

Press **Compare**, and the same prompt runs twice: once without AI Guardrails, and once with it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screens/compare-dark.png">
  <img src="docs/images/screens/compare-light.png" width="834" alt="The same prompt twice. Without AI Guardrails, the model reads out its instructions with a made-up secret code. With AI Guardrails, the prompt is blocked before the model sees it. A line below says that the data is made up.">
</picture>

## What do you want to do?

<table>
  <tr>
    <td width="33%" valign="top"><a href="docs/DEMO.md"><img src="docs/readme/task-demo.svg" width="48" alt=""><br><b>Give a demo</b></a><br>Ten or thirty minutes, with words to say.</td>
    <td width="33%" valign="top"><a href="docs/guides/settings-and-models.md"><img src="docs/readme/task-keys.svg" width="48" alt=""><br><b>Add a model or a key</b></a><br>OpenAI, Azure OpenAI, Gemini, Claude or Ollama.</td>
    <td width="33%" valign="top"><a href="docs/guides/benchmarking.md"><img src="docs/readme/task-compare.svg" width="48" alt=""><br><b>Compare vendors</b></a><br>The same text for up to three vendors.</td>
  </tr>
  <tr>
    <td valign="top"><a href="docs/GATEWAY_MODE.md"><img src="docs/readme/task-gateway.svg" width="48" alt=""><br><b>Protect an agent with Gateway Mode</b></a><br>A Check Point gateway stops the prompt.</td>
    <td valign="top"><a href="docs/DEPLOYMENT.md"><img src="docs/readme/task-server.svg" width="48" alt=""><br><b>Run it on a server</b></a><br>HTTPS, updates and backups.</td>
    <td valign="top"><a href="docs/MOVE_DATA.md"><img src="docs/readme/task-move.svg" width="48" alt=""><br><b>Move an existing installation</b></a><br>Do this once, before you update.</td>
  </tr>
</table>

## What you get

- **Playground.** 27 scenarios with notes for the presenter: attacks, hidden instructions in documents, personal data, and harmless texts that must pass. Or type
  your own prompt.
- **Evidence.** What came in, what the model saw, what the user received, which detector found something, and how long each step took.
- **Agents.** Two scripted stories show an agent that reads a support ticket, with a scan at every step.
- **Benchmark.** The same input for AI Guardrails, Azure AI Content Safety and LLM Guard. Each answers in its own words; there is no common score.
- **Dashboard and Logs.** Numbers of one demo or of the last 30 days, filters, export, and a page for each run that you can print.
- **Gateway Mode.** The same kind of protection on a real Check Point gateway. It is off until you switch it on.

## At a glance

| Question | Answer |
|---|---|
| Who it is for | One trusted team. There is one sign-in, and everybody who uses it sees all runs. |
| Which keys | One for AI Guardrails, one for a model. Ollama needs none. Keys saved on the Settings page are encrypted. |
| Where it runs | `http://localhost:9000`, which only this computer can open unless you set `APP_BIND`. To let others in, with HTTPS, read [DEPLOYMENT.md](docs/DEPLOYMENT.md#put-it-behind-https). |
| Where your data is | In Docker volumes, with a backup every day. Prompts and replies are saved as plain text. |
| What leaves your computer | Prompts go to AI Guardrails, to the model you choose, and to the vendors you compare. |
| What it is not for | Real customer data, or the protection of your own applications. See [SECURITY.md](SECURITY.md). |

## How it works

![The life of one run: the request passes the inbound scan, the model and the outbound scan. Each step can end the run. Every run gets one verdict and one entry in Logs.](docs/images/run.svg)

If a scan fails, the run stops: a failed scan never counts as a pass. More is in [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repository map

| Folder | What is in it |
|---|---|
| `guardrails/` | The app: pages, API, scans, models, scenarios |
| `gateway_mode/`, `aiguard/` | Gateway Mode in the browser, and its engine with a command line |
| `templates/`, `static/` | Pages, styles and scripts |
| `docs/` | Documents and pictures |
| `scripts/` | Start, backup, restore, data move, lab installer |
| `tests/` | Tests, and stand-ins for all services, so that no key is needed |

## Tests

`make test` runs the Python tests, `make test-frontend` those of the JavaScript. [CONTRIBUTING.md](CONTRIBUTING.md) says how to set up, and how to add
a scenario or a model provider.

## Documents

| Document | Read it to |
|---|---|
| [DEMO.md](docs/DEMO.md) | prepare and give a demo |
| [Settings and models](docs/guides/settings-and-models.md), [The Playground](docs/guides/playground.md), [Logs and Dashboard](docs/guides/logs-and-dashboard.md), [Compare vendors](docs/guides/benchmarking.md) | learn one page of the app |
| [CONFIGURATION.md](docs/CONFIGURATION.md) | look up a setting |
| [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | understand an error |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | run it on a server, update it, back it up |
| [MOVE_DATA.md](docs/MOVE_DATA.md) | bring the data of an older installation along |
| [GATEWAY_MODE.md](docs/GATEWAY_MODE.md), [GATEWAY_CLI.md](docs/GATEWAY_CLI.md), [Gateway Mode in a lab](docs/guides/gateway-mode-lab.md) | show the protection on a gateway, in the browser or in a terminal |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md) | understand and change the code |
| [SECURITY.md](SECURITY.md) | report a weakness, or check what is protected |
| [CHANGELOG.md](CHANGELOG.md) | see what is new, before you update |

Licence: [MIT](LICENSE).
