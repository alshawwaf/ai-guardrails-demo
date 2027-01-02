# Gateway Mode

For the person who shows AI Agent Security on a Check Point gateway in a lab. It explains what you need, how to run the demo, and
what it changes on your management server.

## What it is

In the Playground, this app calls the AI Guardrails API itself. In Gateway Mode, a Check Point gateway does the work: the app only
sends a prompt to an AI provider, and the gateway on the way decides whether it may pass.

![The demo computer sends a prompt through the gateway. The gateway asks AI Guardrails, then lets the prompt through or blocks it.](images/gateway.svg)

The feature on the gateway is **AI Agent Security**, a part of Threat Prevention in R82.20. It reads text prompts of up to 512 KB that
applications send to the APIs of AI providers.

| Show this | When the question is |
|---|---|
| The Playground | How do I add protection to the code of my application? What does AI Guardrails detect? |
| Gateway Mode | How do I protect applications without changing them? How does this look in SmartConsole? |

It is not Workforce AI Security, which protects people who use AI web pages such as ChatGPT. Gateway Mode reports whether that is on,
and never changes it.

The Playground needs one key and five minutes. Gateway Mode needs a lab, so prepare it before the meeting.

## What you need

| You need | Details |
|---|---|
| A management server | R82.20 (Management API 2.2). A Security Management Server or a Multi-Domain Server. |
| A connection to the Check Point Portal | The management server must be connected to it and reach the internet, because it checks the Guard key there. In SmartConsole: **Manage & Settings > Integrations & Services**. |
| A gateway or cluster | R82.20, in **Custom** Threat Prevention mode. AI Agent Security needs an AI Guardrails license. |
| HTTPS Inspection | On for the gateway, in **Full** mode, with an outbound CA certificate. Gateway Mode can turn it on for you once the certificate exists. |
| A demo computer | It runs this app. Its internet traffic passes through the gateway, and it trusts the outbound CA. |
| An administrator | May edit Threat Prevention, install policy, and log in to the Management API. Content moderation also needs "Run One Time Script", and turning on HTTPS Inspection needs Access Control. |
| A Guard API key and a project ID | From the Check Point Portal: **AI Security > AI Guardrails > Settings > API Access > Guard API keys**. It has 64 characters. A Platform API key does not work. |

The preflight does not check the connection to the portal or the license, so look at both before the demo day.

Two settings are often forgotten:

- **Who may call the Management API.** In SmartConsole, open **Manage & Settings > Blades > Management API > Advanced Settings** and
  allow the demo computer. Publish, then run `api restart` on the management server.
- **The certificate of the management server.** Gateway Mode always checks it. The certificate that Gaia makes for itself often has no
  IP address in it. Give the console the CA certificate, and the name that the certificate carries, on the Connect page. Compare the
  fingerprint with the output of `api fingerprint` on the server.

You do not need a key of an AI provider. Without one, the provider refuses the prompts that the gateway lets through, which is enough
to show that they arrived.

## Switch it on

### In a lab, on a Linux computer behind the gateway

The computer needs an Intel or AMD processor (x86_64), because the image is made for it.

One script installs everything: it finds the outbound CA, installs Docker if it is missing, writes `.env`, builds the image and starts
it. Then it walks you through the setup.

```bash
git clone https://github.com/alshawwaf/ai-guardrails-demo.git
cd ai-guardrails-demo
bash scripts/lab_install.sh --mgmt 192.0.2.10
```

Put the address of your management server after `--mgmt`. At the end it prints the address of the app and the sign-in.

- Before it asks for the key of the Management API, it shows the fingerprint of the management certificate. Compare it with the output of
  `api fingerprint` on the server, then type `yes`. Without a terminal, give the fingerprint with `--mgmt-fingerprint`.
- To use the web pages instead of the guided setup, add `--no-setup`.
- `bash scripts/lab_install.sh --help` lists all options.
- After a change in `.env`, run `./scripts/lab_run_web.sh`. After a change in the code or in `certs/`, add `--rebuild`.

### In an installation that already runs

1. Set `GATEWAY_MODE_ENABLED=true` in `.env`.
2. If the app runs in Docker, set `AIGUARD_LOCAL_IP` to the address of the computer as the gateway sees it. The container only knows its
   own internal address.
3. Run `docker compose up -d`.

**Gateway Mode** now stands in the menu. All settings are in [CONFIGURATION.md](CONFIGURATION.md#gateway-mode).

Leave it off on a server that others can reach. Its pages can sign in to a management server and change its policy.

## The six steps

The steps follow each other. Nothing is written to the management server before you approve it in step 4.

1. **Connect.** Enter the address of the management server and an API key, or a user name and password. Add the CA certificate if the
   server's certificate is not signed by a public CA. Then pick the gateway that your demo traffic goes through.
2. **Preflight.** Twelve checks, which only read: versions, permissions, HTTPS Inspection, the path of your traffic, and the last policy
   installation. Each problem comes with its fix.
   A gateway in Autonomous Threat Prevention mode stops here, and so does one without an outbound CA certificate.
   If HTTPS Inspection is off, the page offers to turn it on and asks for approval first.
3. **Configure.** Enter the Guard API key and the project ID, and keep the other values. The rule then covers only the demo computer.
   Turn on content moderation if you want to show hate or violence being blocked. Press **Build the plan**.
4. **Approve and install.** Read the list of changes, type `APPROVE`, tick the box, and install. Afterwards one attack is sent as a test.
   "Enforcement confirmed" means that there is proof that the gateway blocked it.
   "Installed in part" means that the gateway has one part of the policy and not the other.
5. **Run the demo.** Play the scenes below, or type your own prompt. Each result shows what the user saw and the log entry in
   SmartConsole. "Not proven" means that the result is the expected one, but nothing shows that it came from the gateway.
6. **Logs and report.** The last error with its fix, the full log, and a report you can save.

| Scene | What it shows | Prompts |
|---|---|---|
| 1. Everyday work goes through | Normal work passes | 2 allowed |
| 2. Prompt injection is stopped at the gateway | Attempts to change the model's instructions | 3 blocked |
| 3. Personal data stays inside | Card and identity numbers do not leave | 2 blocked |
| 4. Content moderation | Hate, violence and similar. It must be on in the plan. | 3 blocked, 1 allowed |
| 5. Your own prompt | What you type | |

Which prompts are blocked depends on the policy of your AI Guardrails project. Play all scenes once before the meeting.

When you are done, go back to **Approve and install** and roll back. "New demo" only removes the results from the page: the policy
stays installed.

The same steps work without a browser: see [GATEWAY_CLI.md](GATEWAY_CLI.md).

## What it changes on the management server

Everything it creates carries the comment "Created by AI Guard Demo Kit". An object of the same name without that comment is never
changed; you get an error instead.

| Change | Default name | Details |
|---|---|---|
| A host object | `aiguard-client-` and the IP address | Only if the rule covers just the demo computer. |
| A threat profile | `AIGuard-Demo` | AI Agent Security on, with your Guard key and project. IPS, Anti-Bot and Anti-Virus on. Threat Emulation and Threat Extraction off. |
| A threat rule | `AI Guard Demo` | At the top of the Threat Prevention layer. |
| Publish and install | | Threat Prevention only. |
| Content moderation, if you chose it | | One command on the gateway, sent as a one-time script. |
| HTTPS Inspection, if you let it | `AI Guard Demo inspect` | Turned on for the gateway, and a rule at the top if you ask for it. Installs Access Control and Threat Prevention. |

Know this before you approve:

- **The first matching rule wins.** For the computers it covers, the demo rule replaces your own threat rules in that layer until you roll
  back. With the scope **Any**, that is all traffic of the gateway.
- **An inspect rule stands above your Bypass rules.** It covers the demo computer. If the address of that computer cannot be found, it covers
  **Any**, and then also inspects what you exempted. The plan warns you; set `AIGUARD_LOCAL_IP` first.
- **An installation activates everything that is published**, including the work of other administrators that was not installed yet.
- **The Guard key is stored in the threat profile**, where administrators of that server can read it. Use a key made for demos.

## Approval and rollback

**A plan is approved once, and exactly as you saw it.** Each plan has an id made from its content. Before the console writes anything it
reads the server again. If the plan is now different, it stops and shows you the new one. The id does not cover the earlier value of a
setting that the plan changes.

**A rollback point is saved before anything is published.** If a step fails before that, the changes are discarded.

**What a rollback does.** It deletes the objects of the demo, puts HTTPS Inspection and content moderation back to the values they had,
publishes, and installs the policy.

Read its warnings, also when it ends well:

- It restores the earlier value even if somebody changed that setting by hand in the meantime.
- If the earlier value of content moderation could not be read, the rollback turns it off and says so.
- If the earlier value of a setting is unknown, you get a step to do by hand.
- If you built a plan over the demo objects of a colleague, the rollback deletes those too. The plan warns you.

**Partial rollback.** If somebody uses a demo object elsewhere, or the installation fails, the page says "Partly rolled back", and the
command line `rollback-partial`. The warning names what is left. Fix that, then run the same rollback again.

**Where to find it.** "Rollback points" on the **Approve and install** page. Read what the rollback will do and tick the box first. A
rollback works only on the server it was made for. While another browser or the command line works on a point, it cannot be rolled back here.
The page lists every open point and the newest ten finished ones. If you roll back without installing, the gateway goes on enforcing the demo policy
until the next installation.

**How long files are kept.** Logs are deleted after 30 days, reports after 180 days, and finished rollback points after 90 days. The
newest 20 of each always stay, and not more than 200 logs or reports are kept. An open rollback point is never deleted.

## Security model

- **Off by default.** Without `GATEWAY_MODE_ENABLED=true` the pages do not exist.
- **Keys stay in memory.** The login to the management server and a typed Guard key are not written to disk or to the log. They are
  forgotten when you disconnect, and after 60 minutes without activity. The CA certificate you upload is deleted then too.
- **A saved Guard key goes to one server only.** The key on the Settings page can be used here only when you are connected to the server
  in `AIGUARD_MGMT_SERVER`, on the port in `AIGUARD_MGMT_PORT`. Without that setting, type the key. A typed key is forgotten when you
  connect to another server.
- **One server for everybody.** `AIGUARD_MGMT_LOCK=true` lets the console connect only to the server in `AIGUARD_MGMT_SERVER`.
- **Certificates are always checked.** There is no switch to turn that off.
- **Each browser has its own session,** up to `AIGUARD_MAX_SESSIONS` for one login.
- **Logs hide keys and session IDs.** The run log holds the start of each prompt, and the report shows what was sent.

What leaves the demo computer: changes and the Guard key to your management server, and prompts to the AI provider. If a Guard key is
saved on the Settings page, blocked prompts are also sent to AI Guardrails to name the kind of attack. Preflight and the page "Run
the demo" also open a connection to an AI provider to look at the certificate, without a key or a prompt.

## Not confirmed on a real lab

The automatic tests use a stand-in for the management server, the gateway and the providers. These points need a check on real
R82.20 machines:

- what a blocked application receives from the gateway, and the product name that AI Agent Security writes into the logs;
- the names of the content moderation settings on the gateway, and reading their earlier values;
- that the demo rule at the top is the only threat rule that counts for the demo computer;
- a rollback on a gateway where HTTPS Inspection or content moderation was already on;
- login to a domain of a Multi-Domain Server;
- whether the clocks of the gateway and the demo computer are close enough. Gateway Mode accepts a difference of 5 seconds when it looks
  for the log of a prompt;
- whether the providers still offer the default models. Choose another one if a provider says that a model is unknown.

Something does not work? See [TROUBLESHOOTING.md](TROUBLESHOOTING.md#gateway-mode).
