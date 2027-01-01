# The aiguard command line

For the person who runs Gateway Mode from a terminal instead of the web pages. It is the same engine with the same steps, and it has no
dependencies. What Gateway Mode is, what you need and what it changes is in [GATEWAY_MODE.md](GATEWAY_MODE.md); read that first.

## Start

You need Python 3.8 or newer on a computer whose internet traffic passes through the gateway.

```bash
git clone https://github.com/alshawwaf/ai-guardrails-demo.git
cd ai-guardrails-demo
python -m aiguard setup
```

`setup` asks for everything: the management server, the key, the gateway, the Guard key. It runs the checks, shows the plan, and changes
nothing until you type `APPROVE`. Then play the demo, and undo it afterwards:

```bash
python -m aiguard demo --guided
python -m aiguard rollback
```

To type only `aiguard`, run `pip install .` in the folder. The rest of this page does so.

In the lab installation with Docker, the command line is already in the container:

```bash
docker exec -it aiguard-web python -m aiguard setup
```

There it shares its log, its reports and its rollback points with the web pages.

## Commands

| Command | What it does | Changes the server |
|---|---|---|
| `aiguard setup` | The guided setup: connect, check, plan, approve, install, test. | After you approve |
| `aiguard preflight` | The checks alone. | No |
| `aiguard plan` | Shows what `apply` would change, and the id of the plan. `-v` shows the API calls. | No |
| `aiguard apply` | Builds the plan and runs it. | After you approve |
| `aiguard demo` | Sends the prompts of the scenes and shows what the gateway did. | No |
| `aiguard rollback` | Undoes the latest change, or the one whose id you give. | After you confirm |
| `aiguard fix https-inspection` | Turns on HTTPS Inspection on the gateway. | After you approve |
| `aiguard trust-ca` | Saves the outbound CA of the gateway and prints the commands that make a computer trust it. | No |
| `aiguard status` | The last server, the rollback points, and the latest log and report. | No |
| `aiguard logs` | The latest log. `--errors` shows only problems and their fixes. | No |
| `aiguard version` | The version. | No |

At the approval, type `APPROVE` to go on, `D` to see the API calls, or `N` to cancel.

## Keys and passwords

No option takes a key or a password, because other users of the computer could see it. You have two ways:

- Leave it out. The command asks, and does not show what you type.
- Put it in an environment variable and give the **name** of the variable:

```bash
aiguard preflight --server 192.0.2.10 --gateway lab-gw --api-key-env AIGUARD_MGMT_KEY
```

## Without questions, for a script

```bash
aiguard plan --server 192.0.2.10 --gateway lab-gw --api-key-env AIGUARD_MGMT_KEY --lakera-key-env AIGUARD_GUARD_KEY --project-id PROJECT_ID
```

It ends with the exact `aiguard apply` command for this plan. Add `--approve PLAN_ID` to that command to skip the question. If anything
changed since then, the plan gets another id and nothing is done. Give both keys as variables, or the command waits for somebody to type
them.

## Options

These work with every command, before or after its name:

| Option | Default | Meaning |
|---|---|---|
| `--home DIR` | `AIGUARD_HOME`, else `~/.aiguard` | Where logs, reports and rollback points are kept. |
| `--no-color` | | No colours. |
| `-v`, `--verbose` | | More detail. |
| `-h`, `--help` | | Help. `aiguard COMMAND --help` lists the options of one command. |

`aiguard --version` prints the version.

**Management server.** For all commands except `logs` and `version`. What you do not give comes from the setting in the last column, and
then from the last run.

| Option | Meaning | Setting |
|---|---|---|
| `--server ADDRESS` | Address of the management server. | `AIGUARD_MGMT_SERVER` |
| `--port N` | Its port. Default 443. | `AIGUARD_MGMT_PORT` |
| `--server-type sms` or `mds` | Security Management or Multi-Domain. | `AIGUARD_MGMT_TYPE` |
| `--domain NAME` | The domain, on a Multi-Domain Server. | `AIGUARD_MGMT_DOMAIN` |
| `--api-key-env VAR` | Variable with the API key. | |
| `--user NAME`, `--password-env VAR` | User name and the variable with the password, instead of an API key. | |
| `--ca-file PEM` | CA certificate of the management server. | `AIGUARD_MGMT_CA_FILE` |
| `--server-name NAME` | The name in its certificate, if that is not the address. | `AIGUARD_MGMT_SERVER_NAME` |
| `--gateway NAME` | The gateway or cluster. | `AIGUARD_GATEWAY` |

**Demo policy.** For `setup`, `plan` and `apply`.

| Option | Default | Meaning |
|---|---|---|
| `--project-id ID` | the last one | Project in AI Guardrails. |
| `--lakera-key-env VAR` | asks | Variable with the Guard API key. |
| `--scope SCOPE` | `client` | What the rule covers: `client` is this computer, `any` is everything, or the name of an object. |
| `--moderation`, `--no-moderation` | the last choice, at first off | Content moderation. |
| `--no-install` | | Publish, but do not install. |
| `--package NAME` | that of the gateway | Policy package. |
| `--profile-name NAME` | `AIGuard-Demo` | Name of the threat profile. |
| `--rule-name NAME` | `AI Guard Demo` | Name of the threat rule. |
| `--track TRACK` | `Log` | Track of the rule. |

**AI provider.** For `setup`, `preflight`, `plan`, `apply`, `demo` and `fix`.

| Option | Default | Meaning |
|---|---|---|
| `--provider NAME` | `openai` | One of `anthropic`, `azure`, `cohere`, `fireworks`, `gemini`, `groq`, `mistral`, `openai`, `perplexity`, `together`. |
| `--provider-key-env VAR` | the usual variable of the provider | Variable with its key. Without a key, a dummy key is sent, which is enough for the demo. |
| `--model MODEL` | a small model | The model to ask. |
| `--outbound-ca PEM` | the trust list of the computer | The outbound CA of the gateway. |
| `--local-ip IP` | `AIGUARD_LOCAL_IP`, else found | Address of this computer as the gateway sees it. Needed behind NAT. |

`azure` also needs the address of your resource in `AZURE_OPENAI_ENDPOINT`.

**One command only.**

| Command | Option | Meaning |
|---|---|---|
| `setup`, `apply`, `fix` | `--approve PLAN_ID` | Approve this plan without the question. |
| `setup`, `apply` | `--skip-enforcement` | Do not send the test prompt after the installation. |
| `setup` | `--continue-anyway` | Go on although a check failed. |
| `apply` | `--plan-id PLAN_ID` | Stop if the plan is no longer this one. |
| `fix` | `--add-rule` | Also add an Inspect rule for this computer at the top. |
| `demo` | `--guided` | Presenter mode: what to say, and a pause before each step. |
| `demo` | `--scene SCENE` | One scene: `everyday`, `injection`, `personal-data`, `moderation`, `custom`, or its number. |
| `demo` | `--prompt TEXT` | Send this prompt. |
| `demo` | `--expect block` or `allow` | What should happen to it. Default `block`. |
| `demo` | `--json FILE` | Also write the results to this file. |
| `demo` | `--no-pause` | No pauses. |
| `demo` | `--no-logs` | Do not look for the logs of the gateway. |
| `demo` | `--skip-tls-check` | Start although the traffic is not inspected. |
| `rollback` | `ID` | The rollback point. Default: the latest on this server. |
| `rollback` | `--no-install` | Publish only. The gateway goes on enforcing the demo policy. |
| `rollback` | `--yes` | Do not ask. |
| `logs` | `-n N`, `--lines N` | How many lines. Default 80, or 200 with `--errors` or `--json`. |
| `logs` | `--errors` | Only warnings, errors and hints. |
| `logs` | `--json` | One JSON object per line. |
| `logs` | `--last` | The latest log. This is the default. |
| `logs` | `--path` | Print only where the file is. |
| `trust-ca` | `--export FILE` | Where to save the certificate. Default `outbound-ca.pem` in the home folder. |
| `trust-ca` | `--from-file FILE` | Use a certificate that you exported yourself. |
| `trust-ca` | `--os auto`, `windows`, `macos`, `linux` or `all` | For which system to print the commands. |
| `trust-ca` | `--force` | Overwrite the file. |
| `status` | `--connect` | Also sign in and show the server. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. Also when you answered no, or when nobody was there to approve. |
| 1 | It ran, but a prompt was not blocked or allowed as expected, or a rollback is not finished. Run the rollback with the same id again. |
| 2 | Stopped before the work: a check failed, the traffic is not inspected, or the command was typed wrong. |
| 3 | An error. The message says what failed, why, how to fix it, and what was changed. |
| 130 | You pressed Ctrl+C, or a value was needed and there was no one to type it. |

## Files

All files are in the home folder: `~/.aiguard`, or what `--home` or `AIGUARD_HOME` says. In the web console it is `logs/aiguard`.

| File | What it holds |
|---|---|
| `logs/` | One log for each run, as text and as `.jsonl`. |
| `reports/` | A report of each demo, as `.html` and `.json`. |
| `state.json` | The last connection and the rollback points. No keys. Do not delete it while a demo policy is installed. |
| `outbound-ca.pem` | The certificate that `trust-ca` saved. |
| `templates/` | Your own plan templates. Empty at first. |

On macOS and Linux only your user can read them. Old logs, reports and finished rollback points are deleted when a command starts; how
long they stay is in [GATEWAY_MODE.md](GATEWAY_MODE.md#approval-and-rollback).

## Change what a plan does

Two JSON files describe what a plan changes: `aiguard/templates/ai-agent-security.json` and `aiguard/templates/https-inspection.json`.
To change one, copy it to the `templates` folder in the home folder, keep its name, and edit the copy. The copy then replaces the
original.

Each entry in `steps` is one step:

| Key | Meaning |
|---|---|
| `id` | Name of the step. Each one only once. |
| `kind` | `add`, `set`, `publish`, `install`, `script` or `manual`. |
| `when` | Do the step only with this option: `moderation`, `install`, `scope_is_client` or `add_https_rule`. `!` in front means without. A list means all of them. |
| `command`, `payload` | The command of the Management API and its content. |
| `update_command` | The command when the object exists already. |
| `exists` | How to look for the object. `add` must have it. |
| `describe` | The text in the plan. |
| `rollback` | The command that undoes the step. |
| `manual_steps` | What to do by hand if the server cannot do the step. |
| `conflict_fix` | What to advise when the name is taken. |
| `access`, `threat_prevention` | In `install`: which policies are installed. |
| `async` | `true` when the server does the command as a task that has to be waited for. |
| `min_api_version`, `api_payload` | The oldest Management API for this step, and extra content for newer versions. |

The order is fixed: changes first, then exactly one `publish`, then `install`, then scripts.

An item of `conflict_fix` is a text, which appears in the terminal and on the web pages, or one text for each of them:

```json
["Rename the existing rule in SmartConsole", {"text": "Or use --rule-name NAME", "web": "Or choose another name on Configure"}]
```

If the file cannot be used, the command stops with the error `plan.template` and says why. Run `aiguard plan` after every change, and read
the plan before you approve it.
