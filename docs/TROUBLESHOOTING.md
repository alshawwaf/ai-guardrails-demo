# Troubleshooting

For anyone who sees an error. Look for what you see in the left column. The first part is about the app, the second about
[Gateway Mode](#gateway-mode).

Two things solve many problems:

- **The app says what it knows.** The top of the Settings page shows what is missing, and **Test both** tries the AI Guardrails key and the
  model.
- **The log has the details.** With Docker: `docker compose logs web`. Gateway Mode keeps its own log: see "Logs and report" in the
  console, or run `aiguard logs --errors`.

## Start and sign-in

| What you see | Why | What to do |
|---|---|---|
| "Set DEFAULT_ADMIN_PASSWORD (or DEFAULT_ADMIN_PASSWORD_HASH) in .env before signing in." | There is no password, or it is still the example. | Set one in `.env`, then run `docker compose up -d`. |
| "Invalid email or password." | They do not match `DEFAULT_ADMIN_EMAIL` and the password in `.env`. | Check both. The change only counts after `docker compose up -d`. |
| "Too many sign-in attempts." | Ten wrong passwords in a minute. | Wait a minute. If it also hits people who typed nothing wrong, read about `TRUSTED_PROXY_HOPS` in [CONFIGURATION.md](CONFIGURATION.md). |
| The sign-in page comes back without a message | `SESSION_COOKIE_SECURE` is `true`, but the page was opened with `http://`. | Open it with `https://`, or set `SESSION_COOKIE_SECURE` to `false`. |
| You have to sign in again | The sign-in ended after 8 hours without use or after 3 days, or the admin settings changed. | Sign in. The times are `SESSION_IDLE_MINUTES` and `SESSION_MAX_HOURS`. |
| A change in `.env` does nothing | `docker compose restart` does not read `.env`. Or the value was also saved on the Settings page, which wins. | Run `docker compose up -d`, or change it on the Settings page. |
| "no matching manifest for linux/arm64" or "exec format error" when Docker starts the app | The image is for Intel and AMD processors, and this computer has an ARM processor. | See [On an ARM computer](DEPLOYMENT.md#on-an-arm-computer). |
| The browser cannot open the page | The app is still starting, or another program uses the port. | Read `docker compose logs web`. Change `APP_PORT` if the port is taken. |

## Blocked: cross-origin request refused

You open the app through a proxy or a tunnel, and every button answers "Cross-origin request refused".

The app accepts changes only from its own pages. Behind a proxy, it may not know the address that you opened. The message names it: "This
page was opened at X, but the request reached the app as Y".

1. Set `APP_ORIGIN` in `.env` to that address X, for example `APP_ORIGIN=https://demo.example.com`.
2. Run `docker compose up -d`.
3. Reload the page.

If the message names an address you do not know, change nothing: another site tried to use your app.

## A scan failed

A failed scan stops the run. The prompt does not go to the model, and a reply is not shown.

| What you see | Why | What to do |
|---|---|---|
| "AI Guardrails API key not configured. Please go to Settings." | No key. | Enter the Guard API key on the Settings page. |
| "AI Guardrails returned HTTP 401" or 403 | The key is wrong or was revoked. | Copy it again. It must be a Guard API key, not a Platform API key. |
| "AI Guardrails returned HTTP 400", 404 or 422 | Most often the project ID. | Compare it with the one in the AI Guardrails portal. |
| "AI Guardrails returned HTTP 429" | Too many requests for your plan. | Wait a minute. |
| "AI Guardrails could not be reached" | No way to the internet, or a firewall or a proxy is in between. The text in brackets says more. | Allow HTTPS to `api.lakera.ai`, or to the address in `LAKERA_API_URL` if you set one. |
| "an API key is only sent to an https:// address" | An address on the Settings page or in `.env` starts with `http://`. | Use `https://`. |
| "returned a non-JSON response", or an answer without a usable "flagged" field | Something else answered. | Check the API address. Leave it empty for the normal one. |
| An attack is reported but not stopped | The project is in Detect mode. | Set it to Enforce in the AI Guardrails portal. |

## The model did not answer

The run shows a message. Its code, in the API and in the details, is one of these:

| Code | Why | What to do |
|---|---|---|
| `not_configured` | The provider has no key, or its address is missing or not allowed. | Complete it on the Settings page, or choose another provider. |
| `unauthorized` | The provider refused the key (HTTP 401 or 403). | Copy the key again. Check that it may use this model. |
| `rate_limited` | Too many requests, or no credit left (HTTP 429). | Wait, or check the account at the provider. |
| `busy` | Ollama is answering other prompts. | Wait a moment. |
| `refused` | The model or the provider's own content filter refused. | This is not AI Guardrails. For a demo without protection, use another model. |
| `timed_out` | No answer in time. | Try again, or raise `LLM_TIMEOUT`. For Ollama it is `OLLAMA_TIMEOUT`. |
| `empty_reply` | The model returned nothing. | Try again, or choose another model. |
| `call_failed` | Everything else. The message names the reason. | Often the name of the model is wrong, or the server cannot be reached. |

If the list of OpenAI models is empty: a custom `OPENAI_API_URL` must be the full address and end with `/chat/completions`.

## Ollama cannot be reached

1. Is Ollama running? Open `http://localhost:11434` on the computer where it is installed. It answers "Ollama is running".
2. Is the model installed? `ollama list` shows all. `ollama pull NAME` adds one.
3. Does the app look in the right place? In Docker, `localhost` means the container. Leave `OLLAMA_API_URL` empty, or set it to
   `http://host.docker.internal:11434`.
4. On Linux, Ollama at first answers only its own computer. Set `OLLAMA_HOST` for the Ollama service so that the Docker network
   can reach it too. Do not open it to the internet: it has no password.

The first answer after a start is slow, because the model is loaded. A large model on a computer without a graphics card can run
into `OLLAMA_TIMEOUT`.

## LLM Guard

LLM Guard is only for the comparison on the Benchmark page. Everything else works without it.

| What you see | Why | What to do |
|---|---|---|
| "LLM Guard is not installed on this server" | The app runs without Docker. | Use the Docker image, which includes it. `make install-ml` works only on Linux x86_64 with Python 3.12. |
| "The LLM Guard models are not downloaded yet" | A scan never downloads a model. | Open **Manage models** on the Benchmark page and press **Download**. The three models are about 1.5 GB. |
| The download failed | The server cannot reach `huggingface.co`, or the disk is full. | Fix that and press it again. |
| "No LLM Guard scanner is switched on" | | Switch one on in **Manage models**. |
| "LLM Guard is busy with another scan" | It does one scan at a time. | Wait a moment. |
| The first scan takes minutes | The models are loaded into memory. | Scan once before the meeting. |
| The models are gone after a change | `HF_HOME` points to another folder. | Set it back, or download them again. |

## Redis cannot be reached

The app goes on without it and counts its limits in memory. The log says "Rate limit storage unreachable - falling back to in-memory
storage". You do not need Redis: remove `RATE_LIMIT_STORAGE` from `.env` and run `docker compose up -d`.

Problems with an installation on a server are in [DEPLOYMENT.md](DEPLOYMENT.md#if-it-does-not-work).

## Gateway Mode

Every error shows five things: what failed, what the server said, why, how to fix it, and what was changed. Follow the fix on the
screen first: it has the exact names. The tables below are for looking up a code. You find the code in the log.

### The demo shows something unexpected

| What you see | Most likely | What to do |
|---|---|---|
| Every attack is allowed, and the gateway "did not decrypt it" | The gateway does not decrypt the traffic. | Turn on HTTPS Inspection in Full mode. Look for a Bypass rule. Check that the traffic passes through this gateway. |
| Attacks are allowed, although the traffic is inspected | The policy is not on the gateway, or the rule does not cover this computer. | Run the preflight. Read "Last policy installation". Behind NAT or in Docker, set `AIGUARD_LOCAL_IP`. |
| The same, and the gateway is in Autonomous mode | Threat profiles of your own do not work there. | Set it to Custom Threat Prevention in SmartConsole, and install. |
| The log says Detect | The profile or the project only reports. | Set the project to Enforce. |
| Only the moderation scene is allowed | Content moderation is off. | Build the plan again with content moderation. |
| Harmless prompts are blocked | The project is strict, or something else closed the connection. | Look for the log in SmartConsole. Without one, it was probably not the gateway. |
| "Enforcement not confirmed", or a result that is "Not proven" | The prompt was stopped, but nothing proves that the gateway did it. | Read the reasons below the message. Compare the clocks of the gateway and the computer. |
| No log is found | It can take a while. The clocks may differ by more than 5 seconds. | Look again after a minute. |
| The provider answers 401 | You have no key for it, so a placeholder key was sent. | This is normal. It shows that the prompt went through. |

### No connection to the management server

| Code | Cause | Fix |
|---|---|---|
| `connect.no_server`, `connect.bad_server`, `connect.bad_port`, `connect.bad_server_name` | The address, the port or the certificate name is missing or mistyped. | Use an IP address or a name, such as `192.0.2.10` or `192.0.2.10:4434`. |
| `connect.dns` | The name is not known here. | Check the spelling, or use the IP address and give the name in the certificate. |
| `connect.refused` | Nothing answers on that port. | The Management API uses the port of the Gaia portal. Run `api status` on the server, and `api start` if it is stopped. |
| `connect.timeout`, `connect.unreachable`, `connect.reset`, `connect.error` | A firewall, a missing route or VPN, or a busy server. | Check that this computer can reach the server on that port. |
| `mgmt.http_404`, `mgmt.http_error`, `mgmt.bad_reply` | Something else answers there. | Check the address and the port. `api status` shows the right one. |
| `mgmt.forbidden_ip` | This computer may not call the Management API. | SmartConsole: **Manage & Settings > Blades > Management API > Advanced Settings**. Publish, then run `api restart` on the server. |

### Certificates

| Code | Cause | Fix |
|---|---|---|
| `tls.untrusted` | The signer of the certificate is not known here. | For the management server: give its CA certificate. For an AI provider: trust the outbound CA of the gateway, see `aiguard trust-ca`. |
| `tls.hostname_mismatch` | The certificate carries another name. | Connect with that name, or enter it in "Name in the certificate" (`--server-name`). |
| `tls.expired` | The certificate is out of date, or the clock of one computer is wrong. | Check the clocks, then renew the certificate. |
| `tls.strict`, `tls.revoked` | The certificate is not built correctly, or it was withdrawn. | Use a new certificate. |
| `tls.not_tls`, `tls.protocol`, `tls.handshake`, `tls.error` | The port does not speak HTTPS, or only an old version of it. | Check the port. Look in SmartConsole for a drop. |
| `tls.ca_file_missing`, `tls.ca_file_invalid` | The CA file is not there, or is not PEM text. | Export it again as PEM. It starts with `-----BEGIN CERTIFICATE-----`. |

### Login and permissions

| Code | Cause | Fix |
|---|---|---|
| `mgmt.no_credentials`, `mgmt.login_failed` | No key or password, or a wrong one. On a Multi-Domain Server, a wrong domain gives the same error. | Check them, the domain, and that the profile of the administrator allows the Management API login. |
| `mgmt.rate_limited` | More than three logins in a minute. | Wait a minute. Do not use the same administrator in several windows. |
| `mgmt.permission_denied`, `plan.read_only` | The administrator may not do this, or the login is read-only. | Change the permission profile, publish, and connect again. Connect to the active server, not to a standby. |
| `mgmt.not_mds`, `mgmt.domain_not_found` | A domain was given for a normal server, or the domain does not exist. | Leave the domain empty, or use its name as SmartConsole shows it. |
| `mgmt.session_expired`, `mgmt.not_logged_in`, `engine.not_connected`, `web.not_connected` | The login ended. | Connect again. |

### Guard key and project

| Code | Cause | Fix |
|---|---|---|
| `lakera.no_key`, `lakera.bad_key_format`, `lakera.bad_key`, `lakera.rejected_format`, `lakera.rejected` | The Guard key is missing, damaged, revoked, or of another kind. Or the management server could not ask the Check Point Portal: "Server said" shows it. | Copy a Guard API key from **AI Security > AI Guardrails > Settings > API Access**. It has 64 characters, 0 to 9 and a to f. If the connection is the problem, look at **Manage & Settings > Integrations & Services** in SmartConsole, and at the proxy and DNS of the server. |
| `lakera.no_project`, `lakera.bad_project`, `lakera.project_not_found` | The project ID is missing or belongs to another organisation. | Copy it from the Projects page. |
| `lakera.policy_error` | The project has no working policy. | Assign one in the portal. |
| `lakera.rate_limited`, `lakera.service` | Too many requests, or a problem at AI Guardrails. | Wait and try again. |
| `lakera.connect`, `lakera.timeout`, `lakera.tls`, `lakera.unexpected`, `lakera.request`, `lakera.bad_url`, `lakera.error` | AI Guardrails cannot be reached from here, or something else answered. | Check the way to `api.lakera.ai`. The gateway itself may be blocking it. |
| `lakera.empty_text`, `lakera.text_too_long` | The text is empty or over 512 KB. | Change the text. |
| `web.saved_key_refused` | The key on the Settings page may only go to the server in `AIGUARD_MGMT_SERVER`. | Type the key, or set that server in `.env`. |

### The plan cannot be built

| Code | Cause | Fix |
|---|---|---|
| `plan.ai_unsupported`, `plan.api_version`, `plan.gateway_version`, `mgmt.api_version`, `mgmt.command_not_found` | The server or the gateway is too old. | AI Agent Security needs R82.20 on both. |
| `plan.no_gateway`, `plan.gateway_not_found`, `engine.no_gateway`, `engine.gateway_not_found`, `web.no_gateway` | No gateway is chosen, or this domain has none with that name. | Pick one on the Connect page, or use `--gateway`. |
| `plan.package_unknown`, `plan.package_not_found` | The policy package cannot be told from the gateway, or is mistyped. | Name it: "Policy package" or `--package`. |
| `plan.no_threat_layer`, `plan.no_https_layer` | The package has no such policy. | In SmartConsole, edit the package and select Threat Prevention or HTTPS Inspection. Publish. |
| `plan.no_outbound_ca` | The gateway has no outbound CA. | In SmartConsole, open the gateway, then **HTTPS Inspection > Step 1**. Create one and publish. |
| `plan.name_conflict` | An object of that name exists and is not from this kit. | Choose another name, or rename the object. |
| `plan.scope_not_found`, `plan.object_not_found`, `mgmt.not_found` | An object is not there, or is not published. | Check the name. Upper and lower case count. |
| `plan.bad_option`, `plan.missing_value`, `plan.missing_secret` | An option is missing or not possible. | The message names it. |
| `plan.template` | Your own plan template has a mistake. | Correct it, or delete it from the `templates` folder: see [GATEWAY_CLI.md](GATEWAY_CLI.md#change-what-a-plan-does). |

### Approval and installation

| Code | Cause | Fix |
|---|---|---|
| `plan.approval`, `web.plan_mismatch` | Something changed after you read the plan. | Read the new plan, then approve it. |
| `web.no_plan`, `engine.no_plan` | There is no plan for this server. | Build it. |
| `web.not_approved`, `web.not_acknowledged` | `APPROVE` was not typed in capitals, or the box is not ticked. | Do both. |
| `plan.already_applied`, `web.plan_applied` | A plan works once. | Build a new one. |
| `mgmt.object_locked` | Another administrator, or your own SmartConsole, has unpublished changes. | Publish or discard them: **Manage & Settings > Sessions > View Sessions**. |
| `mgmt.validation`, `mgmt.invalid_parameter` | The server refused a value. | Read "Server said". |
| `mgmt.task_failed` | The installation failed. Often the reason is a rule that was there before. | Read the details in SmartConsole. The gateway keeps the older policy for the part that failed. |
| `mgmt.task_timeout` | It takes longer than expected. | Look at the tasks in SmartConsole before you try again. |
| `mgmt.server_error`, `mgmt.error` | The server had a problem. | Try again. Then read its log, `$FWDIR/log/api.elg`. |
| `plan.script_permission`, `plan.script_failed` | Content moderation could not be switched. The rest is installed. | Allow "Run One Time Script", or type the commands shown into the gateway. |
| `plan.state` | The rollback point could not be saved, so nothing was published. | Make the home folder writable, or free some disk space. |
| `plan.stopped`, `plan.failed`, `plan.error` | It was interrupted or failed. "State" says what was done. | Look at the rollback points, then build the plan again. |

### Rollback

| Code | Cause | Fix |
|---|---|---|
| `plan.rollback_not_found` | The point was made with another home folder or is not there. | `aiguard status` lists them. Otherwise delete the objects by hand: their comment says "Created by AI Guard Demo Kit". |
| `plan.rollback_wrong_server` | It belongs to another server or domain. | Connect to that one. |
| `plan.rollback_in_use` | Another apply or rollback still works on this point. The message says who started it. | Wait until it has ended, then roll back again. |
| `plan.publish_running` | The server has not finished publishing the changes of this point. | Wait a minute, then roll back again. |
| `plan.publish_unknown` | The connection ended during the publish, and the changes are not on the server yet. | Check the sessions in SmartConsole. Wait a few minutes, then roll back again. |

If a rollback ends as "Partly rolled back" (`rollback-partial` on the command line), remove what the warning names and run the same one again.

### Sending prompts

| Code | Cause | Fix |
|---|---|---|
| `probe.connect`, `probe.tls_handshake`, `probe.send_failed` | The AI provider cannot be reached, or the connection broke. | Check the route and the name server. The demo does not use a proxy. Look in SmartConsole for a drop. |
| `probe.no_endpoint` | Azure needs the address of your resource. | Set `AZURE_OPENAI_ENDPOINT`. |
| `probe.bad_key`, `probe.bad_model`, `probe.bad_url`, `probe.bad_host`, `probe.bad_timeout`, `probe.bad_expect`, `probe.unknown_provider` | A value cannot be used. | The message names it. |
| `probe.empty_prompt`, `probe.prompt_too_long`, `cli.empty_prompt` | No text, or more than 512 KB. | Change the text. |
| `scene.unknown`, `scene.interactive` | There is no such scene, or it has no prompts of its own. | Use a name from [GATEWAY_CLI.md](GATEWAY_CLI.md#options), or type a prompt. |

### The web console

| Code | Cause | Fix |
|---|---|---|
| You are disconnected again and again, and the log says "more than one process" | Two copies of the app use the same data. | Run one container with one process. |
| `web.mgmt_locked` | The console may use one server only. | Use the server in `AIGUARD_MGMT_SERVER`, or turn off `AIGUARD_MGMT_LOCK`. |
| `web.job_running`, `engine.busy` | Something is still running. | Wait for it. |
| `web.too_many_sessions` | Too many browsers use this sign-in. | Disconnect one, or raise `AIGUARD_MAX_SESSIONS`. |
| `web.rate_limited` | Too many attempts in a minute. | Wait a minute. |
| `web.session_closed` | You disconnected while it was working. | Connect again. |
| `web.job_not_found` | The app was restarted. | Look at the rollback points before you approve anything again. |
| `web.outbound_ca_missing`, `web.outbound_ca_invalid`, `web.outbound_ca_pkcs12` | The server did not give the outbound CA in a usable form. | Export it in SmartConsole and paste it on the Preflight page. |
| `web.invalid`, `web.bad_json`, `web.too_large`, `web.unsupported_media_type` | A field is wrong, or a request did not come from the page. | The message names the field. Reload the page. |
| `web.internal`, `aiguard.internal`, `aiguard.error` | A mistake in the program. | Keep the log and [report it](../CONTRIBUTING.md). |

### The command line

| Code | Cause | Fix |
|---|---|---|
| `cli.no_server`, `cli.gateway_needed`, `cli.no_gateways`, `cli.no_project` | Something is not given, or the server has no gateway. | Add `--server`, `--gateway`, `--domain` or `--project-id`. |
| `cli.bad_env_name`, `cli.env_missing` | The option wants the name of an environment variable, and it must be set. | Set the variable, then pass its name, not the key. |
| `cli.no_secret`, `cli.no_answer` | A question was not answered. | Run it again, or give the option. |
| `cli.private_key`, `cli.pkcs12`, `cli.no_certificate`, `cli.no_pem` | The file is not a certificate alone. | Export only the certificate, never the private key. |
| `cli.file_exists` | The file is there already. | Add `--force`, or choose another name. |
| `cli.read_failed` | The file cannot be read. | Check the path and the permissions. |
