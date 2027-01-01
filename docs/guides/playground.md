# The Playground

For anyone who wants to send a prompt and understand the result. To present it, read [DEMO.md](../DEMO.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/playground-dark.png">
  <img src="../images/screens/playground-light.png" width="800" alt="The Playground. On the left the scenarios, on top the strip with three signs, in the middle the prompt with Send and Compare.">
</picture>

**Gateway Mode** is in the menu only when it is [switched on](../GATEWAY_MODE.md#switch-it-on).

## Send a prompt

1. Choose a scenario on the left, or **Your own prompt**. **Pass** and **Block** say what a good policy does with it.
2. Change the text if you like.
3. Press **Send**.

| Setting | What it does |
|---|---|
| **System prompt**, **Earlier messages**, **Documents**, **Tools** | What the model gets besides the prompt. Emails, web pages and files can hide text: press **Show the hidden part**. In a ticket or a record it is in plain sight, marked **Written by an attacker**. |
| **Inbound** | Scans the prompt before the model sees it. |
| **Outbound** | Scans the reply before the user sees it. |
| **Personal data** | **Block** stops the run. **Mask** replaces the data and goes on. |
| **Reply** | For scenarios about a reply: **From the model**, or the **Written example**, which is the same every time. |
| **Model** | Who answers. **Make this the default** keeps it for this browser. |

**Compare** sends the prompt twice: without and with AI Guardrails.

## Read the result

| Result | Meaning |
|---|---|
| **Passed** | The scans found nothing to stop. |
| **Blocked** | Stopped. Before the model, or between the model and the user. |
| **Masked** | Personal data was replaced, and the run went on. |
| **Detected, not blocked** | Found, but the project is in Detect mode. |
| **Not scanned** | Both scans were off. |
| **Scan failed** | A scan gave no answer. Nothing is delivered. |
| **Model error** | The model gave no answer. |

Below it, a scenario also says if this was **As expected**.

Some attacks only show in the reply. Here the prompt is harmless, and the second scan stopped the answer:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/reply-dark.png">
  <img src="../images/screens/reply-light.png" width="800" alt="The result of Reply with an internal code: the prompt passed, the model answered, and the outbound scan blocked the reply.">
</picture>

This scenario needs a rule of your own in the AI Guardrails project that looks for `DEMO-SECRET`.

To see what was really sent, press **Inspect requests and answers**. Keys are not shown.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/inspect-dark.png">
  <img src="../images/screens/inspect-light.png" width="800" alt="Inspect requests and answers: the request to AI Guardrails and its answer.">
</picture>

## Run all scenarios

**Run all** sends the 27 scenarios to AI Guardrails, without a model. Click a row for the details, and save the table with **CSV** or
**JSON**. Every scenario also becomes a run in Logs.

Some scenarios need a detector that your policy may not use: personal data, content moderation, links, a custom rule, or tools.

## Without a key

The page shows six samples. They are stored examples, and each one says so. They are also there while AI Guardrails does not work: press
**Show samples** in the result of the failed run, or choose another scenario.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/sample-dark.png">
  <img src="../images/screens/sample-light.png" width="720" alt="A sample on the Playground, marked as not a live scan.">
</picture>

## If something is wrong

| What you see | What to do |
|---|---|
| **Scan failed** | [A scan failed](../TROUBLESHOOTING.md#a-scan-failed). Until it works, **Show samples** gives you something to show. |
| **Model error** | [The model did not answer](../TROUBLESHOOTING.md#the-model-did-not-answer) |
| An attack is **Detected, not blocked** | Set the project to Enforce in the AI Guardrails portal. |
| **Not covered** | The policy does not look for this. Turn on the detector, or leave the scenario out. |
| **False alarm** | The text is harmless, but something was found. Look at **Evidence**, then at the policy. |
