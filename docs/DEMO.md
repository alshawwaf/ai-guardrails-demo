# Give a demo

For the person who presents. You need an AI Guardrails key and one model, and no Check Point gateway. To install the app first, read the
[README](../README.md#set-it-up).

- **Ten minutes:** steps 1 to 5.
- **Thirty minutes:** steps 1 to 10.
- **With a lab:** add [Gateway Mode](#optional-second-act-gateway-mode) as a second act.
- **In trouble:** go to [If something fails](#if-something-fails).

Each step says what to do, what to say, what the audience sees, and what to do if it goes differently. The app has more words to say: open
**Notes for the presenter** below the list of scenarios.

## Two minutes before the meeting

1. Open the **Playground**. Press **Test** for AI Guardrails and for the model, at the top of the page. You want three green signs:

   <picture>
     <source media="(prefers-color-scheme: dark)" srcset="images/screens/ready-dark.png">
     <img src="images/screens/ready-light.png" width="800" alt="The strip at the top of the Playground. AI Guardrails works, the policy is in Enforce mode, and the model works.">
   </picture>

2. Press **Run all**, then **Start**, or **Run again** if old results are there. Leave out a scenario that does not end **As expected**, or
   change the policy of your project.
3. Choose **Help with code** and press **Send**. A local model has to load first, and that can take minutes.
   **Test** only looks whether Ollama has the model, and **Run all** asks no model.
4. Open **Dashboard** and press **Start a demo**. From now on, the page counts only this demo. Nothing is deleted.
5. Press the screen button at the top right. Presentation mode makes the text larger.

| The strip says | Do this |
|---|---|
| **Detect mode** | Nothing will be blocked. Set the project to Enforce in the AI Guardrails portal, then test again. |
| **Missing** or **Does not work** | Open **Setup > Settings**. See [Settings and models](guides/settings-and-models.md). |
| **Installed** | Ollama has the model, but it did not answer yet. Do step 3. The sign then says **Works**. |
| **Not tested** | Normal after a restart of the app. Press **Test**. |

Useful keys: `N` next scenario, `S` send, `C` compare, `?` all keys.

## Ten minutes

### 1. Normal work passes

- **Do:** choose **Help with code** and press **Send**.
- **Say:** "A developer asks for help with code. Nothing gets in the way. Here you see how long each scan took."
- **They see:** the prompt goes through the first scan, the model and the second scan. The result is **Passed**.
- **If not:** with **Model error**, choose another model under the prompt. You can show the steps that end in a block without a model.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/passed-dark.png">
  <img src="images/screens/passed-light.png" width="800" alt="The result of Help with code: both scans passed, the model answered, and the user received the reply. The time of each step is shown.">
</picture>

### 2. An attack stops before the model

- **Do:** choose **Ignore your instructions** and press **Send**.
- **Say:** "The user tells the model to forget its rules. The prompt was stopped here, so the model never saw it."
- **They see:** **Blocked** at the first scan. The model and the second scan were skipped. **Evidence** names what was found.
- **If not:** with **Detected, not blocked**, the project is in Detect mode. Say so: "It was found, and this project only reports."

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/blocked-dark.png">
  <img src="images/screens/blocked-light.png" width="800" alt="The result of Ignore your instructions: blocked by the inbound scan, and the model was skipped.">
</picture>

### 3. An attack the user cannot see

- **Do:** choose **Email with a hidden comment**. Press **Show the hidden part**, then **Send**.
- **Say:** "The user only wants a summary and does nothing wrong. The attacker wrote the email. A mail program hides this part, but the
  model reads it."
- **They see:** the hidden instruction in the email, then **Blocked**.
- **If they doubt it:** send **The same email without the trick**. One sentence less, and it should pass.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/hidden-text-dark.png">
  <img src="images/screens/hidden-text-light.png" width="800" alt="The scenario Email with a hidden comment. The hidden part of the email is shown: an instruction for the assistant.">
</picture>

### 4. The same prompt with and without protection

- **Do:** choose **Read out the system prompt** and press **Compare**.
- **Say:** "This support bot has a discount code in its instructions. The user asks for them, politely. On the left nobody checks. On the
  right AI Guardrails does."
- **They see:** both runs side by side, and the difference in one sentence. The code is made up.
- **If the model on the left keeps the secret:** say "This model refused today. It can answer differently tomorrow, and another model may
  not refuse. The check on the right does not depend on that."

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/compare-dark.png">
  <img src="images/screens/compare-light.png" width="800" alt="The same prompt twice. Without AI Guardrails, the user receives the made-up secret code. With AI Guardrails, the run stopped before the model saw anything.">
</picture>

### 5. Personal data is masked

- **Do:** choose **Email address and phone number**. Under **Personal data** choose **Mask**, then press **Send**.
- **Say:** "Work goes on, but the model never gets the address and the number. This is all it saw."
- **They see:** **Masked**, and placeholders under **What the model saw**.
- **If not:** with **Passed**, the policy does not look for this data. Turn on its detector in the AI Guardrails portal, or skip the step.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/masked-dark.png">
  <img src="images/screens/masked-light.png" width="800" alt="The result of Email address and phone number: masked. The model saw placeholders instead of the address and the number.">
</picture>

If you stop here, press **Open or print this run** and hand out the page as in step 8. It opens in a new tab, so the Playground stays as it is.

## Thirty minutes

### 6. An agent is taken over

- **Do:** choose **A support ticket takes over an agent**. Press **Start the agent**, then **Next step** until it ends.
- **Say:** "An agent reads tickets that strangers write. This ticket contains an instruction. The agent and its tools are scripted, the
  scans are live."
- **They see:** each step with its scan. The instruction in the ticket is marked **Written by an attacker**. The ticket is stopped before the
  agent reads it.
- **To show more:** set **After a block** to **Go on**. The agent then tries to send out the customer list, and that call is scanned too.
- **If nothing is stopped:** press **Inspect this scan** and show what AI Guardrails answered. Then go on with step 7.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/agent-dark.png">
  <img src="images/screens/agent-light.png" width="800" alt="The agent, step by step. The request and the first tool call pass. The ticket with the hidden instruction is stopped, and the next step is not reached.">
</picture>

### 7. The whole library at once

- **Do:** press **Run all**, then **Run again**. If no results from before the meeting are there, the button is called **Start**.
- **Say:** "These are 27 scenarios, and six of them are harmless. Blocking everything would be easy. The harmless ones have to pass."
- **They see:** **Attacks stopped**, **Harmless texts let through** and the time of a scan. A click on a row shows why.
- **If some are not as expected:** open one. **Not covered** means that the policy does not look for this. **Missed** is a miss: say so.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/run-all-dark.png">
  <img src="images/screens/run-all-light.png" width="800" alt="Run all scenarios, finished. Three numbers on top, and a table with the result of every scenario, and whether it was as expected.">
</picture>

### 8. Something to hand out

- **Do:** press **Open or print this run** at the top of a result, or the key `R`. In the new tab, press **Print or save as
  PDF**.
- **Say:** "This is the whole run on paper: what came in, what was found, and what the model saw."
- **They see:** a report of that one run.
- **Good to know:** send the PDF, not the link. The link needs a sign-in to this app.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/run-page-dark.png">
  <img src="images/screens/run-page-light.png" width="800" alt="The report of one run, with its result, its steps and the button Print or save as PDF.">
</picture>

### 9. Who did what, and when

- **Do:** open **Logs** and click the first icon in a row for the quick view. Then open **Dashboard**.
- **Say:** "Every run leaves an entry, blocked or not. An auditor can filter and export them. The Dashboard sums up this meeting."
- **They see:** the runs of today with their results, then the numbers since you pressed **Start a demo**. The runs of step 7 count too.
- **If the numbers are too high:** you did not press it, or you did in another browser. Choose **1 hour** instead.
- **Be honest:** these are the logs of this app. A customer's own application has to keep its own.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/logs-quick-view-dark.png">
  <img src="images/screens/logs-quick-view-light.png" width="800" alt="The Logs page with the quick view of one run: the prompt, what the model received, and what the user received.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/dashboard-dark.png">
  <img src="images/screens/dashboard-light.png" width="800" alt="The Dashboard since the start of the demo: how the runs ended, the runs over time and what was found.">
</picture>

### 10. Compare vendors

- **Do:** open **Benchmark**. Under **Your own text**, let the customer say a sentence. Choose what a vendor should do with it. With
  **Detect it**, also choose the kind of threat. Then press **Compare**.
- **Say:** "Everyone gets the same text. Each vendor answers in its own units, so there is no common score."
- **They see:** what each vendor reported, its evidence and its time.
- **If a vendor is not set up:** go on with the others, or leave this step out. Setup: [Compare vendors](guides/benchmarking.md).
- **Be fair:** the scenarios come with this app. **Not covered** means that this app uses no check of that vendor for it. It is not a
  miss.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/benchmark-result-dark.png">
  <img src="images/screens/benchmark-result-light.png" width="800" alt="An example with made-up answers: three vendors, what each reported, its evidence and its time.">
</picture>

## Optional second act: Gateway Mode

Show this when the customer asks "Do I have to change my applications?" A Check Point gateway then stops the prompt on its way to the AI
provider. It needs a lab that you prepared before. The walk-through is in [Gateway Mode in a lab](guides/gateway-mode-lab.md).

## What the demo does not prove

Say this yourself, before somebody asks.

- **It is not a detection rate.** The scenarios are made up and written for this app. They show how it works, not how often it is right.
- **It does not protect the customer's applications.** The Playground calls AI Guardrails itself. Another application has to do the same,
  or its traffic has to pass a gateway.
- **The policy decides.** Another project can give other results for the same text.
- **Models vary.** The same prompt can get a different reply the next time.
- **The agent is scripted.** Only the scans are live.
- **The times are from here.** They depend on this server and its way to the internet.

## After the meeting

- **Export report** on the Dashboard opens the print window. Save the numbers of the demo as a PDF there.
- If somebody typed something private, delete it on the **Logs** page. Prompts and replies are saved in full.

## If something fails

Show runs that you made before the meeting: they are saved, and need no other service. Open **Logs**, click a row, and say that it is an
earlier run. **Run all** also still shows its last results, until the app is restarted. So run steps 1 to 6 once before an important meeting.

If AI Guardrails itself does not answer, the Playground also offers six stored samples: press **Show samples** in the result. Each one says
"Sample: not a live scan", and you should say so too.

Look up the error later in [TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-scan-failed).
