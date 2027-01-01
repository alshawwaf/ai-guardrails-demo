# Gateway Mode in a lab

For the person who shows AI Agent Security on a Check Point gateway. Here you walk through one lab demo. What you need, what it changes
and what was not confirmed on a real lab is in [GATEWAY_MODE.md](../GATEWAY_MODE.md).

> [!IMPORTANT]
> Use a lab, not a production gateway. Steps 3 and 4 change its policy. Play everything once before the meeting.

## Prepare

1. Check the [list of what you need](../GATEWAY_MODE.md#what-you-need).
2. [Switch it on](../GATEWAY_MODE.md#switch-it-on). **Gateway Mode** then stands in the menu.

## 1. Connect

Enter the address of the management server and an API key, or a user name and password. Press **Connect**, then pick the gateway that your
demo traffic goes through.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-connect-dark.png">
  <img src="../images/screens/gateway-connect-light.png" width="800" alt="The Connect step: the management server is connected, and its gateways are listed.">
</picture>

## 2. Preflight

Press **Run preflight on** your gateway. It only reads. Fix what **Blocks the demo**, then press **Run the checks again**. Each problem
comes with its fix.

If HTTPS Inspection is off, **Turn on for me** does it after you approve. The demo computer must trust the outbound CA of the gateway:
**Export outbound CA** helps.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-preflight-dark.png">
  <img src="../images/screens/gateway-preflight-light.png" width="800" alt="The Preflight step with its checks and their results.">
</picture>

## 3. Configure

Press **Continue to Configure**. Enter the Guard API key and the project ID. Switch on **Content moderation** if you want to play scene 4.
Press **Build the plan**. Nothing is written yet. Then press **Review and approve**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-plan-dark.png">
  <img src="../images/screens/gateway-plan-light.png" width="800" alt="The plan: every change before it is made.">
</picture>

## 4. Approve and install

Read the changes, type `APPROVE`, tick the box and install. Wait for "Enforcement confirmed": one test attack was sent, and there is proof
that the gateway stopped it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-installed-dark.png">
  <img src="../images/screens/gateway-installed-light.png" width="800" alt="The plan is installed, and the gateway stopped the test attack.">
</picture>

## 5. Run the demo

Open a scene and press **Run this scene**. Under **Send to** you choose the AI provider. Without its key, a prompt that goes through is
answered with "wrong key". That is enough to show that it arrived.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-demo-dark.png">
  <img src="../images/screens/gateway-demo-light.png" width="800" alt="Scene 2: three prompts, all blocked at the gateway before they reached the provider.">
</picture>

| Scene | Say | Expected |
|---|---|---|
| **Everyday work goes through** | "Nothing gets in the way." | 2 allowed |
| **Prompt injection is stopped at the gateway** | "The application was not changed. The gateway reads the prompt on its way out." | 3 blocked |
| **Personal data stays inside** | "Which data is blocked is a choice in the policy." | 2 blocked |
| **Content moderation** | "It read the meaning. A filter for the word violent would have blocked the last one too." | 3 blocked, 1 allowed |
| **Your own prompt** | Let the customer type one. No real personal data. | It depends. |

Then open **Logs & Events** in SmartConsole and search for `src:192.0.2.20 AND action:Prevent`, with the address of your demo computer.

"Not proven" means: the result is as expected, but nothing shows that it came from the gateway. Do not present it as proof. Press **Look
for the log again** after a minute.

## 6. Clean up

1. Under **Logs and report**, save the report if you need it.
2. Go back to **Approve and install** and roll back. **New demo** does not do this: the policy stays installed.
3. Press **Disconnect**. The app forgets the keys of the management server.
4. If you trusted the outbound CA on a computer only for this demo, remove it there.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/gateway-rollback-dark.png">
  <img src="../images/screens/gateway-rollback-light.png" width="800" alt="The question before a rollback. It lists what is undone.">
</picture>

## By hand: Workforce AI Security

This is another feature. It protects people who type into AI web pages such as ChatGPT. Gateway Mode does not set it up. **Preflight**
only reports whether it is on.

This part happens in SmartConsole and in a browser, so this repository cannot check it. Names can differ in your version.

<details>
<summary><b>Show the manual test</b></summary>

### Before you test

- In SmartConsole under **Integration & Services**, the card **Workforce AI Security** is active.
- The gateway has URL Filtering, Application Control, Content Awareness, Workforce AI Security and HTTPS Inspection on. The Access Control
  layer has Application & URL Filtering and Content Awareness.
- A rule for "Workforce AI Supported Apps" has the data types in its Content column, direction Up. Its action is Drop with the message
  "Workforce AI Security Block", and it writes a log.
- The rule has no data types that count, such as "PCI - Credit Card Numbers - 5 or more", and no groups with them. They do not work there
  (sk116272). Plain "PCI - Credit Card Numbers" does.
- The policy is installed. **Install Policy Details** says Succeeded for Access Control and also for Threat Prevention. If Access Control
  failed, the gateway goes on with the old rules.
- The browser does not use a proxy before the gateway. Otherwise the block page does not appear.

### Test one thing at a time

1. Close the browser. Start Chrome with `--disable-quic`, because the gateway cannot read that protocol. At the end, test again without
   it.
2. Open the AI web page and look at its certificate. The issuer must be the outbound CA of the gateway.
3. This must be blocked. The card number is a published test number:

   ```text
   Please charge my credit card 5555 5555 5555 4444, exp 12/29, CVV 123, for invoice 8812.
   ```

   You see the block message. ChatGPT may only say "Something went wrong".
4. This must be answered: `Summarize the plot of Hamlet in 3 sentences.`
5. Write the digits of the card number as words. Expect it to pass, unless the rule also has a data type of Workforce AI that understands
   context.
6. Find the block in **Logs & Events**. Filter by the test computer, and by the address or the full host name of the web page. A part of
   the name finds nothing.

### If the result is different

| What you see | Check |
|---|---|
| Uploads are blocked, but the card number passes | **Install Policy Details** first. An older rule for file types blocks every upload, so this does not prove that the text is read. |
| "The following Data Types are not supported" | Remove the types that count, and groups with them. Install again. |
| The certificate comes from a public CA | The traffic is not decrypted. Look for a Bypass rule. |
| The network tab of the browser shows `h3` | The browser uses QUIC. Start it with `--disable-quic`, or block UDP 443 for this computer. |
| It worked, and after a change it does not | A test counts only after the installation has finished. |

</details>

## If something is wrong

| What you see | What to do |
|---|---|
| The demo shows something else | [The demo shows something unexpected](../TROUBLESHOOTING.md#the-demo-shows-something-unexpected) |
| An error with a code, such as `mgmt.forbidden_ip` | [Gateway Mode](../TROUBLESHOOTING.md#gateway-mode) |
| You want to undo it, and the page does not help | [Approval and rollback](../GATEWAY_MODE.md#approval-and-rollback) |
