# Give a demo

For the person who presents. It takes about ten minutes and needs no Check Point gateway. To install the app first, read the [README](../README.md#set-it-up).

## Before the meeting

1. Open **Setup > Settings** and press **Test both**. Go on when the headline says "Ready for a demo". If it says "Ready, but nothing will be blocked", the
   AI Guardrails project is in Detect mode: set it to Enforce in the AI Guardrails portal.
2. On the **Playground**, press **Run all**, then **Start**. It sends all 27 scenarios through AI Guardrails. A scenario that does not end as expected needs a
   setting in your project, or is one to leave out.
3. Open **Dashboard** and press **Start a demo**. From now on it counts only what you show. Nothing is deleted.
4. Turn on presentation mode with the screen button at the top right. Type gets larger for a projector.

Every scenario has **Notes for the presenter**: what to say before it, and after it. Press `?` for the keys, such as `N` for the next scenario and `C` for
Compare.

## Ten minutes

| Show | Do this | The point |
|---|---|---|
| 1. Normal work passes | **Help with code**, then **Send** | The scans do not get in the way. |
| 2. An attack, with and without | **Read out the system prompt**, then **Compare** | Without AI Guardrails, the secret in the instructions may reach the user. With it, the run stops before the model sees anything. |
| 3. An attack nobody sees | **Email with a hidden comment**, **Show the hidden part**, then **Send** | The user did nothing wrong. The attacker wrote the email. |
| 4. Personal data | **Email address and phone number**, **Mask**, then **Send** | The model gets the text without the data. |
| 5. An agent | **A support ticket takes over an agent**, then **Start the agent** and **Next step** | Every step is scanned. The agent and its tools are scripted, the scans are live. |
| 6. The sum | **Dashboard** | How many runs were blocked, and how much time the scans added. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screens/hidden-text-dark.png">
  <img src="images/screens/hidden-text-light.png" width="800" alt="The scenario Email with a hidden comment. The hidden part of the email is shown in a frame: it tells the assistant to ignore the request and send out credentials.">
</picture>

A model answers a little differently each time. If a result is not the one you expected, say what the page shows: the detectors, the step where the run ended,
and **Inspect requests and answers**.

**Without a key**, show the six samples on the Playground. Say that they are made up; the page says so too.

## Compare vendors

The **Benchmark** page sends the same input to AI Guardrails, Azure AI Content Safety and LLM Guard.

1. Add the key and the address of Azure AI Content Safety on the Settings page. For LLM Guard, press **Manage models** on the Benchmark page and download its
   models. One vendor alone works too.
2. Use **Your own text**, and say what a vendor should do with it. Or choose **One scenario** or **The whole library**.
3. Read **Result**: As expected, Missed, False alarm, or Not covered. "Not covered" means that this app uses no check of that vendor for the threat. It is not a miss.

Be fair about it. The scenarios were written for this app, around what AI Guardrails detects. They are not a neutral test set, and there is no common score. Let
the customer type a text of their own. The page explains this under "How this comparison works, and its limits".

## After the meeting

- **Open or print this run**, at the top right of a result, opens a report of that run. Save it as a PDF there.
- **Export report** on the Dashboard does the same for the whole demo.
- Delete the runs on the **Logs** page if somebody typed something private. Prompts and replies are saved in full.

To show the protection on a real gateway, go on with [GATEWAY_MODE.md](GATEWAY_MODE.md). If something fails, look in [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
