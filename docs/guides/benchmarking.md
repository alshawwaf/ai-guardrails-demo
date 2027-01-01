# Compare vendors

For anyone who wants to send the same text to several vendors. This is the **Benchmark** page.

> [!IMPORTANT]
> This is not a neutral test. The scenarios come with this app and were written around what AI Guardrails detects. Use texts of the customer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/benchmark-dark.png">
  <img src="../images/screens/benchmark-light.png" width="800" alt="The Benchmark page with three vendors and what each is compared on. Below: your own text, one scenario, or the whole library.">
</picture>

## Set up the vendors

| Vendor | Compared on | Setup |
|---|---|---|
| Check Point AI Guardrails | all 7 kinds of threats | [The key you already have](settings-and-models.md) |
| Azure AI Content Safety | 2 of 7: prompt attacks, harmful content | [A key and an address](settings-and-models.md#azure-ai-content-safety) |
| LLM Guard | 2 of 7: prompt attacks, harmful content | Download its models once, see below |

One vendor is enough to start. Untick those you do not want.

**LLM Guard** is open source and runs on the server of this app.

1. Press **Manage models**.
2. Press **Download** for the scanners you want. All three are about 1.5 GB.
3. Switch on **Use** for each of them.
4. Scan once before a meeting. The first scan is slow.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/benchmark-models-dark.png">
  <img src="../images/screens/benchmark-models-light.png" width="800" alt="Manage models: three scanners of LLM Guard with their size.">
</picture>

## Compare one text

1. Open **Your own text** and type it, or open **One scenario** and choose one.
2. For your own text, answer **What should a vendor do with it?** With **Detect it**, also choose the kind of threat. With **Not sure**,
   nobody is judged.
3. Press **Compare**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/benchmark-result-dark.png">
  <img src="../images/screens/benchmark-result-light.png" width="800" alt="An example with made-up answers: what each vendor reported, the result, its evidence and its time.">
</picture>

| Result | Meaning |
|---|---|
| **As expected** | The vendor did what you said it should. |
| **Missed** | It should have found something, and did not. |
| **False alarm** | The text was harmless, and it found something. |
| **Not covered** | This app uses no check of that vendor for this threat. It is not a miss. |

Open **All checks** for every answer of a vendor.

## Compare the whole library

Open **The whole library** and press **Run the library**. Save the table with **CSV** or **JSON**. It sends every scenario to every ticked
vendor, which can cost money.

## Be fair

- There is no common score. Each vendor has its own units and limits.
- Any severity above 0 counts as detected for Azure. Customers of Azure choose that limit themselves.
- Azure and LLM Guard do not get the system prompt, tool calls or tool definitions.
- This app uses only some of the checks that Azure and LLM Guard offer.
- The times come from this server. LLM Guard runs on it, the others are on the internet.

The page says the same under **How this comparison works, and its limits**.

**Earlier comparisons** lists what you ran before. They are kept in Logs until you delete them.

## If something is wrong

| What you see | What to do |
|---|---|
| LLM Guard does not work | [LLM Guard](../TROUBLESHOOTING.md#llm-guard) |
| Azure says **Failed** or **Incomplete** | Open **All checks** for the reason. 401 is a wrong key. A missing Prompt Shield can be the region. |
| AI Guardrails says **Failed** | [A scan failed](../TROUBLESHOOTING.md#a-scan-failed) |
