# Settings and models

For anyone who sets up the app. You need two things: a key for AI Guardrails, and one model that answers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/settings-dark.png">
  <img src="../images/screens/settings-light.png" width="800" alt="The Settings page. On top: ready for a demo. Below: the services on the left, and the key and project of AI Guardrails.">
</picture>

## The easy way: one key for each

1. Open **Setup > Settings**. Under **AI Guardrails**, enter the **API key**. You make it in the Check Point Portal under
   AI Security > AI Guardrails > Settings > API Access > Guard API keys. The **Project ID** is optional.
2. Under **Models**, open the provider you have a key for, such as **OpenAI**, **Google Gemini** or **Anthropic Claude**. Enter the key.
3. Open **Default model**. Choose that provider and a model.
4. Press **Save changes**. It saves all services at once.
5. Press **Test both**. Go on when the page says "Ready for a demo".

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/default-model-dark.png">
  <img src="../images/screens/default-model-light.png" width="800" alt="The Default model setting with a provider and a model.">
</picture>

**Azure OpenAI** needs three things: the **API key**, the **Endpoint URL** and the **Deployment name**.

## Without a cloud key: Ollama

Ollama runs models on your own computer, and is the default. It needs a strong computer, and the first answer is slow.

1. Install Ollama from [ollama.com](https://ollama.com).
2. Get a model: `ollama pull NAME`. Without it, Ollama cannot answer.
3. Under **Default model**, choose **Ollama** and that model.
4. Press **Save changes**, then **Test both**.

In Docker, leave **Server URL** as it is. On Linux, Ollama first has to allow the Docker network: see [Ollama cannot be
reached](../TROUBLESHOOTING.md#ollama-cannot-be-reached).

The app suggests a model without the usual refusals, so that the run without protection shows something. Choose another one if you do not
want that.

## If nothing is blocked

"Ready, but nothing will be blocked" means that the AI Guardrails project is in Detect mode: it only reports. Set it to Enforce in the AI
Guardrails portal, then test again.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/detect-mode-dark.png">
  <img src="../images/screens/detect-mode-light.png" width="800" alt="The Settings page says: ready, but nothing will be blocked. The policy is in Detect mode.">
</picture>

## Azure AI Content Safety

Only for the [vendor comparison](benchmarking.md). Everything else works without it.

1. In the Azure portal, [create a Content Safety resource](https://aka.ms/acs-create). Choose a subscription, a resource group, a region
   and a price tier. F0 is the small one, S0 the normal one. Check that the region offers Prompt Shields.
2. Open the resource. Under **Resource Management**, find the page with the keys and the endpoint.
3. Copy one of the two keys, and the endpoint. It starts with `https://`.
4. In this app, open **Setup > Settings**, then **Azure AI Content Safety**. Enter the **API key** and the **Endpoint URL**.
5. Press **Save and test**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/azure-dark.png">
  <img src="../images/screens/azure-light.png" width="800" alt="The setting for Azure AI Content Safety: an API key and an endpoint URL.">
</picture>

## Good to know

- Keys are stored encrypted on the server and never shown again. To remove one, choose **Delete the saved key with the next save**, then
  save.
- A key can also stand in `.env`. A key saved on this page wins. See [CONFIGURATION.md](../CONFIGURATION.md#which-value-wins).
- A test sends one short text to the service. It can cost a few tokens.
- **Make this the default** on the Playground only counts for that browser.

## If something is wrong

| What you see | What to do |
|---|---|
| AI Guardrails **Does not work** | [A scan failed](../TROUBLESHOOTING.md#a-scan-failed). Often it is a Platform API key instead of a Guard API key. |
| The model does not answer | [The model did not answer](../TROUBLESHOOTING.md#the-model-did-not-answer) |
| The model of Ollama is only **Installed** | Ollama has the model, but it has not answered yet. Send one prompt on the Playground before a demo. |
| A change in `.env` does nothing | [Start and sign-in](../TROUBLESHOOTING.md#start-and-sign-in) |
