// Model providers: the id the API uses and the name people read.

const PROVIDERS = Object.freeze({
  openai: "OpenAI",
  azure: "Azure OpenAI",
  gemini: "Google Gemini",
  anthropic: "Anthropic Claude",
  ollama: "Ollama",
});

export const PROVIDER_IDS = Object.freeze(Object.keys(PROVIDERS));

/** The entry of a list for a model. Ollama lists "llama3:latest" for the model that settings call "llama3". */
export const findModel = (models, name) => models.find((model) => name && (model === name || model === `${name}:latest`));

export function providerLabel(id) {
  if (Object.hasOwn(PROVIDERS, String(id))) return PROVIDERS[id];
  return id ? String(id) : "Model";
}
