// Model providers: the id the API uses and the name people read.

const PROVIDERS = Object.freeze({
  openai: "OpenAI",
  azure: "Azure OpenAI",
  gemini: "Google Gemini",
  anthropic: "Anthropic Claude",
  ollama: "Ollama",
});

export const PROVIDER_IDS = Object.freeze(Object.keys(PROVIDERS));

export function providerLabel(id) {
  if (Object.hasOwn(PROVIDERS, String(id))) return PROVIDERS[id];
  return id ? String(id) : "Model";
}
