// Small preferences kept in this browser. Storage can be blocked or full: reading then
// gives null and writing gives false, and the page carries on.

function storage() {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
}

export function readPref(key, from = storage()) {
  try {
    return from ? from.getItem(key) : null;
  } catch {
    return null;
  }
}

export function writePref(key, value, to = storage()) {
  try {
    if (!to) return false;
    if (value === null || value === undefined) to.removeItem(key);
    else to.setItem(key, String(value));
    return true;
  } catch {
    return false;
  }
}

const modelKey = (provider) => `default_model:${provider}`;

/** The saved provider and its saved model: {provider, model}, each null when nothing is saved. */
export function readDefaultModel(provider = null, from = storage()) {
  const savedProvider = readPref("default_provider", from);
  const wanted = provider || savedProvider;
  if (!wanted) return { provider: savedProvider, model: null };
  // Older versions kept one model for all providers. It belongs to the provider saved with it.
  const old = wanted === savedProvider ? readPref("default_model", from) : null;
  return { provider: savedProvider, model: readPref(modelKey(wanted), from) || old };
}

/** Save a default. Returns false when the browser refused to store it. */
export function writeDefaultModel(provider, model, to = storage()) {
  const before = readDefaultModel(null, to);
  if (before.provider && before.model) writePref(modelKey(before.provider), before.model, to);
  writePref("default_model", null, to);
  return writePref("default_provider", provider, to) && writePref(modelKey(provider), model, to);
}
