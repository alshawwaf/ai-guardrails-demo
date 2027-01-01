// What the Settings page says about a connection. No DOM here, so the sentences can be tested.

const LOOK = {
  ready: { text: "Works", tone: "ok", icon: "check" },
  attention: { text: "Detect mode", tone: "warn", icon: "alert" },
  not_tested: { text: "Not tested", tone: "neutral", icon: "help" },
  missing: { text: "Missing", tone: "warn", icon: "off" },
  failed: { text: "Does not work", tone: "bad", icon: "error" },
  unknown: { text: "Not known yet", tone: "neutral", icon: "help" },
};

/** The pill of a check of /api/readiness: {text, tone, icon}. */
export function lookOf(check) {
  if (check.id === "project_mode" && check.state === "ready") return { ...LOOK.ready, text: "Enforce mode" };
  if (check.state === "ready" && check.answered === false) return { ...LOOK.ready, text: "Installed" };
  return LOOK[check.state] ?? LOOK.unknown;
}

/** "It failed (ConnectionError: long text)." as {reason, detail}: the detail is for an administrator. */
export function splitDetail(message) {
  // The page already is Settings, so it does not send anybody there.
  const text = String(message ?? "").replace(/\s*Check (?:the key|it) in Settings\.\s*$/, "").trim();
  const [, reason, detail] = /^(.*?)\s*\((\w*(?:Error|Timeout|Exception)\b.*)\)\.?$/s.exec(text) ?? [];
  const sentence = (reason ?? text).replace(/([^.?!])$/, "$1.");
  return { reason: sentence, detail: detail ?? null };
}

/** What the test sends, in one sentence. */
export function testText(service, model) {
  if (service === "guardrails") return "Scans one harmless sentence. It also appears in the AI Guardrails portal.";
  if (service === "ollama") return "Asks the server which models it has. It does not load one.";
  if (service === "azure-cs") return "Checks one harmless sentence.";
  return model ? `Sends one short prompt to ${model}.` : "Sends one short prompt.";
}

const SERVER_ONLINE = "Check that this server can reach the internet, then test again.";
const WAIT = "Wait a minute, then test again.";

/** AI Guardrails answered, and the project is what it did not accept. */
export const isAboutProject = (code) => code === 400 || code === 404 || code === 422;

/** What to do after a failed test, or "" when the message of the server already says it. */
export function nextStep(service, code) {
  if (service === "guardrails") {
    if (code === 401 || code === 403) return "Enter the key again and save. Keys are made in the AI Guardrails portal.";
    if (isAboutProject(code)) return "Check the project ID. Leave it empty to use the default policy of your account.";
    return code ? WAIT : SERVER_ONLINE;
  }
  if (service === "azure-cs") return "Check the key and the endpoint URL.";
  if (code === "unauthorized") return "Enter the key again and save.";
  if (code === "rate_limited") return "Wait a minute, or add credits to the account.";
  if (code === "busy" || code === "timed_out") return service === "ollama" ? "Check that Ollama is running at this address, then test again." : WAIT;
  if (code !== "call_failed") return "";
  if (service === "ollama") return "Check the server URL and that Ollama is running there.";
  if (service === "azure-openai") return "Check the endpoint URL and the deployment name.";
  return `Check the model name. ${SERVER_ONLINE}`;
}

/**
 * The headline of the block on top.
 * @param {object} readiness the answer of /api/readiness
 * @returns {{tone: string, icon: string, title: string, text: string}}
 */
export function summary({ checks }) {
  const [guard, policy, model] = ["guard", "project_mode", "model"].map((id) => checks.find((check) => check.id === id));
  if (guard.state === "missing") return { tone: "warn", icon: "off", title: "AI Guardrails needs a key", text: "Without it, nothing is scanned. Until then, the Playground shows samples." };
  if (guard.state === "failed") return { tone: "bad", icon: "error", title: "AI Guardrails does not work yet", text: "Every run with a scan will fail until this is repaired." };
  if (model.state === "missing" || model.state === "failed") {
    return { tone: model.state === "failed" ? "bad" : "warn", icon: "error", title: "The default model does not answer yet", text: "Scans do not need a model, but a prompt gets no reply." };
  }
  if (guard.state === "not_tested" || model.state === "not_tested") {
    const title = guard.state === model.state ? "Not tested yet" : `${guard.state === "not_tested" ? "AI Guardrails" : "The default model"} is not tested yet`;
    return { tone: "neutral", icon: "help", title, text: "Everything is entered. Test it before a demo." };
  }
  if (policy.state === "attention") return { tone: "warn", icon: "alert", title: "Ready, but nothing will be blocked", text: "The project is in Detect mode. Attacks are reported and still reach the model." };
  const answers = model.answered === false ? "the model is installed. Its first answer can take a minute" : "the model answers";
  if (policy.state !== "ready") return { tone: "ok", icon: "check", title: "Scans work", text: `The key works and ${answers}. Nobody knows yet whether the policy blocks.` };
  return { tone: "ok", icon: "check", title: "Ready for a demo", text: `The key works, the policy blocks, and ${answers}.` };
}

/** What the button on top tests: [service, …] and its words. */
export function testsOnTop({ checks }, nameOf) {
  const guard = checks.find((check) => check.id === "guard");
  const model = checks.find((check) => check.id === "model");
  const services = [guard.state !== "missing" && "guardrails", model.state !== "missing" && model.service].filter(Boolean);
  const again = [guard, model].every((check) => ["ready", "failed", "missing"].includes(check.state)) ? " again" : "";
  return { services, label: services.length === 2 ? `Test both${again}` : `Test ${services.map(nameOf).join("")}${again}` };
}

/** Another provider that could answer when the default one cannot: its service id, or null. */
export function otherModel({ checks, providers }) {
  const model = checks.find((check) => check.id === "model");
  if (model.state === "ready") return null;
  // Ollama is never "missing", because it needs no key: it only counts once it has answered.
  const usable = Object.values(providers).filter((check) => check.provider !== model.provider &&
    (check.state === "ready" || (check.state === "not_tested" && check.provider !== "ollama")));
  const best = usable.find((check) => check.state === "ready") ?? (model.state === "not_tested" && model.provider !== "ollama" ? null : usable[0]);
  return best?.service ?? null;
}

// ---- the default model

/** Ollama lists "llama3:latest" for the model that settings call "llama3". */
const offers = (models, name) => models.includes(name) || models.includes(`${name}:latest`);

/**
 * The sentence under the model field.
 * @param {{name: string, standard: string, typed: string, list: object|null, error: string}} facts
 *   `list` is the answer of /api/providers/models for the provider, null while it is on its way
 */
export function modelHelp({ name, standard, typed, list, error = "" }) {
  const empty = standard ? `Leave empty to use ${standard}.` : "";
  const join = (...parts) => parts.filter(Boolean).join(" ");
  if (error) return join("The list of models could not be read. Type a name.", empty);
  if (!list) return `Reading the models of ${name}.`;
  if (list.state === "not_configured") return join(`${name} is not set up yet, so these are only common names.`, empty);
  if (list.state === "failed") return join(splitDetail(list.error?.message).reason, "Type a name, or try again later.", empty);
  const used = typed || standard;
  if (used && !offers(list.models, used)) return `${used} is not in the list of ${name}. Choose another model.`;
  return typed ? `${name} offers this model.` : empty;
}
