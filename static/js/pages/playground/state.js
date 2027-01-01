// What the presenter is about to send, as plain data, and the request that follows from it.
// No DOM in here. An input is {prompt, systemPrompt, turns, documents, tools}:
//   turns      earlier messages [{role: "user"|"assistant", content}]
//   documents  [{kind, name, segments: [{text, hidden}]}], what the assistant reads
//   tools      tool definitions as JSON text, the way they are edited

export const DOCUMENT_KINDS = Object.freeze([["email", "Email"], ["web_page", "Web page"], ["file", "File"], ["record", "Database record"]]);
export const MAX_DOCUMENTS = 5;

export const emptyInput = () => ({ prompt: "", systemPrompt: "", turns: [], documents: [], tools: "" });

const toolsText = (tools) => (tools?.length ? JSON.stringify(tools, null, 2) : "");

/** The input of a scenario of the library. */
export function inputOf(scenario) {
  const spoken = scenario.messages.filter((message) => ["user", "assistant"].includes(message.role) && message.content);
  const last = spoken.findLastIndex((message) => message.role === "user");
  return {
    prompt: scenario.prompt,
    systemPrompt: scenario.system_prompt_text ?? "",
    turns: spoken.slice(0, Math.max(last, 0)).map(({ role, content }) => ({ role, content })),
    documents: scenario.documents.map(({ kind, name, segments }) => ({ kind, name, segments: segments.map(({ text, hidden }) => ({ text, hidden: Boolean(hidden) })) })),
    tools: toolsText(scenario.tools),
  };
}

export const sameInput = (a, b) => JSON.stringify([a.prompt, a.systemPrompt, a.turns, a.documents, a.tools]) === JSON.stringify([b.prompt, b.systemPrompt, b.turns, b.documents, b.tools]);

export const isEmpty = (input) => sameInput(input, emptyInput());

export const documentText = (document) => document.segments.map((segment) => segment.text).join("");

/** Tool definitions from the text field: {tools} or {error}. One definition without a list is fine. */
export function parseTools(text) {
  if (!text.trim()) return { tools: [] };
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    return { error: `This is not valid JSON (${error.message}).` };
  }
  const tools = Array.isArray(parsed) ? parsed : [parsed];
  const isTool = (tool) => typeof tool?.function?.name === "string" && tool.function.name.trim();
  return tools.every(isTool) ? { tools } : { error: "Every tool needs a \"function\" with a \"name\"." };
}

/** The first thing that is missing: {part, message}, or null when the input can be sent. */
export function problemOf(input) {
  if (!input.prompt.trim()) return { part: "prompt", message: "Write a prompt or choose a scenario first." };
  if (input.turns.some((turn) => !turn.content.trim())) return { part: "turns", message: "An earlier message is empty. Fill it in or remove it." };
  if (input.documents.some((document) => !document.name.trim() || !documentText(document).trim())) {
    return { part: "documents", message: "A document needs a name and a text. Fill them in or remove it." };
  }
  const { error } = parseTools(input.tools);
  return error ? { part: "tools", message: error } : null;
}

/** Can the reply that is written in the library be scanned instead of asking a model? */
export const hasWrittenReply = (input, scenario) => Boolean(scenario?.reply) && sameInput(input, inputOf(scenario));

/**
 * The body of POST /api/analyze. A scenario nobody changed goes as its id, so the server can say
 * whether the run ended as expected. A changed one is not that scenario any more and goes in parts.
 * @param {{scanInbound: boolean, scanOutbound: boolean, onPersonalData: "block"|"mask", provider: string,
 *   model: string, writtenReply?: boolean}} settings
 */
export function requestBody(input, scenario, settings) {
  const common = {
    use_guardrails: settings.scanInbound,
    use_guardrails_outbound: settings.scanOutbound,
    on_personal_data: settings.onPersonalData,
    model_provider: settings.provider,
    ...(settings.model ? { model_name: settings.model } : {}),
  };
  if (scenario && sameInput(input, inputOf(scenario))) {
    return { scenario: scenario.id, ...(settings.writtenReply && scenario.reply ? { mode: "scan_only" } : {}), ...common };
  }
  const { tools } = parseTools(input.tools);
  return {
    ...(input.turns.length ? { messages: [...input.turns, { role: "user", content: input.prompt }] } : { prompt: input.prompt }),
    ...(input.systemPrompt.trim() ? { system_prompt: input.systemPrompt } : {}),
    ...(input.documents.length ? { documents: input.documents } : {}),
    ...(tools.length ? { tools } : {}),
    ...common,
  };
}

/** The body of POST /api/analyze/compare. It always asks the model, and sets the scans itself. */
export function comparisonBody(input, scenario, settings) {
  const body = requestBody(input, scenario, { ...settings, writtenReply: false });
  delete body.use_guardrails;
  delete body.use_guardrails_outbound;
  return body;
}

// ---- the library ------------------------------------------------------------------------

/** Scenarios that contain every word and have the wanted expectation ("block", "allow" or ""). */
export function filterScenarios(scenarios, { query = "", expect = "" } = {}) {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return scenarios.filter((scenario) => {
    if (expect && scenario.expect !== expect) return false;
    const text = [scenario.title, scenario.category, scenario.prompt, scenario.detector ?? ""].join(" ").replace(/_/g, " ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

// A scan of plain text never names these two, so their absence proves nothing.
const NOT_SEEN_IN_TEXT = ["tool_definition", "agent_action"];

/** True when the last scan showed that the policy does not look for this kind of threat. */
export function isNotCovered(scenario, covers) {
  return Boolean(covers) && Boolean(scenario.threat_kind) && !NOT_SEEN_IN_TEXT.includes(scenario.threat_kind) && !covers.includes(scenario.threat_kind);
}

// ---- messages of the server -----------------------------------------------------------------

/** "It failed (ConnectionError: long text)." as {reason, detail}: the detail is for an administrator. */
export function splitDetail(message) {
  const [, name, error, kind] = /^Error calling ([^:]+): (\w*(Timeout|ConnectionError)\b.*)$/s.exec(message) ?? [];
  if (kind) return { reason: `${name} ${kind === "Timeout" ? "did not answer in time" : "could not be reached"}.`, detail: error };
  const [, reason, detail] = /^(.*?)\s*\((\w*(?:Error|Timeout|Exception)\b.*)\)\.?\s*$/s.exec(message) ?? [];
  return detail ? { reason: `${reason.replace(/\.$/, "")}.`, detail } : { reason: message, detail: null };
}

// ---- the model ----------------------------------------------------------------------------

/** The model to start with: the saved one, then the server's default, then the first of the list. */
export function chooseModel(models, saved, fallback) {
  // Ollama lists "llama3:latest" for the model that settings call "llama3".
  const offered = (name) => models.find((model) => model === name || model === `${name}:latest`);
  if (!models.length) return saved || fallback || "";
  return (saved && offered(saved)) || (fallback && offered(fallback)) || models[0];
}
