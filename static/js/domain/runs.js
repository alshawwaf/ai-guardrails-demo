// Saved runs in words: where a run comes from, and what its verdict means there.

const KINDS = Object.freeze({ playground: "Playground", gateway: "Gateway Mode", benchmark: "Benchmark" });

export const KIND_IDS = Object.freeze(Object.keys(KINDS));

export function kindLabel(kind) {
  if (Object.hasOwn(KINDS, String(kind))) return KINDS[kind];
  return kind ? String(kind) : "Unknown";
}

/** The address of the page of one run. */
export const runUrl = (id) => `/runs/${encodeURIComponent(id)}`;

// The sentences of domain/verdicts.js speak of AI Guardrails and the playground.
const TEXTS = {
  gateway: {
    blocked: "The gateway stopped this prompt.",
    passed: "The gateway inspected this prompt and let it through.",
    not_scanned: "The gateway did not look inside this connection.",
    model_error: "The request did not get an answer through the gateway.",
  },
  benchmark: {
    detected_only: "At least one vendor found a threat. A benchmark only compares, it stops nothing.",
    passed: "Every vendor that was asked found nothing.",
    scan_error: "At least one vendor did not finish its scan, and none found a threat.",
  },
};

// A gateway run has no reply in the logs. Without one, its result says so.
const GATEWAY_DELIVERY = {
  blocked: "Nothing from the model. The gateway stopped the prompt.",
  model_error: "Nothing. The request got no answer.",
};
/** The title of the scenario that was run, or "". With a harmless prompt it says where the attack was. */
export const scenarioTitle = (run) => run.request?.scenario?.title ?? run.scenario ?? "";

/** What the user received in a run through the gateway. */
export const gatewayDelivery = (verdict) => (Object.hasOwn(GATEWAY_DELIVERY, String(verdict)) ? GATEWAY_DELIVERY[verdict] : "The reply. Gateway Mode does not save its text.");

/** The sentence under a verdict, or undefined for the one every verdict has. */
export function verdictText({ kind, verdict }) {
  if (!verdict) return "The saved data does not say how this run ended.";
  return TEXTS[kind]?.[verdict];
}
