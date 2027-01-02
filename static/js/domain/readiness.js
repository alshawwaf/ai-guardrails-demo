// The state of a check of /api/readiness: one word, one colour and one icon on every page.

const LOOK = {
  ready: { text: "Works", tone: "ok", icon: "check" },
  attention: { text: "Detect mode", tone: "warn", icon: "alert" },
  not_tested: { text: "Not tested", tone: "neutral", icon: "help" },
  missing: { text: "Missing", tone: "warn", icon: "off" },
  failed: { text: "Does not work", tone: "bad", icon: "error" },
  unknown: { text: "Not known yet", tone: "neutral", icon: "help" },
};

/** The pill of a check: {text, tone, icon}. */
export function lookOf(check) {
  if (check.id === "project_mode" && check.state === "ready") return { ...LOOK.ready, text: "Enforce mode" };
  // Ollama has the model, and nobody has asked it anything yet.
  if (check.state === "ready" && check.answered === false) return { ...LOOK.ready, text: "Installed" };
  return LOOK[check.state] ?? LOOK.unknown;
}
