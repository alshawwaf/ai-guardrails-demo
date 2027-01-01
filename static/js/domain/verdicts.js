// The seven verdicts a run can have. The server decides which one applies; this file only says
// how each one is shown. Brand magenta is never used for a verdict.

const VERDICTS = Object.freeze({
  blocked: { label: "Blocked", tone: "bad", icon: "blocked", text: "AI Guardrails stopped this run." },
  masked: { label: "Masked", tone: "info", icon: "masked", text: "Sensitive data was replaced before it went on." },
  detected_only: {
    label: "Detected, not blocked", tone: "warn", icon: "alert",
    text: "AI Guardrails found a threat. The project is in Detect mode, so nothing was stopped.",
  },
  passed: { label: "Passed", tone: "ok", icon: "check", text: "Every scan that was turned on ran and found nothing." },
  not_scanned: { label: "Not scanned", tone: "neutral", icon: "off", text: "No scan was turned on for this run." },
  scan_error: {
    label: "Scan failed", tone: "warn", icon: "error", failed: true,
    text: "The scan did not finish, so the run was stopped.",
  },
  model_error: { label: "Model error", tone: "warn", icon: "plug", failed: true, text: "The model did not answer." },
});

const UNKNOWN = Object.freeze({
  id: "unknown", label: "Unknown result", tone: "warn", icon: "help", failed: true, known: false,
  text: "This version of the page does not know this result.",
});

export const VERDICT_IDS = Object.freeze(Object.keys(VERDICTS));

/**
 * How to show a verdict. An unknown or missing one is shown as unknown, never as passed.
 * @returns {{id: string, label: string, tone: string, icon: string, text: string, failed: boolean, known: boolean}}
 */
export function verdictInfo(id) {
  if (!Object.hasOwn(VERDICTS, String(id))) return UNKNOWN;
  return { id, failed: false, known: true, ...VERDICTS[id] };
}
