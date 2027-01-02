// What a vendor said in a benchmark, as words and a colour. One table for the Benchmark page,
// the quick view in Logs and the page of a run.

const LOOKS = Object.freeze({
  pending: { label: "Waiting", tone: "neutral", icon: "off" },
  running: { label: "Scanning", tone: "info", icon: "refresh" },
  detected: { label: "Threat detected", tone: "bad", icon: "alert" },
  // Neutral: whether it is good to find nothing depends on the text.
  passed: { label: "Nothing found", tone: "neutral", icon: "search" },
  not_covered: { label: "Not covered", tone: "neutral", icon: "off" },
  failed: { label: "Failed", tone: "warn", icon: "error", failed: true },
  not_run: { label: "Not run", tone: "neutral", icon: "off" },
  not_set_up: { label: "Not set up", tone: "neutral", icon: "plug" },
});

export const UNKNOWN_LOOK = Object.freeze({ label: "Unknown", tone: "warn", icon: "help", failed: true });

/** How the state of a vendor is shown. An unknown state is never shown as "nothing found". */
export const vendorLook = (state) => (Object.hasOwn(LOOKS, String(state)) ? LOOKS[state] : UNKNOWN_LOOK);
