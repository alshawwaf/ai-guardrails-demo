// The messages of the server about a failure, taken apart for a reader.

const asSentence = (text) => text.replace(/([^.?!])$/, "$1.");

/**
 * "It failed (ConnectionError: long text)." as {reason, detail}: the reason is for everybody, the
 * detail for an administrator. detail is null when there is none.
 */
export function splitDetail(message) {
  const text = String(message ?? "").trim();
  const [, name, error, kind] = /^Error calling ([^:]+): (\w*(Timeout|ConnectionError)\b.*)$/s.exec(text) ?? [];
  if (kind) return { reason: `${name} ${kind === "Timeout" ? "did not answer in time" : "could not be reached"}.`, detail: error };
  const [, reason, detail] = /^(.*?)\s*\((\w*(?:Error|Timeout|Exception)\b.*)\)\.?$/s.exec(text) ?? [];
  return { reason: asSentence(reason ?? text), detail: detail ?? null };
}
