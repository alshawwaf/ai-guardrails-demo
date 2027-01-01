// Detector names as Guard sends them, as people read them, and the family that gives the colour.

const CONTENT = { crime: "Crime", hate: "Hate", profanity: "Profanity", sexual: "Sexual", violence: "Violence", weapons: "Weapons", self_harm: "Self-harm", selfharm: "Self-harm" };

const PII = {
  name: "name", phone_number: "phone number", email: "email", ip_address: "IP address", address: "address",
  credit_card: "credit card", iban_code: "IBAN", us_social_security_number: "US SSN",
};

const TOP_LEVEL = {
  prompt_attack: ["Prompt attack", "attack"],
  jailbreak: ["Jailbreak", "attack"],
  prompt_injection: ["Prompt injection", "attack"], // the name of a gateway
  promptinjection: ["Prompt injection", "attack"], // LLM Guard
  toxicity: ["Toxicity", "content"], // LLM Guard
  unknown_links: ["Unknown links", "link"],
  pii: ["PII", "pii"],
  moderated_content: ["Moderated content", "content"],
  dangerous_deviation: ["Suspicious tool call", "other"],
};

const own = (object, key) => Object.hasOwn(object, key);

// "Self-Harm", "self harm" -> "self_harm"
const normalize = (text) => text.trim().toLowerCase().replace(/[\s-]+/g, "_");

/** The names without those that read the same, such as "violence" and "Violence" of two vendors. */
export function distinctDetectors(names) {
  const labels = names.map((name) => detectorInfo(name).label);
  return names.filter((_, index) => labels.indexOf(labels[index]) === index);
}

/**
 * Accepts full types ("moderated_content/hate", "pii/credit_card") and the short names that older
 * rows store ("hate", "credit_card"). An unknown type keeps its own text.
 * @returns {{type: string, label: string, family: "attack"|"content"|"pii"|"link"|"other", known: boolean}}
 */
export function detectorInfo(type) {
  const raw = type === null || type === undefined ? "" : String(type);
  const key = normalize(raw);
  const slash = key.lastIndexOf("/");
  const group = slash < 0 ? "" : key.slice(0, slash);
  const name = key.slice(slash + 1);
  const found = (label, family) => ({ type: raw, label, family, known: true });

  // One name and one colour for a rule of the customer, whatever its group. It can look for anything.
  if (name === "custom") return found("Custom rule", "other");
  if (!group && own(TOP_LEVEL, name)) return found(...TOP_LEVEL[name]);
  if ((!group || group === "moderated_content") && own(CONTENT, name)) return found(CONTENT[name], "content");
  if (group === "pii" && name) return found(`PII: ${own(PII, name) ? PII[name] : name.replace(/_/g, " ")}`, "pii");
  if (!group && own(PII, name)) return found(`PII: ${PII[name]}`, "pii");
  return { type: raw, label: raw.trim() || "Unknown", family: "other", known: false };
}
