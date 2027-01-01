// What a plan says about its steps. Only functions from data to words, so that tests can read them.

import { changeKind, sentence } from "./words.js";

const OBJECT_TYPES = { host: "Host", "threat-profile": "Threat profile", "threat-rule": "Threat rule", "https-rule": "HTTPS Inspection rule", "simple-gateway": "Gateway", "simple-cluster": "Cluster" };

/** The object that a step writes: {type, name}, or null when it writes none that has a name. */
export function stepSubject(step) {
  const type = OBJECT_TYPES[String(step.command || "").replace(/^(add|set|delete)-/, "")];
  const name = (step.display_payload || {}).name;
  return type && name ? { type, name } : null;
}

export const settingName = (key) => sentence(key.replace(/[-_]/g, " ").replace(/\bai\b/g, "AI").replace(/\bapi\b/g, "API").replace(/\bip\b/g, "IP").replace(/\bid\b/g, "ID").replace(/\bips\b/g, "IPS").replace(/\bhttps\b/g, "HTTPS"));

/** A value as the user reads it. */
export function settingValue(value) {
  if (value === null || value === undefined) return "Not known";
  if (value === true) return "On";
  if (value === false) return "Off";
  if (Array.isArray(value)) return value.join(", ") || "None";
  return typeof value === "object" ? settingRows(value).map(([name, text]) => `${name}: ${text}`).join(", ") : String(value) || "Empty";
}

/** The settings of a payload as [name, value]. The name of the object is its title already. */
export function settingRows(payload) {
  return Object.entries(payload || {}).flatMap(([key, value]) => {
    if (key === "name" || value === null || value === undefined) return [];
    if (typeof value === "object" && !Array.isArray(value)) return settingRows(value);
    return [[settingName(key), settingValue(value)]];
  });
}

function placeOf(step, plan) {
  const { id } = changeKind(step);
  if (id === "manual") return "You do this by hand";
  if (id === "script") return `Run on the gateway ${plan.gateway}`;
  if (step.kind === "publish" || step.kind === "install") return "Then make the changes active";
  return `Written on the management server ${[plan.server, plan.domain].filter(Boolean).join(", ")}`;
}

/** The steps in the order in which they run, grouped by where they happen. */
export function planGroups(plan) {
  const groups = [];
  for (const step of plan.steps || []) {
    const title = placeOf(step, plan);
    if (groups.length && groups[groups.length - 1].title === title) groups[groups.length - 1].steps.push(step);
    else groups.push({ title, steps: [step] });
  }
  return groups;
}

/** What the approval button does, with the name of the gateway. */
export const approveLabel = (plan) => (plan.consent.installs ? `Approve and install on ${plan.gateway}` : "Approve and publish, do not install");
