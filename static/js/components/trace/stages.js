// The stages of a playground trace for the pipeline component: user, scan, model, scan, and the
// user again, or the app when the model only asked for a tool.

import { isForTheApp } from "./words.js";

const RECEIVED = { delivered: { status: "ok" }, masked: { status: "mask" }, scan_only: { status: "off", badge: "Not part of it" } };

/** @returns {object[]} the last stage follows delivered.reason; anything new is never shown as received */
export function pipelineStages(trace) {
  const forApp = isForTheApp(trace);
  const [inbound, model, outbound] = ["inbound", "model", "outbound"].map((id) => trace.stages.find((stage) => stage.id === id) ?? { status: "unknown" });
  return [
    { id: "input", kind: "user", name: "User", role: "sends the prompt", status: "prompt" },
    { id: "inbound", kind: "guard", name: "Inbound scan", role: "checks the prompt", status: inbound.status, ms: inbound.ms },
    { id: "model", kind: "llm", name: model.provider_name || "Model", role: model.status === "off" ? "not asked" : model.model || "writes the reply", status: model.status, ms: model.ms },
    { id: "outbound", kind: "guard", name: "Outbound scan", role: "checks the reply", status: outbound.status, ms: outbound.ms },
    { id: "delivered", kind: forApp ? "tool" : "user", name: forApp ? "App" : "User", role: forApp ? "receives the tool call" : "receives the reply",
      ...(RECEIVED[trace.delivered?.reason] ?? { status: "skip", badge: forApp ? "No tool call" : "No reply" }) },
  ];
}

/** The same path before the answer is there. Only what is off is known; the rest waits. */
export function plannedStages({ scanInbound, scanOutbound, scanOnly = null, providerName, model }) {
  const wait = (on) => (on ? "waiting" : "off");
  const inbound = scanOnly ? scanOnly === "inbound" : scanInbound;
  const outbound = scanOnly ? scanOnly === "outbound" : scanOutbound;
  return pipelineStages({
    delivered: { reason: scanOnly ? "scan_only" : null },
    stages: [
      { id: "inbound", status: wait(inbound) },
      { id: "model", status: wait(!scanOnly), provider_name: providerName, model },
      { id: "outbound", status: wait(outbound) },
    ],
  }).map((stage) => (stage.id === "delivered" && !scanOnly ? { ...stage, status: "waiting", badge: null } : stage));
}
