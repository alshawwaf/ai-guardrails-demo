// The calls of the playground to the app.

import { api } from "../../core/api.js";

const MODEL_LIST_MS = 60000; // the server asks the provider, which can be slow

export const loadLibrary = () => api.get("/api/scenarios");
export const loadReadiness = (signal) => api.get("/api/readiness", { signal });
export const loadProviders = () => api.get("/api/providers");
export const loadSamples = async () => (await api.get("/api/samples")).samples;
export const loadSample = (id) => api.get(`/api/samples/${encodeURIComponent(id)}`);

export const loadModels = async (provider, { refresh = false, signal } = {}) =>
  (await api.get("/api/providers/models", { params: { provider, refresh: refresh ? 1 : null }, signal, ms: MODEL_LIST_MS }))[provider];

/** A failed test is an ApiError with HTTP 200 and the reason as its message. */
export const testService = (service, model = null) => api.post("/api/settings/test", { service, ...(model ? { model } : {}) });

export const loadWalkthroughs = () => api.get("/api/agent/walkthroughs");

/** The batches of Run all. The list names them, newest first; one batch has all its items. */
export const loadBatches = async () => (await api.get("/api/scenarios/runs")).batches;
export const loadBatch = (id, signal) => api.get(`/api/scenarios/runs/${encodeURIComponent(id)}`, { signal });
export const startBatch = () => api.post("/api/scenarios/runs", { scenarios: "all", mode: "scan_only" });
/** @param {"pause"|"resume"|"cancel"} change */
export const changeBatch = (id, change) => api.post(`/api/scenarios/runs/${encodeURIComponent(id)}/${change}`);
export const loadRun = (id) => api.get(`/api/runs/${encodeURIComponent(id)}`);

/** Both sides of a comparison: the same input without any scan, and with both. */
export const compare = (body, signal) => api.post("/api/analyze/compare", body, { signal });

/** One run. A failed scan is HTTP 502 and still has a trace, so it is a result and not an error. */
async function traced(path, body, signal) {
  try {
    return await api.post(path, body, { signal });
  } catch (error) {
    if (error.data?.trace) return error.data;
    throw error;
  }
}
export const analyze = (body, signal) => traced("/api/analyze", body, signal);

/** Let the scripted agent take its steps. @param {{protected: boolean, after_block: "stop"|"continue"}} options */
export const runAgent = (id, options, signal) => traced(`/api/agent/walkthroughs/${encodeURIComponent(id)}/run`, options, signal);
