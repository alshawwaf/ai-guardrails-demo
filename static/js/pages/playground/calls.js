// The calls of the playground to the app.

import { api } from "../../core/api.js";

export const loadLibrary = () => api.get("/api/scenarios");
export const loadReadiness = () => api.get("/api/readiness");
export const loadProviders = () => api.get("/api/providers");
export const loadSamples = async () => (await api.get("/api/samples")).samples;
export const loadSample = (id) => api.get(`/api/samples/${encodeURIComponent(id)}`);

export const loadModels = async (provider, { refresh = false, signal } = {}) =>
  (await api.get("/api/providers/models", { params: { provider, refresh: refresh ? 1 : null }, signal }))[provider];

/** A failed test is an ApiError with HTTP 200 and the reason as its message. */
export const testService = (service, model = null) => api.post("/api/settings/test", { service, ...(model ? { model } : {}) });

/** One run. A failed scan is HTTP 502 and still has a trace, so it is a result and not an error. */
export async function analyze(body, signal) {
  try {
    return await api.post("/api/analyze", body, { signal });
  } catch (error) {
    if (error.data?.trace) return error.data;
    throw error;
  }
}
