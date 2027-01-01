// Calls to /gateway/api. A failed call throws a GatewayError with the server's five fields in
// `detail` (what, server_said, why, fix, state), so that every page shows errors the same way.

import { ApiError, api, isAbort } from "../../core/api.js";

const READ_TIMEOUT_MS = 20000; // a read that takes longer counts as a lost connection
const WRITE_TIMEOUT_MS = 180000; // long: building a plan or a login can take a slow server a minute
const PROXY_FAILURES = [502, 503, 504];

const LOST = {
  read: {
    what: "The page lost its connection to the console",
    why: "The app may be restarting, or the network between this browser and the app is down.",
    fix: ["Check that the app is running, then reload the page"],
    state: "Reading the state changes nothing.",
  },
  write: {
    what: "The console did not answer",
    why: "The connection ended before an answer arrived. The request may have arrived.",
    fix: ["Reload the page to see what the console did before you send this again"],
    state: "It is not known if anything was changed.",
  },
};

export class GatewayError extends Error {
  /** @param {{what: string}} detail @param {number} status HTTP status, 0 when nobody answered */
  constructor(detail, status = 0) {
    super(detail.what);
    this.name = "GatewayError";
    this.status = status;
    this.detail = detail;
  }

  /** True when nobody knows if the request arrived. */
  get isLost() {
    return this.status === 0;
  }
}

/** The five fields of whatever was thrown or sent. */
export function errorDetail(error) {
  if (error instanceof GatewayError) return error.detail;
  if (error instanceof Error) return { what: error.message || "Something went wrong" };
  return error && error.what ? error : { what: "Something went wrong" };
}

/** Turn a failure of core/api.js into a GatewayError. `method` decides what is known. */
export function asGatewayError(error, method) {
  if (!(error instanceof ApiError)) return error;
  const unanswered = error.status === 0 || (PROXY_FAILURES.includes(error.status) && !error.data);
  if (unanswered) return new GatewayError(LOST[method === "GET" ? "read" : "write"], 0);
  const sent = error.data && error.data.error;
  return new GatewayError(sent && sent.what ? sent : { what: error.message }, error.status);
}

let base = "/gateway/api/";
export const setApiBase = (url) => { base = url || base; };

async function call(method, run) {
  try {
    return await run();
  } catch (error) {
    if (isAbort(error)) throw error;
    throw asGatewayError(error, method);
  }
}

export const get = (path, params) =>
  call("GET", () => api.get(base + path, { params, signal: AbortSignal.timeout(READ_TIMEOUT_MS) }));
export const post = (path, body = {}) => call("POST", () => api.post(base + path, body, { signal: AbortSignal.timeout(WRITE_TIMEOUT_MS) }));
