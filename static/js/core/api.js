// The one way to call this app's API. A call returns the data or throws an ApiError.
//
//   const data = await api.get("/api/logs", { params: { page: 2 }, signal });
//   const run = await api.post("/api/analyze", { prompt });
//
// An aborted call throws the browser's AbortError (see isAbort). A GET gives up after 20 seconds;
// `ms` changes that. A change or a run has no limit: nobody would know whether it happened.

import { withinTime } from "./patience.js";

export class ApiError extends Error {
  /**
   * @param {number} status HTTP status, 0 when the server did not answer
   * @param {string} message a sentence that can be shown to the user
   * @param {*} data the parsed body, null when it was not JSON
   */
  constructor(status, message, data = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

export const isAbort = (error) => Boolean(error) && error.name === "AbortError";

/** True for the error that is thrown while the browser is already on its way to the sign-in page. */
export const isSignedOut = (error) => error instanceof ApiError && error.status === 401;

/** The words for a failure on a page. A mistake in the page itself has none that help a reader. */
export function messageOf(error) {
  if (error instanceof ApiError) return error.message;
  console.error(error);
  return "A part of this page failed. Reload it.";
}

let leaving = false;

/** Go to the sign-in page, once, however many calls fail. Sign-in comes back to this page. */
export function redirectToLogin() {
  if (leaving) return;
  leaving = true;
  const { pathname, search, hash } = window.location;
  window.location.assign(`/login?${new URLSearchParams({ ended: "1", next: `${pathname}${search}${hash}` })}`);
}

function buildUrl(path, params) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== null && value !== undefined && value !== "") query.append(key, value);
  }
  const text = query.toString();
  return text ? `${path}${path.includes("?") ? "&" : "?"}${text}` : path;
}

const STATUS_TEXT = {
  403: "The server refused this request. Reload the page and try again.",
  404: "The server does not know this address.",
  413: "This is too long for the server. Shorten it and try again.",
  429: "Too many requests. Wait a minute and try again.",
  502: "The server could not reach another service. Try again.",
  503: "The server is not ready. Try again in a minute.",
  504: "The server took too long to answer. Try again.",
};

/** The message for a failed answer: the server's own words, or a sentence for the status. */
export function errorMessage(status, data) {
  const error = data && typeof data === "object" ? data.error : null;
  const candidates = [error, error && (error.message || error.what || error.error), data && data.message];
  const said = candidates.find((text) => typeof text === "string" && text.trim());
  return said || STATUS_TEXT[status] || `The request failed (HTTP ${status}). Try again.`;
}

async function readBody(response) {
  const text = await response.text();
  if (!text.trim()) return { json: true, data: null };
  try {
    return { json: true, data: JSON.parse(text) };
  } catch {
    return { json: false, data: null }; // for example the HTML error page of a proxy
  }
}

async function request(method, path, { body, params, signal } = {}) {
  const options = { method, signal, credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } };
  if (method !== "GET") {
    // The server only accepts changes that come as JSON from the same origin.
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body ?? {});
  }

  let response;
  let answer;
  try {
    response = await fetch(buildUrl(path, params), options);
    answer = await readBody(response);
  } catch (error) {
    if (isAbort(error)) throw error;
    throw new ApiError(0, "The app did not answer. Check that it is running, then try again.");
  }

  if (response.status === 401) {
    redirectToLogin();
    throw new ApiError(401, "Your session has ended. Sign in again.", answer.data);
  }
  if (!response.ok || (answer.data && answer.data.ok === false)) {
    throw new ApiError(response.status, errorMessage(response.status, answer.data), answer.data);
  }
  if (!answer.json) {
    throw new ApiError(response.status, "The server sent an answer this page cannot read. Reload the page and try again.");
  }
  return answer.data;
}

export const api = Object.freeze({
  get: (path, { ms, signal, ...options } = {}) => withinTime((limited) => request("GET", path, { ...options, signal: limited }), { signal, ms }),
  post: (path, body, options) => request("POST", path, { ...options, body }),
  delete: (path, body, options) => request("DELETE", path, { ...options, body }),
});
