// Helpers of the pages that are not rebuilt yet. New code uses core/, domain/ and components/.

import { ApiError, redirectToLogin } from "../core/api.js";
import { detectorInfo } from "../domain/detectors.js";
import { toast } from "../components/toast.js";

/**
 * Escape a value for safe interpolation into HTML text or a quoted attribute.
 * Escapes & < > " ' and backtick. null/undefined become "".
 * Prefer textContent / DOM construction; use this only where a string of
 * markup is unavoidable.
 * @param {*} value
 * @returns {string}
 */
export function escapeHtml(value) {
  return String(value == null ? "" : value).replace(/[&<>"'`]/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "`": "&#96;",
  }[c]));
}

/** Display label of a detector type. */
export const getDetectorLabel = (type) => detectorInfo(type).label;

/** Colour of a detector type: always a design token, never the input. */
export function getAttackColor(type) {
  return getComputedStyle(document.documentElement).getPropertyValue(`--det-${detectorInfo(type).family}`).trim();
}

/** A detector tag. Text only; the colour comes from the detector family. */
export { detectorTag as createDetectorBadge } from "../components/status.js";

// ---- Small DOM helpers ------------------------------------------------------
const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Build an SVG element from a static shape list, without innerHTML.
 * @param {Array<[string, Object]>} shapes - e.g. [["path", {d: "M5 13l4 4L19 7"}]]
 * @param {Object} attrs - attributes for the <svg> (viewBox defaults to 0 0 24 24)
 * @returns {SVGSVGElement}
 */
export function createSvg(shapes, attrs = {}) {
  const svg = document.createElementNS(SVG_NS, "svg");
  const all = { viewBox: "0 0 24 24", ...attrs };
  Object.keys(all).forEach((k) => svg.setAttribute(k, String(all[k])));
  (shapes || []).forEach(([tag, a]) => {
    const el = document.createElementNS(SVG_NS, tag);
    Object.keys(a || {}).forEach((k) => el.setAttribute(k, String(a[k])));
    svg.appendChild(el);
  });
  return svg;
}

// ---- API calls ---------------------------------------------------------------

/** Thrown by apiFetch when the session has ended (HTTP 401); the page is leaving. */
export class SignInRequiredError extends ApiError {
  constructor() {
    super(401, "Your session has ended. Sign in again.");
    this.name = "SignInRequiredError";
  }
}

/** fetch() for the app's own routes. Goes to the sign-in page on a 401; callers check response.ok. */
export async function apiFetch(url, options) {
  const response = await fetch(url, options);
  if (response.status === 401) {
    redirectToLogin();
    throw new SignInRequiredError();
  }
  return response;
}

/**
 * Set loading state on a button
 * @param {boolean} isLoading - Whether to show loading state
 * @param {HTMLElement} btn - The button element
 */
export function setLoading(isLoading, btn) {
  if (!btn) return;

  const btnText = btn.querySelector(".btn-text");
  const loader = btn.querySelector(".loader");

  if (isLoading) {
    btn.disabled = true;
    if (btnText) btnText.style.opacity = "0";
    if (loader) loader.classList.remove("hidden");
  } else {
    btn.disabled = false;
    if (btnText) btnText.style.opacity = "1";
    if (loader) loader.classList.add("hidden");
  }
}

/** Show a message. type: 'error', 'success', 'warning' or 'info' */
export const showNotification = (message, type = "info") => toast(message, type);
