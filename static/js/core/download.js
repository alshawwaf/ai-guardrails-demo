// Saving a file. downloadFile() is for one the API makes: it goes through fetch, so that a refusal
// can be shown; a plain download link would leave the reader with a broken file or with nothing.

import { ApiError, errorMessage, redirectToLogin } from "./api.js";

/** The file name of a Content-Disposition header, or the fallback. */
export function fileNameOf(header, fallback) {
  return /filename="([^"\\/]+)"/.exec(header || "")?.[1] || fallback;
}

/** Save a Blob under this name. */
export function saveFile(name, blob) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  // The browser reads the file after the click. A minute is enough to start with it.
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

/**
 * @param {string} path
 * @param {{params?: object, fallbackName: string}} options
 * @returns {Promise<string>} the name of the saved file. Throws an ApiError.
 */
export async function downloadFile(path, { params = {}, fallbackName }) {
  const query = new URLSearchParams(params).toString();
  let response;
  let file;
  try {
    response = await fetch(query ? `${path}?${query}` : path, { credentials: "same-origin", cache: "no-store" });
    if (response.ok) file = await response.blob();
  } catch {
    throw new ApiError(0, "The app did not answer, so no file was saved. Check that it is running, then try again.");
  }
  if (response.status === 401) redirectToLogin();
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    throw new ApiError(response.status, errorMessage(response.status, data), data);
  }
  const name = fileNameOf(response.headers.get("Content-Disposition"), fallbackName);
  saveFile(name, file);
  return name;
}
