// Requests that never end. A browser waits for minutes, and a page that refreshes itself would
// show old numbers all that time as if they were new.

/**
 * Run a request, and give up when there is no answer in time. It then throws the ApiError of an
 * app that does not answer.
 * @param {(signal: AbortSignal) => Promise} task passes the signal on to api.get()
 * @param {{signal?: AbortSignal, ms?: number}} options signal: stops the request for another reason
 */
export async function withinTime(task, { signal, ms = 20000 } = {}) {
  const late = new AbortController();
  const timer = setTimeout(() => late.abort(new DOMException("No answer in time", "TimeoutError")), ms);
  try {
    return await task(signal ? AbortSignal.any([signal, late.signal]) : late.signal);
  } finally {
    clearTimeout(timer);
  }
}
