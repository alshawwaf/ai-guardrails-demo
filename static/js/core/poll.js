// Repeated and overlapping requests.

/**
 * Wrap an async function so that only its newest call counts. A new call aborts the one before.
 * The older call resolves to undefined, so a slow answer can never replace a newer one.
 * @param {(signal: AbortSignal, ...args) => Promise} task
 */
export function latestOnly(task) {
  let current = null;
  const run = async (...args) => {
    current?.abort();
    const mine = new AbortController();
    current = mine;
    try {
      const result = await task(mine.signal, ...args);
      return mine.signal.aborted ? undefined : result;
    } catch (error) {
      if (mine.signal.aborted) return undefined;
      throw error;
    } finally {
      if (current === mine) current = null;
    }
  };
  run.cancel = () => current?.abort();
  return run;
}

/**
 * Call `task` every `interval` ms while the tab is visible, and at once when it comes back.
 * The next wait starts after the task has ended. Errors are the task's own to show.
 * @returns {() => void} stops polling
 */
export function poll(task, interval, { doc = document } = {}) {
  let timer = null;
  let running = false;
  let stopped = false;

  const schedule = () => {
    clearTimeout(timer);
    if (!stopped && !doc.hidden) timer = setTimeout(tick, interval);
  };
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      await task();
    } catch (error) {
      console.error(error);
    } finally {
      running = false;
      schedule();
    }
  };
  const onVisibility = () => {
    clearTimeout(timer);
    if (!stopped && !doc.hidden) tick();
  };
  doc.addEventListener("visibilitychange", onVisibility);
  schedule();
  return () => {
    stopped = true;
    clearTimeout(timer);
    doc.removeEventListener("visibilitychange", onVisibility);
  };
}

/** Wait, or stop waiting when the signal aborts (then it throws an AbortError). */
export function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const stop = () => {
      clearTimeout(timer);
      reject(new DOMException("Stopped", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve();
    }, ms);
    if (signal?.aborted) stop();
    else signal?.addEventListener("abort", stop, { once: true });
  });
}
