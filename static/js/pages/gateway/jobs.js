// Follow a job of the server until it ends. A job goes on when the page loses its connection, so
// the page never gives up: it says that the connection is lost and asks again.

import { sleep } from "../../core/poll.js";
import { get } from "./api.js";

const POLL_MS = 1000;
const RETRY_MS = [1000, 2000, 5000, 10000];

const mustStop = (error) => error.status === 404 || error.status === 401;

/**
 * @param {string} id
 * @param {{onUpdate?: (job: object) => void, onConnection?: (isConnected: boolean) => void,
 *          read?: (id: string) => Promise<object>, wait?: (ms: number) => Promise<void>}} options
 * @returns {Promise<object>} the finished job. Throws only when the console no longer knows the job.
 */
export async function followJob(id, { onUpdate, onConnection, read = readJob, wait = sleep } = {}) {
  let failures = 0;
  for (;;) {
    let job = null;
    try {
      job = await read(id);
    } catch (error) {
      if (mustStop(error)) throw error;
      if (failures === 0) onConnection?.(false);
      await wait(RETRY_MS[Math.min(failures, RETRY_MS.length - 1)]);
      failures += 1;
      continue;
    }
    if (failures > 0) onConnection?.(true);
    failures = 0;
    onUpdate?.(job);
    if (job.status !== "running") return job;
    await wait(POLL_MS);
  }
}

const readJob = (id) => get(`jobs/${encodeURIComponent(id)}`);

/** The running job that a refused request names ("another job is running"), or null. */
export function jobInTheWay(error) {
  const detail = error && error.detail;
  return detail && detail.code === "web.job_running" && detail.details ? detail.details.job || null : null;
}
