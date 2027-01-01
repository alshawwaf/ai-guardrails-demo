// Start something that can change the policy (an approved plan, a rollback) and follow it to its end.
// The user may only try again after the server has said what happened to the last attempt.

import { toast } from "../../components/toast.js";
import { sleep } from "../../core/poll.js";
import { post } from "./api.js";
import { jobInTheWay } from "./jobs.js";
import { currentStatus, refreshStatus } from "./state.js";

const STATUS_RETRY_MS = 3000;

const isApplyOf = (job, plan) => Boolean(job) && job.kind === "apply" && (job.target || {}).plan_id === plan.plan_id;
const isRollbackOf = (job, rollbackId) => Boolean(job) && job.kind === "rollback" && (job.target || {}).rollback_id === rollbackId;

/** The job of this plan that the server knows about, or null. */
export const jobOfPlan = (status, plan) => (isApplyOf(status.job, plan) ? status.job : null);

/** The job that is changing the policy right now, or null. */
export const runningChange = (status) => (status.job && status.job.status === "running" && status.job.may_change ? status.job : null);

/** Ask for the status until the server answers. */
async function statusForSure() {
  for (;;) {
    try {
      return await refreshStatus();
    } catch (error) {
      if (error.status === 401) throw error;
      await sleep(STATUS_RETRY_MS);
    }
  }
}

async function start(path, body, isOwn) {
  const before = (currentStatus().job || {}).id;
  try {
    return (await post(path, body)).job.id;
  } catch (error) {
    if (error.isLost) toast("The console did not answer. Checking what it did.", "warning");
    const { job } = await statusForSure();
    const running = jobInTheWay(error);
    if (isOwn(running)) return running.id;
    if (isOwn(job) && job.id !== before) return job.id;
    throw error;
  }
}

/** Follow a change that the server runs. The last status is current afterwards. */
export async function followChange(jobId, progress) {
  let job = null;
  let error = null;
  try {
    job = await progress.follow(jobId);
  } catch (failure) {
    error = failure;
  }
  await statusForSure();
  return { started: true, job, error };
}

async function startAndFollow(path, body, isOwn, progress, onStart) {
  let jobId;
  try {
    jobId = await start(path, body, isOwn);
  } catch (error) {
    return { started: false, job: null, error };
  }
  onStart();
  return followChange(jobId, progress);
}

/**
 * @param {object} plan
 * @param {object} body the approval
 * @param {{follow: (jobId: string) => Promise<object>}} progress
 * @param {() => void} onStart called when the server runs the change
 * @returns {Promise<{started: boolean, job: object|null, error: *}>} job null: how it ended is not known
 */
export const applyPlan = (plan, body, progress, onStart) =>
  startAndFollow("apply", body, (job) => isApplyOf(job, plan), progress, onStart);

export const rollBack = (rollbackId, { install }, progress, onStart) =>
  startAndFollow("rollback", { rollback_id: rollbackId, install, acknowledge: true }, (job) => isRollbackOf(job, rollbackId), progress, onStart);
