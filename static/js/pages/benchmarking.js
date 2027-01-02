// Benchmark: the same input for several vendors. The server runs the scans as a job, and the
// page follows it. The parts are in the folder benchmarking/.

import { toast } from "../components/toast.js";
import { api, isSignedOut, messageOf } from "../core/api.js";
import { qs } from "../core/dom.js";
import { createCompose } from "./benchmarking/compose.js";
import { createHistory } from "./benchmarking/history.js";
import { openModels } from "./benchmarking/models.js";
import { createResult } from "./benchmarking/result.js";
import { createVendors } from "./benchmarking/vendors.js";

export async function init() {
  const vendors = createVendors(qs("#vendors"), {
    onChange: () => compose.update(),
    openModels: () => openModels({ onClose: () => vendors.load() }),
  });
  const compose = createCompose({ vendors, onRun: (body) => attempt(() => run(body)), onShowRunning: () => attempt(() => result.openRunning()) });
  const result = createResult({ vendors, scenario: compose.scenario, onState: setRunning });
  const history = createHistory({ onOpen: (id) => attempt(() => result.open(id)), onCleared: result.close });

  function setRunning(on, elsewhere = false) {
    compose.setRunning(on, elsewhere);
    history.setRunning(on);
    if (!on) history.load();
  }
  async function run(body) {
    try {
      const job = await api.post("/api/benchmark/runs", body);
      result.start(job);
      if (job.state !== "running") history.load();
    } catch (error) {
      if (error.status !== 409) throw error;
      // Started in another tab, or by somebody else. Shown here, it can also be stopped here.
      const saved = await history.load();
      if (!saved?.running) throw error;
      await result.open(saved.running);
      toast("Another comparison is running. This is it. Yours was not started.", "warning");
    }
  }

  // The result needs the names of the vendors and the scenarios.
  const [, , saved] = await Promise.all([vendors.load(), compose.load(), history.load()]);
  const wanted = saved?.running || new URLSearchParams(window.location.search).get("run");
  if (wanted) await attempt(() => result.open(wanted, { move: false }));
}

/** Do something for the user, and say so when it fails. */
async function attempt(task) {
  try {
    await task();
  } catch (error) {
    if (!isSignedOut(error)) toast(messageOf(error), "error");
  }
}
