// Benchmark: the same input for several vendors. The server runs the scans as a job, and the
// page follows it. The parts are in the folder benchmarking/.

import { toast } from "../components/toast.js";
import { api, isSignedOut } from "../core/api.js";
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
  const compose = createCompose({ vendors, onRun: run });
  const result = createResult({ vendors, scenario: compose.scenario, onState: setRunning });
  const history = createHistory({ onOpen: open, onCleared: result.close });

  function setRunning(on) {
    compose.setRunning(on);
    history.setRunning(on);
    if (!on) history.load();
  }
  async function run(body) {
    try {
      result.start(await api.post("/api/benchmark/runs", body));
    } catch (error) {
      if (!isSignedOut(error)) toast(error.message, "error");
    }
  }
  async function open(id, options) {
    try {
      await result.open(id, options);
    } catch (error) {
      if (!isSignedOut(error)) toast(error.message, "error");
    }
  }

  // The result needs the names of the vendors and the scenarios.
  const [, , saved] = await Promise.all([vendors.load(), compose.load(), history.load()]);
  const wanted = saved?.running || new URLSearchParams(window.location.search).get("run");
  if (wanted) await open(wanted, { move: false });
}
