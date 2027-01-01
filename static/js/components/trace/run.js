// The right view for any trace: the steps of an agent, or the path of one prompt.

import { createAgentView } from "./agent.js";
import { createTraceView } from "./view.js";

/** @returns {{element: HTMLElement, stop: () => void}} */
export const createRunView = (trace, options) => (trace.mode === "agent" ? createAgentView(trace, options) : createTraceView(trace, options));
