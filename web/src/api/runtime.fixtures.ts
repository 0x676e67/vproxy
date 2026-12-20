import type { DrainRequest, RuntimePhase, RuntimeStatus } from "./runtime";
import { LOCAL, PEER, JOB } from "./client.fixtures";
export const RUNTIME = "MDEyMzQ1Njc4OTo7PD0-Pw";
export const drainFixture = (remote = false): DrainRequest => ({
  expected_node_id: remote ? PEER : LOCAL,
  expected_epoch: "2",
  expected_revision: "9",
  runtime_id: RUNTIME,
  request_id: JOB,
});
export const runtimeFixture = (
  remote = false,
  phase: RuntimePhase = "serving",
  {
    request,
    active_operations = "3",
  }: { request?: DrainRequest; active_operations?: string } = {},
): RuntimeStatus => ({
  node_id: remote ? PEER : LOCAL,
  ownership: {
    controller_node_id: remote ? LOCAL : null,
    epoch: "2",
  },
  saved_revision: "9",
  durable_applied_revision: "9",
  running: phase === "serving" || phase === "draining",
  can_resume: phase === "serving",
  saved_accepting: false,
  runtime: {
    runtime_id: RUNTIME,
    active_operations,
    ...(phase === "serving"
      ? { phase, request: null }
      : { phase, request: request ?? drainFixture(remote) }),
  },
});
