// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { ConfigProvider } from "antd";
import { StrictMode, useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ManagementClient } from "../../api/client";
import {
  jsonResponse,
  sessionFixture,
  LOCAL,
  PEER,
  JOB,
  targetFixture,
} from "../../api/client.fixtures";
import { runtimeFixture, RUNTIME } from "../../api/runtime.fixtures";
import type { DrainRequest, RuntimeStatus as Status } from "../../api/runtime";
import { ManagementProvider, useManagement } from "../../auth/context";
import type { SessionController } from "../../auth/session";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import MaintenanceStatus from "./MaintenanceStatus";
import RuntimeStatus from "./RuntimeStatus";

vi.mock("@umijs/max", () => import("../../test/umi"));

let controller: SessionController, remote: boolean, snapshot: Status;
let readStatus: () => Promise<Response>, exactStatus: () => Promise<Response>;
let drain: (body: unknown) => Promise<Response>;
let admission: Response | undefined;
let requests: {
  path: string;
  method: string;
  body: unknown;
  signal: AbortSignal | null;
}[];
const proxyPath = () => `/api/v1${remote ? `/targets/${PEER}` : ""}/proxy`;
const runtimePath = () => `${proxyPath()}/runtime`;
const reads = () =>
  requests.filter(
    (request) => request.path === runtimePath() && request.method === "GET",
  );
const writes = () => requests.filter((request) => request.method === "POST");
beforeEach(() => {
  remote = false;
  admission = undefined;
  snapshot = runtimeFixture();
  requests = [];
  readStatus = async () => jsonResponse(snapshot);
  exactStatus = async () => jsonResponse(snapshot);
  drain = async (body) => {
    const request = (
      remote ? (body as { request: DrainRequest }).request : body
    ) as DrainRequest;
    snapshot = runtimeFixture(remote, "draining", { request });
    return jsonResponse(snapshot, 202);
  };
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const endpoint = String(input),
        method = init?.method ?? "GET",
        body = init?.body ? JSON.parse(init.body as string) : null;
      requests.push({
        path: endpoint,
        method,
        body,
        signal: init?.signal ?? null,
      });
      if (endpoint === "/api/v1/auth/session")
        return jsonResponse(sessionFixture());
      if (endpoint === `/api/v1/targets/${PEER}`)
        return jsonResponse(targetFixture({ revision: "5" }));
      if (endpoint === runtimePath() && method === "GET") return readStatus();
      if (
        endpoint === `${proxyPath()}/changes` &&
        method === "POST" &&
        admission
      )
        return admission;
      if (endpoint === `${runtimePath()}/drain` && method === "POST")
        return drain(body);
      if (endpoint.startsWith(`${runtimePath()}/drains/`) && method === "GET")
        return exactStatus();
      throw new Error("Unexpected runtime fixture endpoint");
    },
  );
});
function Host() {
  controller = useManagement().controller;
  const [shown, setShown] = useState(true);
  const [node, setNode] = useState(LOCAL);
  const props = {
    localNodeId: node,
    target: remote ? targetFixture() : null,
    unavailable: false,
  };
  return (
    <>
      <button onClick={() => setShown((value) => !value)}>test.toggle</button>
      <button onClick={() => setNode(PEER)}>test.node</button>
      <ManagementGate>
        <MaintenanceStatus {...props} />
        {shown && <RuntimeStatus {...props} />}
      </ManagementGate>
    </>
  );
}
async function mount() {
  render(
    <StrictMode>
      <ConfigProvider theme={{ token: { motion: false } }}>
        <ManagementProvider>
          <Host />
        </ManagementProvider>
      </ConfigProvider>
    </StrictMode>,
  );
  await screen.findByRole("button", { name: messages["runtime.title"] });
}
const click = (key: keyof typeof messages) =>
  fireEvent.click(screen.getByRole("button", { name: messages[key] }));
async function open() {
  click("runtime.title");
  await screen.findByText(messages["runtime.serving"]);
}
async function submit() {
  click("runtime.start");
  fireEvent.click(
    await screen.findByRole("button", { name: messages["runtime.confirm"] }),
  );
}

describe("explicit runtime drain workflow", () => {
  it("keeps progress and failures separate from the original drain until an exact lookup", async () => {
    await mount();
    expect(reads()).toHaveLength(0);
    await open();
    await submit();
    await screen.findByText(messages["runtime.unknown"]);
    const request = writes()[0].body as DrainRequest;
    expect(request).toMatchObject({
      expected_node_id: LOCAL,
      expected_epoch: "2",
      expected_revision: "9",
      runtime_id: RUNTIME,
    });
    expect(request.request_id).toMatch(/^[A-Za-z0-9_-]{21}[AQgw]$/);
    expect(screen.queryByText(messages["runtime.drained"])).toBeNull();
    for (const [phase, severity] of [
      ["draining", "info"],
      ["drained", "success"],
      ["interrupted", "error"],
      ["failed", "error"],
    ] as const) {
      snapshot = runtimeFixture(false, phase, {
        request,
        active_operations: "0",
      });
      click("runtime.read");
      const status = await screen.findByText(messages[`runtime.${phase}`]);
      await waitFor(() =>
        expect(
          screen.getByRole("button", { name: messages["runtime.read"] }),
        ).toHaveProperty("disabled", false),
      );
      expect(status.closest(".ant-alert")?.classList).toContain(
        `ant-alert-${severity}`,
      );
      expect(screen.getByText(messages["runtime.current"])).toBeTruthy();
      expect(screen.getByText(messages["runtime.unknown"])).toBeTruthy();
      expect(screen.getByText(messages["runtime.restart"])).toBeTruthy();
      expect(screen.getByText(messages["runtime.boundary"])).toBeTruthy();
    }
    expect(writes()).toHaveLength(1);
    expect(
      requests.filter((request) => request.path.includes("/drains/")),
    ).toHaveLength(0);
    snapshot = runtimeFixture(false, "drained", {
      request,
      active_operations: "8",
    });
    click("runtime.lookup");
    await screen.findByText(messages["runtime.original"]);
    expect(screen.getByText(messages["runtime.drained"])).toBeTruthy();
    expect(screen.getByText("8")).toBeTruthy();
    expect(requests.at(-1)?.path).toBe(
      `${runtimePath()}/drains/${RUNTIME}/${request.request_id}`,
    );
    expect(writes()).toHaveLength(1);
  });
  it("drops a refused remote drain but keeps a lost reply for exact lookup", async () => {
    remote = true;
    snapshot = runtimeFixture(true);
    drain = async () =>
      jsonResponse({ error: { code: "node_unavailable" } }, 502);
    await mount();
    await open();
    await submit();
    await screen.findByText(messages["control.unavailable"]);
    expect(screen.queryByText(messages["runtime.unknown"])).toBeNull();
    expect(
      screen.queryByRole("button", { name: messages["runtime.lookup"] }),
    ).toBeNull();
    expect(controller.nodeChanges.snapshot()).toHaveLength(0);
    drain = async () =>
      jsonResponse({ error: { code: "node_change_unknown" } }, 502);
    click("runtime.read");
    await screen.findByText(messages["runtime.serving"]);
    await submit();
    await screen.findByText(messages["runtime.unknown"]);
    expect(
      screen.getByRole("button", { name: messages["runtime.lookup"] }),
    ).toBeTruthy();
    expect(writes()).toHaveLength(2);
  });
  it("requires saved pause and serving state even when the lease count is zero", async () => {
    snapshot = {
      ...runtimeFixture(false, "serving", { active_operations: "0" }),
      saved_accepting: true,
      can_resume: false,
    };
    await mount();
    await open();
    await screen.findByText(messages["runtime.pausedRequired"]);
    expect(
      screen.getByRole("button", { name: messages["runtime.start"] }),
    ).toHaveProperty("disabled", true);

    const pending = Promise.withResolvers<Response>();
    readStatus = () => pending.promise;
    click("runtime.read");
    expect(
      screen.getByRole("button", { name: messages["runtime.read"] }),
    ).toHaveProperty("disabled", true);
    await act(async () =>
      pending.resolve(jsonResponse(runtimeFixture(false, "drained"))),
    );
    await screen.findByText(messages["runtime.restart"]);
    expect(
      screen.getByRole("button", { name: messages["runtime.read"] }),
    ).toHaveProperty("disabled", false);
    expect(
      screen.getByRole("button", { name: messages["runtime.start"] }),
    ).toHaveProperty("disabled", true);
    expect(writes()).toHaveLength(0);
  });
  it("drains the freshly read target, restores its request after remount and never binds an unknown result to a replacement runtime", async () => {
    remote = true;
    snapshot = runtimeFixture(true);
    await mount();
    await open();
    await submit();
    await screen.findByText(messages["runtime.unknown"]);
    // The card was rendered at revision 4. The explicit read returned 5.
    expect(writes()[0].body).toMatchObject({ expected_target_revision: "5" });
    const original = (writes()[0].body as { request: DrainRequest }).request;
    cleanup();
    await mount();
    await screen.findByText(messages["runtime.unknown"]);
    exactStatus = async () =>
      jsonResponse({ error: { code: "resource_not_found" } }, 404);
    click("runtime.lookup");
    await screen.findByText(messages["runtime.originalUnknown"]);
    expect(requests.at(-1)?.path).toBe(
      `${runtimePath()}/drains/${RUNTIME}/${original.request_id}`,
    );
    snapshot = runtimeFixture(true);
    snapshot.runtime!.runtime_id = JOB;
    click("runtime.read");
    await screen.findByText(messages["runtime.serving"]);
    expect(screen.getByText(messages["runtime.current"])).toBeTruthy();
    expect(screen.getByText(messages["runtime.unknown"])).toBeTruthy();
    click("runtime.lookup");
    await screen.findByText(messages["runtime.originalUnknown"]);
    expect(requests.at(-1)?.path).toBe(
      `${runtimePath()}/drains/${RUNTIME}/${original.request_id}`,
    );
    expect(writes()).toHaveLength(1);
    expect(requests.some((request) => request.path.includes("commands"))).toBe(
      false,
    );
  });
  it("keeps an aborted POST unknown, holds its lease until the callback settles and discards a late success", async () => {
    const late = Promise.withResolvers<Status>();
    const operation = vi
      .spyOn(ManagementClient.prototype, "drainRuntime")
      .mockImplementation(() => late.promise);
    await mount();
    await open();
    await submit();
    await waitFor(() => expect(operation).toHaveBeenCalledTimes(1));
    const original = operation.mock.calls[0][1];
    const response = runtimeFixture(false, "drained", { request: original });
    try {
      // Ant Design ignores Modal cancel while confirmLoading. Unmount is the
      // actual cancellation boundary, as it is for navigation away from Nodes.
      fireEvent.click(screen.getByRole("button", { name: "test.toggle" }));
      expect(operation.mock.calls[0][3].aborted).toBe(true);
      fireEvent.click(screen.getByRole("button", { name: "test.toggle" }));
      await screen.findByText(messages["runtime.unknown"]);
      click("runtime.read");
      await screen.findByText(messages["runtime.serving"]);
      click("maintenance.acknowledge");
      await act(async () => {});
      expect(screen.getByText(messages["runtime.unknown"])).toBeTruthy();
      await act(async () => {
        late.resolve(response);
      });
      expect(screen.queryByText(messages["runtime.drained"])).toBeNull();
      expect(screen.getByText(messages["runtime.unknown"])).toBeTruthy();
      expect(operation).toHaveBeenCalledTimes(1);
    } finally {
      // Even a failing assertion must release the real browser scope lease.
      await act(async () => {
        late.resolve(response);
      });
    }
  });
  it("ignores a late response and limits a missing resource to its selected node", async () => {
    const late = Promise.withResolvers<Response>();
    readStatus = () => late.promise;
    await mount();
    click("runtime.title");
    await waitFor(() => expect(reads()).toHaveLength(1));
    const request = reads()[0];
    await act(() => controller.check());
    expect(request.signal?.aborted).toBe(true);
    await act(async () => {
      late.resolve(jsonResponse(runtimeFixture(false, "drained")));
    });
    expect(screen.queryByText(messages["runtime.drained"])).toBeNull();
    readStatus = async () =>
      jsonResponse({ error: { code: "resource_not_found" } }, 404);
    click("runtime.title");
    await screen.findByText(messages["users.notFound"]);
    expect(writes()).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "test.node" }));
    await act(async () => {});
    expect(screen.queryByText(messages["users.notFound"])).toBeNull();
  });
});

describe("explicit node maintenance workflow", () => {
  const accepting = { saved_accepting: true, can_resume: false };
  const readButton = () =>
    screen.getByRole("button", { name: messages["maintenance.read"] });
  beforeEach(() => {
    snapshot = { ...snapshot, ...accepting };
  });

  async function confirmPause() {
    await mount();
    expect(reads()).toHaveLength(0);
    click("maintenance.title");
    await screen.findByText("3");
    expect(screen.getByText(messages["maintenance.shutdown"])).toBeTruthy();
    click("maintenance.pause");
    fireEvent.click(
      await screen.findByRole("button", {
        name: messages["maintenance.confirm"],
      }),
    );
  }

  it("keeps the read control named while loading and blocks resume after draining", async () => {
    const pending = Promise.withResolvers<Response>();
    readStatus = () => pending.promise;
    await mount();
    click("maintenance.title");
    await waitFor(() => expect(reads()).toHaveLength(1));
    expect(readButton()).toHaveProperty("disabled", true);
    await act(async () =>
      pending.resolve(jsonResponse(runtimeFixture(false, "drained"))),
    );
    await screen.findByText(messages["runtime.resumeBlocked"]);
    expect(readButton()).toHaveProperty("disabled", false);
    expect(reads()).toHaveLength(1);
    expect(screen.queryByText("3")).toBeNull();
    expect(
      screen.getByRole("button", { name: messages["maintenance.resume"] }),
    ).toHaveProperty("disabled", true);
    expect(writes()).toHaveLength(0);
  });
  it("blocks a new write at the signed policy revision limit without throwing or resetting it", async () => {
    snapshot = {
      ...snapshot,
      saved_revision: "9223372036854775807",
      durable_applied_revision: null,
    };
    await mount();
    click("maintenance.title");
    await screen.findByText(messages["maintenance.sequenceExhausted"]);
    expect(
      screen.getByRole("button", { name: messages["maintenance.pause"] }),
    ).toHaveProperty("disabled", true);
    expect(writes()).toHaveLength(0);
  });
  it("pauses a live target with the observed target, ownership and policy revisions", async () => {
    remote = true;
    snapshot = { ...runtimeFixture(true), ...accepting };
    admission = jsonResponse({
      controller_epoch: "2",
      revision: "10",
      applied: false,
      result: { kind: "admission", data: { accepting: false } },
    });
    await confirmPause();
    await screen.findByText(messages["change.saved"]);
    expect(screen.queryByText(messages["change.applied"])).toBeNull();
    expect(screen.queryByText(messages["maintenance.zero"])).toBeNull();
    expect(reads()).toHaveLength(1);
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({
      path: "/api/v1/targets/" + PEER + "/proxy/changes",
      body: {
        expected_target_revision: "4",
        request: {
          expected_node_id: PEER,
          expected_epoch: "2",
          expected_revision: "9",
          change: { kind: "admission", data: { accepting: false } },
        },
      },
    });
  });
  it.each([
    ["node_change_unknown", "change.unknown"],
    ["node_unavailable", "control.unavailable"],
  ] as const)(
    "distinguishes %s and reads without reissuing the write",
    async (code, caption) => {
      remote = true;
      snapshot = { ...runtimeFixture(true), ...accepting };
      admission = jsonResponse({ error: { code } }, 502);
      await confirmPause();
      await screen.findByText(messages[caption]);
      expect(
        screen.queryByRole("button", { name: messages["maintenance.pause"] }),
      ).toBeNull();
      if (code === "node_change_unknown") {
        readStatus = async () =>
          jsonResponse({ error: { code: "resource_not_found" } }, 404);
        click("maintenance.read");
        await screen.findByText(messages["users.notFound"]);
        expect(screen.getByText(messages["change.unknown"])).toBeTruthy();
        readStatus = async () => jsonResponse(snapshot);
      }
      click("maintenance.read");
      await screen.findByText("3");
      expect(screen.queryByText(messages["change.unknown"])).toBeNull();
      expect(writes()).toHaveLength(1);
    },
  );
  it("refreshes the session after a rejected CSRF check without resubmitting", async () => {
    admission = jsonResponse({ error: { code: "invalid_csrf" } }, 403);
    await confirmPause();
    await screen.findByText(messages["api.csrf"]);
    const before = requests.length;
    click("users.checkSession");
    await screen.findByRole("button", { name: messages["maintenance.title"] });
    expect(requests.slice(before)).toMatchObject([
      { method: "GET", path: "/api/v1/auth/session" },
    ]);
    expect(writes()).toHaveLength(1);
  });
  it("ignores a previous session response and keeps unknown counts distinct from zero", async () => {
    const late = Promise.withResolvers<Response>();
    readStatus = () => late.promise;
    await mount();
    click("maintenance.title");
    await waitFor(() => expect(reads()).toHaveLength(1));
    const signal = reads()[0].signal;
    await act(() => controller.check());
    expect(signal?.aborted).toBe(true);
    expect(
      screen
        .getByRole("button", { name: messages["maintenance.title"] })
        .getAttribute("aria-expanded"),
    ).toBe("false");
    readStatus = async () =>
      jsonResponse({
        ...snapshot,
        runtime: { ...snapshot.runtime!, active_operations: null },
      });
    click("maintenance.title");
    await screen.findByText(messages["maintenance.active"]);
    await act(async () => {
      late.resolve(
        jsonResponse({
          ...snapshot,
          runtime: { ...snapshot.runtime!, active_operations: "0" },
        }),
      );
    });
    expect(screen.queryByText(messages["maintenance.zero"])).toBeNull();
    readStatus = async () =>
      jsonResponse(
        {
          error: {
            code: "node_protocol_unsupported",
            message: "private-server-marker",
          },
        },
        502,
      );
    click("maintenance.read");
    await screen.findByText(messages["resources.upgradeTarget"]);
    expect(screen.queryByText("private-server-marker")).toBeNull();
    expect(writes()).toHaveLength(0);
  });
});
