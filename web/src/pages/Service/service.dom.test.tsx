// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { ConfigProvider } from "antd";
import { StrictMode } from "react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  jsonResponse,
  nodeFixture,
  policyFixture,
  sessionFixture,
  LOCAL,
  PEER,
} from "../../api/client.fixtures";
import type {
  ServiceChange,
  ServiceReceipt,
  ServiceRuntime,
  ServiceStatus,
} from "../../api/proxyService";
import {
  serviceConfig,
  serviceFixture,
  serviceInput,
} from "../../api/proxyService.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import type { SessionController } from "../../auth/session";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import ServicePage from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

const savedService = {
  revision: "2",
  enabled: true,
  configuration: serviceConfig(),
};
const running: ServiceRuntime = {
  generation: "1",
  configuration_revision: "2",
  state: "running",
  error: null,
  listeners: savedService.configuration.listeners,
};

let snapshot: ServiceStatus, delegated: boolean, controller: SessionController;
let writes: RequestInit[], lookups: string[];
let submission: PromiseWithResolvers<Response>;
let readStatus: () => Promise<Response>;
let readOriginal: () => Promise<Response>;

beforeEach(() => {
  snapshot = serviceFixture();
  delegated = false;
  writes = [];
  lookups = [];
  submission = Promise.withResolvers<Response>();
  readStatus = async () => jsonResponse(snapshot);
  readOriginal = async () => jsonResponse(null);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === "/api/v1/auth/session")
        return jsonResponse(sessionFixture());
      if (path === "/api/v1/node") return jsonResponse(nodeFixture(LOCAL));
      if (path === "/api/v1/proxy/policy")
        return jsonResponse(
          policyFixture(LOCAL, {
            controller_node_id: delegated ? PEER : null,
            controller_epoch: "2",
          }),
        );
      if (path === "/api/v1/proxy/service") {
        if (init?.method === "PUT") {
          writes.push(init);
          return submission.promise;
        }
        return readStatus();
      }
      if (path.startsWith("/api/v1/proxy/service/operations/")) {
        lookups.push(path);
        if (init?.method === "GET" && init.body === undefined)
          return readOriginal();
      }
      throw new Error("Unexpected service fixture endpoint");
    },
  );
});

function Host() {
  controller = useManagement().controller;
  return (
    <ManagementGate>
      <ServicePage />
    </ManagementGate>
  );
}

async function mount() {
  render(
    <StrictMode>
      <ConfigProvider theme={{ token: { motion: false } }}>
        <MemoryRouter>
          <ManagementProvider>
            <Host />
          </ManagementProvider>
        </MemoryRouter>
      </ConfigProvider>
    </StrictMode>,
  );
  await screen.findByText(messages[`service.state.${snapshot.runtime.state}`]);
}

const button = (key: keyof typeof messages) =>
  screen.getByText(messages[key]).closest("button")!;

async function refresh() {
  await act(async () => fireEvent.click(button("service.refresh")));
}

async function confirm(action: "start" | "stop" = "start") {
  fireEvent.click(button(`service.${action}`));
  const dialog = await screen.findByRole("dialog");
  expect(writes).toHaveLength(0);
  const name = messages[`service.${action}`];
  fireEvent.click(within(dialog).getByRole("button", { name }));
  await waitFor(() => expect(writes).toHaveLength(1));
  const input: ServiceChange = JSON.parse(String(writes[0].body));
  return input;
}

function startReceipt(
  request_id: string,
  state: ServiceReceipt["state"],
): ServiceReceipt {
  return {
    node_id: LOCAL,
    controller_epoch: "2",
    request_id,
    revision: "2",
    enabled: true,
    state,
  };
}

function reply(operation: ServiceReceipt, runtime = snapshot.runtime) {
  submission.resolve(jsonResponse({ operation, runtime }, 202));
}

async function follow(operation: ServiceReceipt) {
  readOriginal = async () => jsonResponse(operation);
  // Keep form validation and the confirmation dialog on real timers.
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  await act(async () => {
    reply(operation);
  });
  expect(screen.getByText(messages["service.following"])).toBeTruthy();
  return operation;
}

async function pendingStart() {
  await mount();
  const input = await confirm();
  snapshot.saved = { ...savedService, configuration: input.configuration };
  snapshot.runtime = {
    ...snapshot.runtime,
    generation: "1",
    state: "starting",
  };
  return follow(startReceipt(input.request_id, "pending"));
}

async function tick(milliseconds = 1000) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds);
  });
}

describe("local service setup", () => {
  it("shows the original failure even when a later configuration is listening and keeps the form intact", async () => {
    const operation = await pendingStart();
    await tick();
    expect(lookups).toHaveLength(1);
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("pending");

    operation.state = "failed";
    snapshot.runtime = {
      ...running,
      generation: "2",
      configuration_revision: "3",
    };
    snapshot.saved = {
      revision: "4",
      enabled: true,
      configuration: { ...serviceConfig(), workers: 4 },
    };
    await tick();
    expect(screen.getByText(messages["service.receipt.failed"])).toBeTruthy();
    expect(screen.getByText(messages["service.state.running"])).toBeTruthy();
    expect(screen.getByLabelText(messages["service.workers"])).toHaveProperty(
      "value",
      "1",
    );
    expect(controller.nodeChanges.snapshot()).toHaveLength(0);

    await tick(60_000);
    const path = `/api/v1/proxy/service/operations/2/${operation.request_id}?controller_epoch=2`;
    expect(lookups).toEqual([path, path]);
    expect(writes).toHaveLength(1);
  });

  it("limits automatic reads and retains the reminder until manual review", async () => {
    const operation = await pendingStart();
    await tick(60_000);
    expect(lookups).toHaveLength(15);
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
    expect(screen.getByText(messages["service.unconfirmed"])).toBeTruthy();
    expect(button("service.acknowledge")).toHaveProperty("disabled", true);
    operation.state = "interrupted";
    await act(async () => {
      fireEvent.click(button("service.inspect"));
    });
    expect(
      screen.getByText(messages["service.receipt.interrupted"]),
    ).toBeTruthy();
    expect(lookups).toHaveLength(16);
    expect(controller.nodeChanges.snapshot()).toHaveLength(1);
    expect(writes).toHaveLength(1);
  });

  it("stops slow reads at the overall deadline before the count limit", async () => {
    const operation = await pendingStart();
    readOriginal = () =>
      new Promise((resolve) => {
        setTimeout(() => resolve(jsonResponse(operation)), 14_000);
      });
    await tick(30_000);
    expect(screen.getByText(messages["service.unconfirmed"])).toBeTruthy();
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
    expect(lookups).toHaveLength(2);
    expect(writes).toHaveLength(1);
  });

  it("does not overlap reads or accept a late receipt after session replacement", async () => {
    const operation = await pendingStart();
    const late = Promise.withResolvers<Response>();
    readOriginal = () => late.promise;
    await tick(3000);
    expect(lookups).toHaveLength(1);
    await act(() => controller.check());
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
    await act(async () => {
      late.resolve(jsonResponse({ ...operation, state: "applied" }));
    });
    await tick(60_000);
    expect(screen.queryByText(messages["service.receipt.applied"])).toBeNull();
    expect(screen.getByText(messages["service.unconfirmed"])).toBeTruthy();
    expect(lookups).toHaveLength(1);
    expect(writes).toHaveLength(1);
  });

  it("cancels the waiting timer on unmount and keeps the admitted operation", async () => {
    await pendingStart();
    await act(async () => cleanup());
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
    await tick(60_000);
    expect(lookups).toHaveLength(0);
    expect(writes).toHaveLength(1);
  });

  it("keeps a mismatched receipt unconfirmed even when the service is listening", async () => {
    const operation = await pendingStart();
    operation.request_id = PEER;
    operation.state = "applied";
    snapshot.runtime = running;
    await tick(60_000);
    expect(lookups).toHaveLength(1);
    expect(screen.queryByText(messages["service.receipt.applied"])).toBeNull();
    expect(screen.getByText(messages["service.state.running"])).toBeTruthy();
    expect(screen.getByText(messages["service.unconfirmed"])).toBeTruthy();
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
    expect(writes).toHaveLength(1);
  });

  it("submits the edited listener once and shows a saved configuration that failed to start", async () => {
    await mount();
    const host = screen.getByLabelText(messages["service.host"]);
    expect(host).toHaveProperty("value", "manager.example");
    fireEvent.change(host, { target: { value: "proxy.example" } });
    fireEvent.change(screen.getByLabelText(messages["service.port"]), {
      target: { value: "18555" },
    });
    const input = await confirm();
    expect(writes[0]).toMatchObject({
      credentials: "same-origin",
      cache: "no-store",
      headers: { "X-CSRF-Token": sessionFixture().csrf_token },
    });
    const expected = serviceInput();
    expected.configuration.listeners[0] = {
      protocol: "https",
      bind: "0.0.0.0:18555",
      public_address: "proxy.example:18555",
    };
    expect(input).toEqual({ ...expected, request_id: expect.any(String) });
    snapshot.saved = { ...savedService, configuration: input.configuration };
    snapshot.runtime = {
      ...snapshot.runtime,
      generation: "1",
      state: "failed",
      error: "address_in_use",
    };
    reply(startReceipt(input.request_id, "failed"));
    await screen.findByText(messages["service.error.address_in_use"]);
    await refresh();
    await screen.findByText(messages["service.state.failed"]);
    expect(screen.getByText(messages["service.receipt.failed"])).toBeTruthy();
    expect(screen.queryByText(messages["service.state.running"])).toBeNull();
    expect(controller.nodeChanges.snapshot()).toHaveLength(0);
    expect(writes).toHaveLength(1);
  });

  it("preserves a saved client port when retyping the listen port through the same number", async () => {
    const configuration = serviceConfig();
    configuration.listeners[0].public_address = "proxy.example:8080";
    snapshot.saved = { ...savedService, configuration };
    await mount();
    const port = screen.getByLabelText(messages["service.port"]);
    fireEvent.change(port, { target: { value: "8080" } });
    fireEvent.change(port, { target: { value: "8081" } });
    fireEvent.click(button("service.start"));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText("HTTPS 0.0.0.0:8081")).toBeTruthy();
    expect(dialog.getByText("proxy.example:8080")).toBeTruthy();
  });

  it("keeps the draft on refresh but stops the latest saved configuration even when already stopped", async () => {
    snapshot.saved = savedService;
    await mount();
    const host = screen.getByLabelText(messages["service.host"]);
    fireEvent.change(host, { target: { value: "draft.example" } });
    const latest = { ...serviceConfig(), workers: 3 };
    snapshot.saved = { revision: "3", enabled: true, configuration: latest };
    await refresh();
    await screen.findByText(messages["service.state.stopped"]);
    expect(screen.getByLabelText(messages["service.host"])).toHaveProperty(
      "value",
      "draft.example",
    );
    expect(screen.getByText(messages["service.changed"])).toBeTruthy();
    expect(button("service.start")).toHaveProperty("disabled", true);

    const input = await confirm("stop");
    expect(input).toEqual({
      ...serviceInput(),
      request_id: expect.any(String),
      enabled: false,
      expected_revision: "3",
      configuration: latest,
    });
    snapshot.saved = { revision: "4", enabled: false, configuration: latest };
    const operation = await follow({
      ...startReceipt(input.request_id, "pending"),
      revision: "4",
      enabled: false,
    });
    operation.state = "applied";
    await tick();
    expect(screen.getByText(messages["service.receipt.applied"])).toBeTruthy();
    expect(screen.getByText(messages["service.draft"])).toBeTruthy();
    expect(screen.getByLabelText(messages["service.host"])).toHaveProperty(
      "value",
      "draft.example",
    );
    expect(controller.nodeChanges.snapshot()).toHaveLength(0);
    expect(lookups).toEqual([
      `/api/v1/proxy/service/operations/4/${input.request_id}?controller_epoch=2`,
    ]);
    expect(writes).toHaveLength(1);
  });

  it("requires manual lookup of a lost response even when the service is listening", async () => {
    await mount();
    const input = await confirm();
    snapshot.saved = savedService;
    snapshot.runtime = running;
    readOriginal = async () =>
      jsonResponse(startReceipt(input.request_id, "applied"));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await act(async () => {
      submission.reject(new TypeError("Synthetic lost response"));
    });
    await tick(60_000);
    expect(screen.getByText(messages["service.unconfirmed"])).toBeTruthy();
    expect(screen.getByText(messages["service.state.running"])).toBeTruthy();
    expect(screen.queryByText(messages["service.receipt.applied"])).toBeNull();
    expect(lookups).toHaveLength(0);
    vi.useRealTimers();

    fireEvent.click(button("service.inspect"));
    await screen.findByText(messages["service.receipt.applied"]);
    expect(lookups).toEqual([
      `/api/v1/proxy/service/operations/2/${input.request_id}?controller_epoch=2`,
    ]);
    fireEvent.click(button("service.acknowledge"));
    await waitFor(() =>
      expect(controller.nodeChanges.snapshot()).toHaveLength(0),
    );
    expect(writes).toHaveLength(1);
  });

  it("discards a late write response after session replacement", async () => {
    await mount();
    const input = await confirm();
    await act(() => controller.check());
    await screen.findByText(messages["service.unconfirmed"]);
    expect(writes[0].signal?.aborted).toBe(true);
    const operation = startReceipt(input.request_id, "applied");
    await act(async () => {
      reply(operation, running);
    });
    expect(screen.queryByText(messages["service.state.running"])).toBeNull();
    expect(screen.getByText(messages["service.state.stopped"])).toBeTruthy();
    expect(writes).toHaveLength(1);
    expect(controller.nodeChanges.snapshot()[0]?.phase).toBe("unknown");
  });

  it("withdraws stale listening evidence on read failure and revokes editing on delegation", async () => {
    snapshot.saved = savedService;
    snapshot.runtime = running;
    await mount();
    readStatus = async () => {
      throw new TypeError("Synthetic unavailable read");
    };
    await refresh();
    await screen.findByText(messages["api.network"]);
    expect(screen.getByText(messages["service.state.unknown"])).toBeTruthy();
    expect(screen.queryByText(messages["service.state.running"])).toBeNull();
    expect(button("service.start")).toHaveProperty("disabled", true);
    expect(button("service.stop")).toHaveProperty("disabled", true);

    readStatus = async () => jsonResponse(snapshot);
    await refresh();
    await screen.findByText(messages["service.state.running"]);
    expect(button("service.apply")).toHaveProperty("disabled", false);
    expect(button("service.stop")).toHaveProperty("disabled", false);
    expect(
      screen.getByText(messages["service.users"]).closest("a"),
    ).toHaveProperty("pathname", "/users");

    delegated = true;
    await refresh();
    await screen.findByText(messages["service.delegated"]);
    expect(button("service.apply")).toHaveProperty("disabled", true);
    expect(button("service.stop")).toHaveProperty("disabled", true);
    expect(writes).toHaveLength(0);
  });
});
