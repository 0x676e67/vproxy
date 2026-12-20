// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { SessionController } from "../../auth/session";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import FirstUse from "./FirstUse";
import LiveNodes from "./LiveNodes";

vi.mock("@umijs/max", () => import("../../test/umi"));

const LOCAL = "A".repeat(22);
const CHILD = "AQEBAQEBAQEBAQEBAQEBAQ";
const running = policyFixture(LOCAL, {
  saved_revision: "9",
  applied_revision: "9",
  durable_applied_revision: "9",
  proxy_running: true,
  user_count: 400,
  credential_count: 800,
});
let controller: SessionController;
let authenticated: boolean;
let requests: {
  path: string;
  method: string;
  signal: AbortSignal | null;
}[];
let onRead: (path: string) => Response | Promise<Response> | undefined;

beforeEach(() => {
  authenticated = true;
  requests = [];
  onRead = () => undefined;
  vi.stubGlobal("__VPROXY_DEMO__", false);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "https://manager.example").pathname;
      const method = init?.method ?? "GET";
      requests.push({ path, method, signal: init?.signal ?? null });
      if (method !== "GET") throw new Error("Unexpected fixture mutation");
      const intercepted = onRead(path);
      if (intercepted) return intercepted;
      if (path === "/api/v1/auth/session")
        return authenticated
          ? jsonResponse(sessionFixture())
          : jsonResponse({ error: { code: "authentication_required" } }, 403);
      if (path === "/api/v1/node") return jsonResponse(nodeFixture(LOCAL));
      if (path === "/api/v1/proxy/policy") return jsonResponse(running);
      if (path === "/api/v1/targets")
        return jsonResponse({
          items: [targetFixture({ node_id: CHILD, name: "Remote fixture" })],
          next_cursor: null,
          controller_available: true,
        });
      throw new Error("Unexpected fixture read");
    },
  );
});

function Host() {
  controller = useManagement().controller;
  return (
    <ManagementGate>
      <LiveNodes />
    </ManagementGate>
  );
}
function mountNodes() {
  render(
    <ConfigProvider theme={{ token: { motion: false } }}>
      <MemoryRouter initialEntries={[`/nodes?target=${CHILD}`]}>
        <ManagementProvider>
          <Host />
        </ManagementProvider>
      </MemoryRouter>
    </ConfigProvider>,
  );
}
const title = messages["setup.firstUse.title"];
const firstUse = () => screen.getByRole("region", { name: title });
function expand() {
  const region = firstUse();
  const button = within(region).getByRole("button", { name: title });
  if (button.getAttribute("aria-expanded") !== "true") fireEvent.click(button);
  expect(button.getAttribute("aria-expanded")).toBe("true");
  return region;
}
async function nodesReady() {
  await screen.findByText("Local fixture");
  await waitFor(() => {
    const refresh = screen
      .getByText(messages["nodes.refresh"])
      .closest("button")!;
    expect(refresh.querySelector(".ant-btn-loading-icon")).toBeNull();
    expect(refresh.disabled).toBe(false);
  });
}
function refresh() {
  fireEvent.click(
    screen.getByText(messages["nodes.refresh"]).closest("button")!,
  );
}
const mutations = () => requests.filter((request) => request.method !== "GET");

describe("first-use guidance without provisioning side effects", () => {
  it("opens on a stopped proxy and keeps the user's choice regardless of historical counts", () => {
    const stopped = {
      ...running,
      proxy_running: false,
      applied_revision: null,
    };
    const view = render(<FirstUse policy={stopped} unavailable={false} />, {
      wrapper: MemoryRouter,
    });
    const region = firstUse();
    const button = within(region).getByRole("button", { name: title });
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(within(region).getByText(messages["users.apiOnly"])).toBeTruthy();
    expect(
      within(region).getByText(messages["setup.firstUse.userHint"]),
    ).toBeTruthy();
    expect(
      within(region).getByText(messages["setup.firstUse.notTested"]),
    ).toBeTruthy();
    view.rerender(<FirstUse policy={running} unavailable={false} />);
    expect(within(region).getByText(messages["users.running"])).toBeTruthy();
    expect(
      within(region).getByText(messages["setup.firstUse.endpointHint"]),
    ).toBeTruthy();
    const withHistory = region.textContent;
    view.rerender(
      <FirstUse
        policy={{ ...running, user_count: 0, credential_count: 0 }}
        unavailable={false}
      />,
    );
    expect(region.textContent).toBe(withHistory);
    fireEvent.click(button);
    view.rerender(<FirstUse policy={null} unavailable />);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    view.rerender(<FirstUse policy={running} unavailable={false} />);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(requests).toHaveLength(0);
  });

  it("keeps delegated authority visible before guidance while remote setup follows it", async () => {
    onRead = (path) => {
      if (path === "/api/v1/proxy/policy")
        return jsonResponse({ ...running, controller_node_id: CHILD });
      if (path === "/api/v1/targets")
        return jsonResponse({
          items: [],
          next_cursor: null,
          controller_available: false,
        });
      return undefined;
    };
    mountNodes();
    await nodesReady();
    expect(
      within(firstUse()).getByRole("button", { name: title, expanded: false })
        .tabIndex,
    ).toBe(0);
    const guide = expand();
    const warning = screen.getByText(messages["control.locallyManaged"]);
    expect(
      warning.compareDocumentPosition(guide) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).not.toBe(0);
    expect(
      guide.compareDocumentPosition(
        screen.getByText(messages["control.tlsUnavailable"]),
      ) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).not.toBe(0);
    expect(
      within(guide).getByText(messages["setup.firstUse.delegated"]),
    ).toBeTruthy();
    expect(
      within(guide).queryByText(messages["setup.firstUse.userHint"]),
    ).toBeNull();
    expect(
      within(guide).queryByRole("button", {
        name: messages["control.takeover"],
      }),
    ).toBeNull();
    expect(
      within(guide)
        .getByRole("link", { name: messages["setup.firstUse.manageUsers"] })
        .getAttribute("href"),
    ).toBe("/users");
    expect(mutations()).toHaveLength(0);
  });

  it("keeps the local and remote cards when the independent HTTPS status read is unsupported", async () => {
    onRead = (path) =>
      path === "/api/v1/tls/status"
        ? jsonResponse({ error: { code: "not_found" } }, 404)
        : undefined;
    mountNodes();
    await nodesReady();
    expect(
      requests.filter(({ path }) => path === "/api/v1/tls/status"),
    ).toHaveLength(0);
    fireEvent.click(
      within(firstUse().closest<HTMLElement>(".live-node-card")!).getByRole(
        "button",
        { name: messages["control.operations"] },
      ),
    );
    fireEvent.click(
      screen.getByRole("button", { name: messages["certificates.title"] }),
    );
    await screen.findByText(messages["certificates.unsupported"]);
    expect(screen.getByText("Local fixture")).toBeTruthy();
    expect(screen.getByText("Remote fixture")).toBeTruthy();
    expect(requests.filter(({ path }) => path === "/api/v1/node")).toHaveLength(
      1,
    );
    expect(
      requests.filter(({ path }) => path === "/api/v1/tls/status"),
    ).toHaveLength(1);
    expect(mutations()).toHaveLength(0);
  });

  it("withdraws old runtime facts during reads, after failure and across an abort-ignoring late session result", async () => {
    mountNodes();
    await nodesReady();
    expect(requests.map(({ path }) => path)).toEqual([
      "/api/v1/auth/session",
      "/api/v1/node",
      "/api/v1/proxy/policy",
      "/api/v1/targets",
    ]);
    const region = expand();
    expect(within(region).getByText(messages["users.running"])).toBeTruthy();
    const failedRead = Promise.withResolvers<Response>();
    onRead = (path) =>
      path === "/api/v1/proxy/policy" ? failedRead.promise : undefined;
    refresh();
    const policyReads = () =>
      requests.filter(({ path }) => path === "/api/v1/proxy/policy");
    await waitFor(() => expect(policyReads()).toHaveLength(2));
    function expectUnavailable(guide: HTMLElement) {
      const content = within(guide);
      expect(content.getByText(messages["setup.firstUse.unread"])).toBeTruthy();
      expect(content.queryByText(messages["users.running"])).toBeNull();
      expect(
        content.getByText(messages["setup.firstUse.ownerUnknown"]),
      ).toBeTruthy();
      expect(
        content.queryByText(messages["setup.firstUse.userHint"]),
      ).toBeNull();
    }
    expectUnavailable(region);
    await act(async () => {
      failedRead.resolve(jsonResponse({ error: { code: "policy_busy" } }, 503));
    });
    await waitFor(() => expect(screen.queryByText("Local fixture")).toBeNull());
    const failed = expand();
    expectUnavailable(failed);
    expect(
      within(failed).getByText(messages["setup.firstUse.endpointUnavailable"]),
    ).toBeTruthy();
    expect(
      within(failed)
        .getByRole("link", { name: messages["service.title"] })
        .getAttribute("href"),
    ).toBe("/service");
    onRead = () => undefined;
    fireEvent.click(screen.getByText(messages["api.retry"]).closest("button")!);
    await nodesReady();
    const recovered = expand();
    expect(within(recovered).getByText(messages["users.running"])).toBeTruthy();
    const late = Promise.withResolvers<Response>();
    onRead = (path) =>
      path === "/api/v1/proxy/policy" ? late.promise : undefined;
    refresh();
    await waitFor(() => expect(policyReads()).toHaveLength(4));
    const pending = policyReads().at(-1)!;
    authenticated = false;
    await act(() => controller.check());
    expect(controller.snapshot().phase).toBe("anonymous");
    expect(pending.signal?.aborted).toBe(true);
    await act(async () => {
      late.resolve(jsonResponse(running));
    });
    expect(
      screen.queryByRole("region", { name: messages["setup.firstUse.title"] }),
    ).toBeNull();
    expect(screen.queryByText(messages["users.running"])).toBeNull();
    expect(mutations()).toHaveLength(0);
  });
});
