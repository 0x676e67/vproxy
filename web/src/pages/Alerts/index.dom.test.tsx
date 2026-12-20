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
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ALERT_NODE,
  ALERT_PEER,
  ALERT_RESOURCE,
  alertEvidence,
  alertFixture,
  alertPageFixture,
  nodeAlertPageFixture,
  remoteObservationFixture,
} from "../../api/alerts.fixtures";
import {
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import { webhookFixture } from "../../api/notifications.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import ResourcesPage from "../Resources";
import AlertsPage from "./index";
import { ALERT_POLL_MS } from "./useAlerts";

// Keep the page, Ant Design, session lifecycle and API parsing real.
vi.mock("@umijs/max", () => import("../../test/umi"));

let authenticated: boolean;
let visibility: DocumentVisibilityState;
const fetcher = vi.fn<typeof fetch>();
const readsAt = (path: string) =>
  fetcher.mock.calls.filter(([url]) =>
    String(url).split("?")[0].endsWith(path),
  );
const localReads = () => readsAt("/alerts");
const remoteReads = () => readsAt("/operations-alerts");
const addressReads = () => readsAt(`/proxy/addresses/${ALERT_RESOURCE}`);
let onRead: (url: URL) => Promise<Response>;
let onRemoteRead: (url: URL) => Promise<Response>;
let onAddressRead: (url: URL) => Promise<Response>;
const addressPage = (ip: string) => ({
  revision: "9",
  item: {
    id: ALERT_RESOURCE,
    name: "Current directory entry",
    ip,
    prefix_id: null,
    state: "retired",
    revision: "2",
  },
});
const OTHER_PEER = "BAQEBAQEBAQEBAQEBAQEBA";
const registeredTarget = (node_id: string) =>
  targetFixture({
    node_id,
    name: node_id === ALERT_PEER ? "Remote fixture" : "Other fixture",
    origin: "https://child.example:9443",
    revision: "1",
    observed: { epoch: "1", policy_revision: "1" },
  });
function SessionControl() {
  const { controller, state } = useManagement();
  return (
    <>
      <output data-testid="session-phase">{state.phase}</output>
      <button onClick={() => void controller.check()}>test.session</button>
      <Link to={`/alerts?target=${ALERT_PEER}`}>test.first</Link>
      <Link to={`/alerts?target=${OTHER_PEER}`}>test.other</Link>
      <Link to="/alerts">test.local</Link>
      <ManagementGate>
        <Routes>
          <Route path="/alerts" element={<AlertsPage />} />
          <Route path="/resources" element={<ResourcesPage />} />
        </Routes>
      </ManagementGate>
    </>
  );
}
function mount(location = "/alerts") {
  return render(
    <MemoryRouter initialEntries={[location]}>
      <ConfigProvider wave={{ disabled: true }}>
        <ManagementProvider>
          <SessionControl />
        </ManagementProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}
async function refresh() {
  const button = screen.getByRole("button", {
    name: messages["alerts.refresh"],
  });
  await waitFor(() => {
    expect(button.getAttribute("aria-busy")).toBe("false");
    expect((button as HTMLButtonElement).disabled).toBe(false);
  });
  fireEvent.click(button);
}
async function setVisibility(state: DocumentVisibilityState) {
  await act(async () => {
    visibility = state;
    document.dispatchEvent(new Event("visibilitychange"));
  });
}
async function readSelectedNode() {
  mount(`/alerts?target=${ALERT_PEER}`);
  await screen.findByText(messages["alerts.remoteUnread"]);
  await refresh();
}
const activeCount = () =>
  screen
    .getByText(messages["alerts.activeCount"])
    .closest(".ant-descriptions-item")!
    .querySelector(".ant-descriptions-item-content")!.textContent;
beforeEach(() => {
  authenticated = true;
  visibility = "visible";
  onRead = async () => jsonResponse(alertPageFixture());
  onRemoteRead = async (url) => {
    const node_id = url.pathname.split("/")[4];
    return jsonResponse(nodeAlertPageFixture({ node_id }));
  };
  onAddressRead = async (url) =>
    jsonResponse(
      addressPage(
        url.pathname.includes(ALERT_PEER) ? "192.0.2.20" : "2001:db8::30",
      ),
    );
  vi.spyOn(document, "visibilityState", "get").mockImplementation(
    () => visibility,
  );
  fetcher.mockReset().mockImplementation(async (input) => {
    const url = new URL(String(input), "https://manager.example");
    if (url.pathname === "/api/v1/auth/session")
      return authenticated
        ? jsonResponse(sessionFixture())
        : jsonResponse({ error: { code: "authentication_required" } }, 403);
    if (url.pathname === "/api/v1/notifications/webhook")
      return jsonResponse({ ...webhookFixture(), node_id: ALERT_NODE });
    if (url.pathname === "/api/v1/targets")
      return jsonResponse({
        items: [registeredTarget(ALERT_PEER), registeredTarget(OTHER_PEER)],
        next_cursor: null,
        controller_available: true,
      });
    if (url.pathname === "/api/v1/node")
      return jsonResponse(nodeFixture(ALERT_NODE, { name: "Observer" }));
    if (
      [ALERT_PEER, OTHER_PEER].some(
        (peer) => url.pathname === `/api/v1/targets/${peer}`,
      )
    )
      return jsonResponse(registeredTarget(url.pathname.split("/")[4]));
    if (/^\/api\/v1\/targets\/[^/]+\/operations-alerts$/.test(url.pathname))
      return onRemoteRead(url);
    if (url.pathname.endsWith(`/proxy/addresses/${ALERT_RESOURCE}`))
      return onAddressRead(url);
    if (url.pathname !== "/api/v1/alerts")
      throw new Error("Unexpected fixture endpoint");
    return onRead(url);
  });
  vi.stubGlobal("fetch", fetcher);
});
afterEach(() => {
  expect(fetcher.mock.calls.every(([, init]) => init?.method === "GET")).toBe(
    true,
  );
});
it("keeps notification settings outside record tabs and reads them only on demand", async () => {
  mount();
  await waitFor(() => expect(localReads().length).toBeGreaterThan(0));
  expect(
    screen.queryByRole("tab", { name: messages["notifications.title"] }),
  ).toBeNull();
  expect(
    screen.queryByRole("tab", { name: messages["fleet.title"] }),
  ).toBeNull();
  expect(readsAt("/notifications/webhook")).toHaveLength(0);
  fireEvent.click(
    screen.getByRole("button", { name: messages["notifications.title"] }),
  );
  await waitFor(() =>
    expect(readsAt("/notifications/webhook")).toHaveLength(1),
  );
  const previous = localReads().length;
  fireEvent.click(
    screen.getByRole("button", { name: messages["alerts.back"] }),
  );
  await waitFor(() => expect(localReads().length).toBeGreaterThan(previous));
  expect(
    screen.getByRole("tab", { name: messages["alerts.active"] }),
  ).toBeTruthy();
  expect(remoteReads()).toHaveLength(0);
  expect(readsAt("/notifications/webhook")).toHaveLength(1);
});

describe("explicit selected-node operations alert reads", () => {
  it("expires a manual snapshot using monotonic receipt age without a new request or another UI action", async () => {
    vi.useFakeTimers();
    let monotonic = 10_000;
    vi.spyOn(performance, "now").mockImplementation(() => monotonic);
    onRemoteRead = async () =>
      jsonResponse(nodeAlertPageFixture({ age_millis: "29000" }));
    await act(async () => {
      mount(`/alerts?target=${ALERT_PEER}`);
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: messages["alerts.refresh"] }),
      );
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(activeCount()).toBe("1");
    expect(screen.queryByText(messages["alerts.previousRecord"])).toBeNull();
    expect(remoteReads()).toHaveLength(1);
    // Changing wall time does not give the received snapshot a fresh lifetime.
    vi.setSystemTime(Date.now() - 60_000);
    monotonic += 2000;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(screen.getByText(messages["alerts.previousRecord"])).toBeTruthy();
    expect(screen.getByText(messages["alerts.remoteUnknown"])).toBeTruthy();
    expect(activeCount()).toBe("—");
    expect(remoteReads()).toHaveLength(1);
    expect(localReads()).toHaveLength(0);
  });
  it("keeps policy, traffic and node actions attached to the selected node without reading its downstream directory", async () => {
    onRemoteRead = async () =>
      jsonResponse(
        nodeAlertPageFixture({
          active_count: 3,
          items: (
            [
              { kind: "policy", code: "policy_not_applied" },
              { kind: "traffic_checkpoint", code: "traffic_checkpoint_failed" },
              { kind: "node_tls", code: "node_tls_identity_expired" },
            ] as const
          ).map((incident, index) => ({
            ...alertEvidence,
            ...incident,
            id: String(index + 1),
            origin_node_id: ALERT_PEER,
          })),
        }),
      );
    await readSelectedNode();
    await screen.findByText(messages["alerts.code.policy_not_applied"]);
    expect(
      screen
        .getByRole("link", { name: messages["alerts.openPolicy"] })
        .getAttribute("href"),
    ).toBe(`/users?target=${ALERT_PEER}`);
    expect(
      screen
        .getByRole("link", { name: messages["alerts.openTraffic"] })
        .getAttribute("href"),
    ).toBe(`/traffic?scope=node&target=${ALERT_PEER}`);
    const tls = screen
      .getByText(messages["alerts.code.node_tls_identity_expired"])
      .closest("tr")!;
    expect(within(tls).getByRole("link").getAttribute("href")).toBe("/nodes");
    expect(
      within(tls).getByText(messages["fleet.nodeLocationHint"]),
    ).toBeTruthy();
    expect(remoteReads()).toHaveLength(1);
    expect(localReads()).toHaveLength(0);
  });
  it("keeps remote snapshots manual across visibility and keyboard node changes", async () => {
    onRemoteRead = async (url) => {
      const node_id = url.pathname.split("/")[4];
      return jsonResponse(
        nodeAlertPageFixture({
          node_id,
          active_count: 2,
          items: [
            alertFixture({ origin_node_id: node_id }),
            {
              ...alertEvidence,
              id: "2",
              origin_node_id: node_id,
              kind: "health_catalog",
              code: "health_catalog_unavailable",
            },
          ],
        }),
      );
    };
    vi.useFakeTimers();
    await act(async () => {
      mount(`/alerts?target=${ALERT_PEER}`);
    });
    expect(screen.getByText(messages["alerts.remoteUnread"])).toBeTruthy();
    expect(remoteReads()).toHaveLength(0);
    expect(localReads()).toHaveLength(0);
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: messages["alerts.refresh"] }),
      );
    });
    expect(remoteReads()).toHaveLength(1);
    expect(screen.getByText(messages["alerts.remoteSnapshot"])).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: messages["alerts.openNodeResources"] })
        .getAttribute("href"),
    ).toBe(`/resources?target=${ALERT_PEER}`);
    await setVisibility("hidden");
    await setVisibility("visible");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS * 3);
    });
    expect(remoteReads()).toHaveLength(1);
    const picker = screen.getByRole("combobox", {
      name: messages["control.scope"],
    });
    await act(async () => {
      picker.focus();
      fireEvent.keyDown(picker, { key: " ", keyCode: 32, which: 32 });
    });
    expect(picker.getAttribute("aria-expanded")).toBe("true");
    await act(async () => {
      fireEvent.keyDown(picker, { key: "ArrowDown", keyCode: 40, which: 40 });
    });
    await act(async () => {
      fireEvent.keyDown(picker, { key: "Enter", keyCode: 13, which: 13 });
      fireEvent.keyUp(picker, { key: "Enter", keyCode: 13, which: 13 });
    });
    expect(picker.getAttribute("aria-expanded")).toBe("false");
    expect(screen.getByText(messages["alerts.remoteUnread"])).toBeTruthy();
    expect(screen.queryByText(messages["alerts.remoteSnapshot"])).toBeNull();
    expect(remoteReads()).toHaveLength(1);
    expect(localReads()).toHaveLength(0);
  });

  it("opens a current read-only address on the alert node and isolates another node's same ID", async () => {
    await readSelectedNode();
    const first = await screen.findByRole("link", {
      name: messages["resources.lookupOpen"],
    });
    expect(first.getAttribute("href")).toBe(
      `/resources?target=${ALERT_PEER}&address=${ALERT_RESOURCE}`,
    );
    fireEvent.click(first);
    await screen.findByText("192.0.2.20");
    expect(screen.getByText(messages["resources.lookupReadOnly"])).toBeTruthy();
    const previousRead = Promise.withResolvers<Response>();
    const currentRead = onAddressRead;
    onAddressRead = (url) =>
      url.pathname.includes(ALERT_PEER)
        ? previousRead.promise
        : currentRead(url);
    const readAgain = screen
      .getByText(messages["users.refresh"])
      .closest("button")!;
    await waitFor(() => {
      expect(readAgain.disabled).toBe(false);
      expect(readAgain.classList.contains("ant-btn-loading")).toBe(false);
    });
    fireEvent.click(readAgain);
    await waitFor(() => expect(addressReads()).toHaveLength(2));
    const oldSignal = addressReads()[1][1]?.signal;
    fireEvent.click(screen.getByRole("link", { name: "test.other" }));
    await screen.findByText(messages["alerts.remoteUnread"]);
    expect(oldSignal?.aborted).toBe(true);
    expect(remoteReads()).toHaveLength(1);
    await refresh();
    const other = await screen.findByRole("link", {
      name: messages["resources.lookupOpen"],
    });
    expect(other.getAttribute("href")).toBe(
      `/resources?target=${OTHER_PEER}&address=${ALERT_RESOURCE}`,
    );
    fireEvent.click(other);
    await screen.findByText("2001:db8::30");
    await act(async () =>
      previousRead.resolve(jsonResponse(addressPage("192.0.2.99"))),
    );
    expect(screen.queryByText("192.0.2.99")).toBeNull();
    expect(addressReads().map(([url]) => String(url))).toEqual([
      `/api/v1/targets/${ALERT_PEER}/proxy/addresses/${ALERT_RESOURCE}`,
      `/api/v1/targets/${ALERT_PEER}/proxy/addresses/${ALERT_RESOURCE}`,
      `/api/v1/targets/${OTHER_PEER}/proxy/addresses/${ALERT_RESOURCE}`,
    ]);
    const reads = fetcher.mock.calls;
    expect(
      reads.some(([input]) =>
        /\/api\/v1\/proxy\/|\/(?:policy|owner|command|health)$/.test(
          String(input),
        ),
      ),
    ).toBe(false);
    fireEvent.click(screen.getByRole("link", { name: "test.first" }));
    await screen.findByText(messages["alerts.remoteUnread"]);
    expect(screen.queryByText(messages["alerts.remoteSnapshot"])).toBeNull();
    expect(remoteReads()).toHaveLength(2);
    expect(localReads()).toHaveLength(0);
  });

  it("keeps failed history visibly stale and does not turn unsupported or absent monitoring into recovery", async () => {
    onRemoteRead = async () =>
      jsonResponse(
        nodeAlertPageFixture({
          active_count: 0,
          recent_count: 1,
          items: [
            alertFixture({
              origin_node_id: ALERT_PEER,
              status: "recovered",
              ended_at_unix_ms: "1780000002000",
            }),
          ],
        }),
      );
    mount(`/alerts?target=${ALERT_PEER}`);
    await screen.findByText(messages["alerts.remoteUnread"]);
    fireEvent.click(
      screen.getByRole("tab", { name: messages["alerts.recent"] }),
    );
    await refresh();
    await screen.findByText(messages["alerts.remoteRecovered"]);
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
    onRemoteRead = async () =>
      jsonResponse({ error: { code: "node_unavailable" } }, 502);
    await refresh();
    await screen.findByText(messages["alerts.remoteFailed"]);
    expect(screen.getByText(messages["alerts.retained"])).toBeTruthy();
    expect(screen.getByText(messages["alerts.previousRecord"])).toBeTruthy();
    expect(screen.getByText(messages["alerts.stale"])).toBeTruthy();
    expect(screen.queryByText(messages["alerts.remoteRecovered"])).toBeNull();
    onRemoteRead = async () =>
      jsonResponse({ error: { code: "node_protocol_unsupported" } }, 502);
    await refresh();
    await screen.findByText(messages["resources.upgradeTarget"]);
    expect(screen.getByTestId("session-phase").textContent).toBe(
      "authenticated",
    );
    onRemoteRead = async () =>
      jsonResponse(
        nodeAlertPageFixture({
          coverage: {
            local_egress: false,
            local_traffic: false,
            local_proxy_expected: false,
            local_management_https: false,
            local_node_tls: false,
            local_proxy_tls: false,
          },
          observed_at_unix_ms: null,
          age_millis: null,
          active_count: 0,
          items: [],
        }),
      );
    await refresh();
    await screen.findByText(messages["alerts.remoteUnknown"]);
    expect(screen.queryByText(messages["alerts.emptyRecent"])).toBeNull();
    expect(localReads()).toHaveLength(0);
  });

  it("discards late responses after scope and session changes without reading the replacement node", async () => {
    const first = Promise.withResolvers<Response>();
    onRemoteRead = () => first.promise;
    await readSelectedNode();
    await waitFor(() => expect(remoteReads()).toHaveLength(1));
    const firstSignal = remoteReads()[0][1]?.signal;
    fireEvent.click(screen.getByRole("link", { name: "test.other" }));
    await screen.findByText(messages["alerts.remoteUnread"]);
    expect(firstSignal?.aborted).toBe(true);
    expect(remoteReads()).toHaveLength(1);
    await act(async () => first.resolve(jsonResponse(nodeAlertPageFixture())));
    expect(screen.queryByText(messages["alerts.remoteSnapshot"])).toBeNull();
    const second = Promise.withResolvers<Response>();
    onRemoteRead = () => second.promise;
    await refresh();
    await waitFor(() => expect(remoteReads()).toHaveLength(2));
    const secondSignal = remoteReads()[1][1]?.signal;
    authenticated = false;
    fireEvent.click(screen.getByRole("button", { name: "test.session" }));
    await waitFor(() =>
      expect(screen.getByTestId("session-phase").textContent).toBe("anonymous"),
    );
    expect(secondSignal?.aborted).toBe(true);
    await act(async () => second.resolve(jsonResponse(nodeAlertPageFixture())));
    expect(screen.queryByText(messages["alerts.remoteSnapshot"])).toBeNull();
    expect(localReads()).toHaveLength(0);
  });
});

describe("alert observation and lifecycle display", () => {
  it("shows opt-in background observations locally and routes each preserved source without contacting it", async () => {
    const page = alertPageFixture({
      active_count: 2,
      coverage: { ...alertPageFixture().coverage, remote_observation: true },
      items: [
        alertFixture({ origin_node_id: ALERT_PEER }),
        remoteObservationFixture(OTHER_PEER),
      ],
    });
    onRead = async () => jsonResponse(page);
    mount();
    await screen.findByText(
      messages["alerts.code.remote_observation_unavailable"],
    );
    fireEvent.click(
      screen.getByRole("button", { name: messages["alerts.coverage"] }),
    );
    expect(screen.getByText(messages["alerts.backgroundHint"])).toBeTruthy();
    expect(
      screen.getAllByText(messages["alerts.foreignObservation"]),
    ).toHaveLength(2);
    expect(
      screen
        .getByRole("link", { name: messages["resources.lookupOpen"] })
        .getAttribute("href"),
    ).toBe(`/resources?target=${ALERT_PEER}&address=${ALERT_RESOURCE}`);
    const failedRow = screen
      .getByText(messages["alerts.code.remote_observation_unavailable"])
      .closest("tr")!;
    expect(
      within(failedRow)
        .getByRole("link", { name: messages["alerts.openNode"] })
        .getAttribute("href"),
    ).toBe("/nodes");
    expect(within(failedRow).getAllByText(OTHER_PEER)).toHaveLength(2);
    expect(remoteReads()).toHaveLength(0);
    expect(readsAt("/node")).toHaveLength(1);
    await refresh();
    await waitFor(() => expect(localReads()).toHaveLength(2));
    expect(readsAt("/node")).toHaveLength(1);
    expect(remoteReads()).toHaveLength(0);
  });
  it("explains disabled background collection instead of treating an unread empty source as healthy", async () => {
    onRead = async () =>
      jsonResponse(
        alertPageFixture({
          active_count: 0,
          items: [],
          observed_at_unix_ms: null,
          age_millis: null,
        }),
      );
    mount();
    await screen.findByText(messages["alerts.backgroundDisabled"]);
    fireEvent.click(
      screen.getByRole("button", { name: messages["alerts.coverage"] }),
    );
    await screen.findByText(messages["alerts.backgroundDisabledHint"]);
    expect(screen.queryByText(messages["alerts.backgroundHint"])).toBeNull();
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
    expect(activeCount()).toBe("—");
    expect(screen.queryByText(messages["alerts.emptyActive"])).toBeNull();
    expect(remoteReads()).toHaveLength(0);
  });
  it("links forwarding faults to Nodes and policy faults to Users", async () => {
    const actions = [
      ["proxy_not_running", "/nodes"],
      ["proxy_drain_failed", "/nodes"],
      ["proxy_drain_interrupted", "/nodes"],
      ["policy_not_applied", "/users"],
      ["policy_publication_unavailable", "/users"],
    ] as const;
    onRead = async () =>
      jsonResponse(
        alertPageFixture({
          active_count: actions.length,
          items: actions.map(([code], index) => ({
            ...alertEvidence,
            id: String(index + 1),
            kind: "policy",
            code,
          })),
        }),
      );
    mount();
    await screen.findByText(messages["alerts.code.proxy_drain_failed"]);
    for (const [code, path] of actions) {
      const reason = messages[`alerts.code.${code}`];
      const row = screen.getByText(reason).closest("tr");
      expect(row).not.toBeNull();
      expect(within(row!).getByRole("link").getAttribute("href")).toBe(path);
    }
    expect(remoteReads()).toHaveLength(0);
  });
  it("keeps HTTPS and TLS metadata on the local node and labels stale evidence as previous", async () => {
    const items = (
      [
        { kind: "management_https", code: "https_identity_unavailable" },
        { kind: "node_tls", code: "node_tls_identity_expired" },
        {
          kind: "proxy_tls",
          code: "proxy_tls_identity_metadata_unavailable",
          resource_id: ALERT_RESOURCE,
        },
      ] as const
    ).map((incident, index) => ({
      ...alertEvidence,
      ...incident,
      id: String(index + 1),
    }));
    const page = alertPageFixture({
      active_count: items.length,
      coverage: {
        ...alertPageFixture().coverage,
        local_proxy_expected: false,
        local_management_https: true,
        local_node_tls: true,
        local_proxy_tls: true,
      },
      items,
    });
    onRead = async (url) =>
      jsonResponse(
        url.searchParams.get("state") === "recent"
          ? {
              ...page,
              active_count: 0,
              recent_count: 1,
              items: [
                {
                  ...items[0],
                  status: "recovered",
                  evidence_fresh: true,
                  ended_at_unix_ms: "1780000002000",
                },
              ],
            }
          : page,
      );
    mount();
    await screen.findByText(messages["alerts.code.https_identity_unavailable"]);
    for (const item of items) {
      const row = screen
        .getByText(messages[`alerts.code.${item.code}`])
        .closest("tr")!;
      expect(
        within(row)
          .getByRole("link", {
            name: messages["alerts.openNode"],
          })
          .getAttribute("href"),
      ).toBe("/nodes");
    }
    expect(
      screen.queryByRole("link", { name: messages["alerts.openTraffic"] }),
    ).toBeNull();
    fireEvent.click(
      screen.getByRole("button", { name: messages["alerts.coverage"] }),
    );
    for (const label of [
      "alerts.localManagementHttps",
      "alerts.localNodeTls",
      "alerts.localProxyTls",
      "alerts.managementHttpsHint",
    ] as const)
      expect(screen.getByText(messages[label])).toBeTruthy();

    items[0].evidence_fresh = false;
    items[1].evidence_fresh = false;
    await refresh();
    for (const reason of [
      messages["alerts.code.https_identity_unavailable"],
      messages["alerts.code.node_tls_identity_expired"],
    ]) {
      await screen.findByText(
        messages["alerts.previousObservation"].replace("{reason}", reason),
      );
      expect(screen.queryByText(reason)).toBeNull();
    }
    expect(screen.getAllByText(messages["alerts.stale"])).toHaveLength(2);
    expect(screen.getAllByText(messages["alerts.status.active"])).toHaveLength(
      items.length,
    );
    fireEvent.click(
      screen.getByRole("tab", { name: messages["alerts.recent"] }),
    );
    await screen.findByText(messages["alerts.status.recovered"]);
    expect(
      screen.getByText(
        messages["alerts.previousObservation"].replace(
          "{reason}",
          messages["alerts.code.https_identity_unavailable"],
        ),
      ),
    ).toBeTruthy();
    expect(
      screen.queryByText(messages["alerts.code.https_identity_unavailable"]),
    ).toBeNull();
    expect(remoteReads()).toHaveLength(0);
  });

  it("keeps stale failures active and separates recovered and unmonitored history", async () => {
    onRead = async (url) =>
      url.searchParams.get("state") === "recent"
        ? jsonResponse(
            alertPageFixture({
              active_count: 0,
              recent_count: 2,
              dropped: "18446744073709551615",
              items: [
                alertFixture({
                  status: "recovered",
                  ended_at_unix_ms: "1780000002000",
                }),
                alertFixture({
                  id: "2",
                  status: "unmonitored",
                  evidence_fresh: false,
                  code: "egress_timed_out",
                  ended_at_unix_ms: "1780000003000",
                }),
              ],
            }),
          )
        : jsonResponse(
            alertPageFixture({
              items: [alertFixture({ evidence_fresh: false })],
            }),
          );
    mount();
    await screen.findByText(messages["alerts.code.egress_connection_refused"]);
    expect(screen.getByText(messages["alerts.stale"])).toBeTruthy();
    expect(screen.getByText(messages["alerts.status.active"])).toBeTruthy();
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
    expect(
      screen
        .getByRole("link", { name: messages["resources.lookupOpen"] })
        .getAttribute("href"),
    ).toBe(`/resources?address=${ALERT_RESOURCE}`);
    fireEvent.click(
      screen.getByRole("tab", { name: messages["alerts.recent"] }),
    );
    await screen.findByText(messages["alerts.status.recovered"]);
    expect(
      screen.getByText(messages["alerts.status.unmonitored"]),
    ).toBeTruthy();
    expect(
      screen.getByText(messages["alerts.code.egress_timed_out"]),
    ).toBeTruthy();
    expect(screen.getByText(/18,446,744,073,709,551,615/)).toBeTruthy();
  });

  it("retains a failed read without claiming a current zero problem count", async () => {
    mount();
    await screen.findByText(messages["alerts.code.egress_connection_refused"]);
    onRead = async () =>
      jsonResponse({ error: { code: "alerts_unavailable" } }, 503);
    await refresh();
    await screen.findByText(messages["alerts.unavailable"]);
    expect(screen.getByText(messages["alerts.retained"])).toBeTruthy();
    expect(
      screen.getByText(messages["alerts.code.egress_connection_refused"]),
    ).toBeTruthy();
    expect(screen.queryByText(messages["alerts.emptyActive"])).toBeNull();
    onRead = async () =>
      jsonResponse(
        alertPageFixture({
          boot_id: "AwMDAwMDAwMDAwMDAwMDAw",
          active_count: 0,
          items: [],
        }),
      );
    await refresh();
    await screen.findByText(messages["alerts.emptyActive"]);
    await screen.findByText(messages["alerts.restarted"]);
    expect(screen.queryByText(messages["alerts.retained"])).toBeNull();
  });

  it.each([null, ALERT_PEER])(
    "keeps the prior snapshot on a cursor conflict and restarts on explicit refresh (peer=%s)",
    async (peer) => {
      const reads = peer ? remoteReads : localReads;
      const origin_node_id = peer ?? ALERT_NODE;
      const page = {
        active_count: 11,
        items: Array.from({ length: 10 }, (_, index) =>
          alertFixture({ id: String(index + 1), origin_node_id }),
        ),
        next_cursor: "opaque:page/2",
      };
      const first = peer ? nodeAlertPageFixture(page) : alertPageFixture(page);
      const response = async (url: URL) =>
        url.searchParams.has("after")
          ? jsonResponse({ error: { code: "alerts_changed" } }, 409)
          : jsonResponse(first);
      if (peer) {
        onRemoteRead = response;
        await readSelectedNode();
      } else {
        onRead = response;
        mount();
      }
      await screen.findAllByText(
        messages["alerts.code.egress_connection_refused"],
      );
      fireEvent.click(
        screen.getByRole("button", { name: messages["users.next"] }),
      );
      await screen.findByText(messages["alerts.changed"]);
      const reason = peer
        ? "alerts.previousRecord"
        : "alerts.code.egress_connection_refused";
      expect(screen.getAllByText(messages[reason])).toHaveLength(10);
      expect(reads().at(-1)?.[0]).toContain("after=opaque%3Apage%2F2");
      const before = reads().length;
      await refresh();
      await waitFor(() =>
        expect(screen.queryByText(messages["alerts.changed"])).toBeNull(),
      );
      expect(reads()).toHaveLength(before + 1);
      expect(reads().at(-1)?.[0]).not.toContain("after=");
    },
  );

  it("serializes local polling and cancels when hidden or the session changes", async () => {
    vi.useFakeTimers();
    await act(async () => {
      mount();
    });
    expect(
      screen.getByText(messages["alerts.code.egress_connection_refused"]),
    ).toBeTruthy();
    const late = Promise.withResolvers<Response>();
    onRead = () => late.promise;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS);
    });
    expect(localReads()).toHaveLength(2);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS);
    });
    expect(localReads()).toHaveLength(2);
    const hiddenSignal = localReads()[1][1]?.signal;
    await setVisibility("hidden");
    expect(hiddenSignal?.aborted).toBe(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS * 3);
    });
    expect(localReads()).toHaveLength(2);
    onRead = async () => jsonResponse(alertPageFixture());
    await setVisibility("visible");
    expect(localReads()).toHaveLength(3);
    await act(async () =>
      late.resolve(
        jsonResponse(alertPageFixture({ active_count: 0, items: [] })),
      ),
    );
    expect(screen.queryByText(messages["alerts.emptyActive"])).toBeNull();
    const sessionLate = Promise.withResolvers<Response>();
    onRead = () => sessionLate.promise;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS);
    });
    expect(localReads()).toHaveLength(4);
    const sessionSignal = localReads()[3][1]?.signal;
    authenticated = false;
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "test.session" }));
    });
    expect(sessionSignal?.aborted).toBe(true);
    expect(screen.getByTestId("session-phase").textContent).toBe("anonymous");
    await act(async () =>
      sessionLate.resolve(jsonResponse(alertPageFixture())),
    );
    expect(
      screen.queryByText(messages["alerts.code.egress_connection_refused"]),
    ).toBeNull();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ALERT_POLL_MS * 2);
    });
    expect(localReads()).toHaveLength(4);
  });

  it("waits for visibility before the first read and cancels it when leaving", async () => {
    visibility = "hidden";
    const late = Promise.withResolvers<Response>();
    onRead = () => late.promise;
    const mounted = mount();
    await screen.findByText(messages["alerts.paused"]);
    expect(localReads()).toHaveLength(0);
    await setVisibility("visible");
    await waitFor(() => expect(localReads()).toHaveLength(1));
    const signal = localReads()[0][1]?.signal;
    mounted.unmount();
    expect(signal?.aborted).toBe(true);
    await act(async () => late.resolve(jsonResponse(alertPageFixture())));
    expect(localReads()).toHaveLength(1);
  });
});
