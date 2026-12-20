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
import { Link, MemoryRouter } from "react-router-dom";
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
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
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
let onRead: (url: URL) => Promise<Response>;
let onRemoteRead: (url: URL) => Promise<Response>;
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
      <Link to={`/alerts?target=${OTHER_PEER}`}>test.other</Link>
      <ManagementGate>
        <AlertsPage />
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
  onRemoteRead = async () => jsonResponse(nodeAlertPageFixture());
  vi.spyOn(document, "visibilityState", "get").mockImplementation(
    () => visibility,
  );
  fetcher.mockReset().mockImplementation(async (input) => {
    const url = new URL(String(input), "https://manager.example");
    if (url.pathname === "/api/v1/auth/session")
      return authenticated
        ? jsonResponse(sessionFixture())
        : jsonResponse({ error: { code: "authentication_required" } }, 403);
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

describe("explicit selected-node operations alert reads", () => {
  it("keeps resource, policy, traffic and node actions attached to the selected node", async () => {
    const items = [
      alertFixture({ origin_node_id: ALERT_PEER }),
      ...(
        [
          { kind: "policy", code: "policy_not_applied" },
          { kind: "traffic_checkpoint", code: "traffic_checkpoint_failed" },
          { kind: "node_tls", code: "node_tls_identity_expired" },
          { kind: "health_catalog", code: "health_catalog_unavailable" },
        ] as const
      ).map((incident, index) => ({
        ...alertEvidence,
        ...incident,
        id: String(index + 2),
        origin_node_id: ALERT_PEER,
      })),
    ];
    onRemoteRead = async () =>
      jsonResponse(nodeAlertPageFixture({ active_count: items.length, items }));
    await readSelectedNode();
    await screen.findByText(messages["alerts.code.policy_not_applied"]);
    for (const [label, href] of [
      [
        "resources.lookupOpen",
        `/resources?target=${ALERT_PEER}&address=${ALERT_RESOURCE}`,
      ],
      ["alerts.openNodeResources", `/resources?target=${ALERT_PEER}`],
      ["alerts.openPolicy", `/users?target=${ALERT_PEER}`],
      ["alerts.openTraffic", `/traffic?scope=node&target=${ALERT_PEER}`],
    ] as const) {
      const link = screen.getByRole("link", { name: messages[label] });
      expect(link.getAttribute("href")).toBe(href);
    }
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
  it("expires a manual snapshot without rereading on visibility or keyboard node changes", async () => {
    vi.useFakeTimers();
    let monotonic = 10_000;
    vi.spyOn(performance, "now").mockImplementation(() => monotonic);
    onRemoteRead = async () =>
      jsonResponse(nodeAlertPageFixture({ age_millis: "29000" }));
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
    expect(activeCount()).toBe("1");
    // The snapshot must expire without another UI event, even after clock rollback.
    vi.setSystemTime(Date.now() - 60_000);
    monotonic += 2000;
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(screen.getByText(messages["alerts.previousRecord"])).toBeTruthy();
    expect(screen.getByText(messages["alerts.remoteUnknown"])).toBeTruthy();
    expect(activeCount()).toBe("—");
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
    await screen.findByText(messages["alerts.noData"]);
    expect(screen.getByText(messages["alerts.remoteUnknown"])).toBeTruthy();
    expect(activeCount()).toBe("—");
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
    await act(async () =>
      second.resolve(
        jsonResponse(nodeAlertPageFixture({ node_id: OTHER_PEER })),
      ),
    );
    expect(screen.queryByText(messages["alerts.remoteSnapshot"])).toBeNull();
    expect(localReads()).toHaveLength(0);
  });
});

describe("alert observation and lifecycle display", () => {
  it("routes preserved sources locally and distinguishes disabled collection from a healthy empty page", async () => {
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

    onRead = async () =>
      jsonResponse(
        alertPageFixture({
          active_count: 0,
          items: [],
          observed_at_unix_ms: null,
          age_millis: null,
        }),
      );
    await refresh();
    await screen.findAllByText(messages["alerts.backgroundDisabled"]);
    expect(readsAt("/node")).toHaveLength(1);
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
      expect(within(row!).getByRole("link").getAttribute("href")).toBe(path);
    }
    expect(remoteReads()).toHaveLength(0);
  });
  it("links local certificates to Nodes and separates stale failures, recovery and stopped monitoring", async () => {
    const certificates = [
      {
        ...alertEvidence,
        kind: "management_https",
        code: "https_identity_unavailable",
      },
      {
        ...alertEvidence,
        id: "2",
        kind: "node_tls",
        code: "node_tls_identity_expired",
      },
      {
        ...alertEvidence,
        id: "3",
        kind: "proxy_tls",
        code: "proxy_tls_identity_metadata_unavailable",
        resource_id: ALERT_RESOURCE,
      },
    ] as const;
    const page = alertPageFixture({
      active_count: certificates.length,
      coverage: {
        ...alertPageFixture().coverage,
        local_management_https: true,
        local_node_tls: true,
        local_proxy_tls: true,
      },
      items: [...certificates],
    });
    onRead = async () => jsonResponse(page);
    mount();
    await screen.findByText(messages["alerts.code.https_identity_unavailable"]);
    for (const { code } of certificates) {
      const row = screen
        .getByText(messages[`alerts.code.${code}`])
        .closest("tr")!;
      const link = within(row).getByRole("link", {
        name: messages["alerts.openNode"],
      });
      expect(link.getAttribute("href")).toBe("/nodes");
    }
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

    const [https, tls] = certificates;
    page.items = [
      { ...https, evidence_fresh: false },
      { ...tls, evidence_fresh: false },
      alertFixture({ id: "4", evidence_fresh: false }),
    ];
    await refresh();
    await screen.findByText(messages["alerts.code.egress_connection_refused"]);
    for (const { code } of [https, tls]) {
      const reason = messages[`alerts.code.${code}`];
      expect(
        screen.getByText(
          messages["alerts.previousObservation"].replace("{reason}", reason),
        ),
      ).toBeTruthy();
      expect(screen.queryByText(reason)).toBeNull();
    }
    expect(screen.getAllByText(messages["alerts.stale"])).toHaveLength(3);
    expect(screen.getAllByText(messages["alerts.status.active"])).toHaveLength(
      3,
    );
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
    expect(
      screen
        .getByRole("link", { name: messages["resources.lookupOpen"] })
        .getAttribute("href"),
    ).toBe(`/resources?address=${ALERT_RESOURCE}`);

    onRead = async () =>
      jsonResponse({
        ...page,
        active_count: 0,
        recent_count: 2,
        dropped: "18446744073709551615",
        items: [
          { ...https, status: "recovered", ended_at_unix_ms: "1780000002000" },
          alertFixture({
            id: "4",
            status: "unmonitored",
            evidence_fresh: false,
            code: "egress_timed_out",
            ended_at_unix_ms: "1780000003000",
          }),
        ],
      });
    fireEvent.click(
      screen.getByRole("tab", { name: messages["alerts.recent"] }),
    );
    const recovered = await screen.findByText(
      messages["alerts.status.recovered"],
    );
    const reason = messages["alerts.code.https_identity_unavailable"];
    expect(
      within(recovered.closest("tr")!).getByText(
        messages["alerts.previousObservation"].replace("{reason}", reason),
      ),
    ).toBeTruthy();
    const stopped = screen.getByText(messages["alerts.status.unmonitored"]);
    expect(
      within(stopped.closest("tr")!).getByText(
        messages["alerts.code.egress_timed_out"],
      ),
    ).toBeTruthy();
    expect(screen.getByText(/18,446,744,073,709,551,615/)).toBeTruthy();
    expect(remoteReads()).toHaveLength(0);
  });

  it("retains a failed read without claiming a current zero problem count", async () => {
    mount();
    await screen.findByText(messages["alerts.code.egress_connection_refused"]);
    onRead = async () =>
      jsonResponse({ error: { code: "alerts_unavailable" } }, 503);
    await refresh();
    await screen.findByText(messages["alerts.unavailable"]);
    expect(activeCount()).toBe("—");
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
      const endpoint = peer ? `targets/${peer}/operations-alerts` : "alerts";
      expect(reads().at(-1)?.[0]).toBe(
        `/api/v1/${endpoint}?state=active&after=opaque%3Apage%2F2&limit=10`,
      );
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
