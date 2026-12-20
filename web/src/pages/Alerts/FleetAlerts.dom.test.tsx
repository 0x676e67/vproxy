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
  ALERT_NODE,
  ALERT_PEER,
  ALERT_RESOURCE,
  ALERT_BOOT,
  nodeAlertPageFixture,
} from "../../api/alerts.fixtures";
import {
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { Target } from "../../api/targets";
import { ManagementProvider, useManagement } from "../../auth/context";
import messages from "../../locales/en-US";
import FleetAlerts from "./FleetAlerts";
import { FLEET_POLL_MS } from "./fleet";
vi.mock("@umijs/max", () => import("../../test/umi"));

const ids = [ALERT_RESOURCE, ALERT_BOOT, ALERT_PEER];
const page = (node_id: string) => nodeAlertPageFixture({ node_id });
let visibility: DocumentVisibilityState,
  targets: Target[],
  registryReads: number;
let requests: { url: URL; signal: AbortSignal | null }[];
let remote: (url: URL) => Promise<Response>;
let localReply: () => Response;
beforeEach(() => {
  visibility = "visible";
  targets = ids.map((node_id, index) =>
    targetFixture({ node_id, name: `Child ${index}` }),
  );
  registryReads = 0;
  requests = [];
  remote = async (url) => jsonResponse(page(url.pathname.split("/")[4]));
  localReply = () => jsonResponse(page(ALERT_NODE));
  vi.spyOn(document, "visibilityState", "get").mockImplementation(
    () => visibility,
  );
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "https://manager.example/");
      if (url.pathname === "/api/v1/auth/session")
        return jsonResponse(sessionFixture());
      if (url.pathname === "/api/v1/node")
        return jsonResponse(nodeFixture(ALERT_NODE, { name: "Local" }));
      if (url.pathname === "/api/v1/targets") {
        registryReads++;
        return jsonResponse({
          items: targets,
          next_cursor: null,
          controller_available: true,
        });
      }
      if (
        String(input) === "/api/v1/operations-alerts?state=active&limit=1" &&
        init?.method === "GET"
      )
        return localReply();
      if (/^\/api\/v1\/targets\/[^/]+\/operations-alerts$/.test(url.pathname)) {
        requests.push({ url, signal: init?.signal ?? null });
        return remote(url);
      }
      throw new Error("Unexpected fixture request");
    },
  );
});
function Host() {
  const { controller, state } = useManagement();
  if (state.phase !== "authenticated") return state.phase;
  return (
    <>
      <button onClick={() => void controller.check()}>test.session</button>
      <FleetAlerts />
    </>
  );
}
function mount() {
  return render(
    <MemoryRouter>
      <ConfigProvider
        theme={{ token: { motion: false } }}
        wave={{ disabled: true }}
      >
        <ManagementProvider>
          <Host />
        </ManagementProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}
const click = (key: keyof typeof messages) =>
  fireEvent.click(screen.getByRole("button", { name: messages[key] }));
describe("bounded explicit fleet reads", () => {
  it("excludes incomplete readings and expires the remaining cards without polling", async () => {
    vi.useFakeTimers();
    let monotonic = 10_000;
    vi.spyOn(performance, "now").mockImplementation(() => monotonic);
    localReply = () =>
      jsonResponse({ ...page(ALERT_NODE), age_millis: "29000" });
    remote = async (url) => {
      const node = url.pathname.split("/")[4];
      return jsonResponse({
        ...page(node),
        age_millis: node === ids[1] ? null : "29000",
        collection_error: node === ids[2],
      });
    };
    await act(async () => {
      mount();
    });
    await act(async () => click("fleet.start"));
    expect(screen.getAllByText(messages["fleet.state.read"])).toHaveLength(2);
    expect(screen.getAllByText(messages["fleet.state.stale"])).toHaveLength(2);
    expect(screen.getByText(messages["alerts.collectionError"])).toBeTruthy();
    vi.setSystemTime(Date.now() - 60_000);
    monotonic += 2000;
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
    expect(screen.getAllByText(messages["fleet.state.stale"])).toHaveLength(4);
    expect(
      screen.getByText(
        messages["fleet.known"].replace("{known}", "0").replace("{total}", "4"),
      ),
    ).toBeTruthy();
    const card = screen.getByText("Child 0").closest<HTMLElement>(".ant-card")!;
    expect(within(card).getAllByText(messages["fleet.unknown"])).toHaveLength(
      2,
    );
    expect(requests).toHaveLength(3);
    expect(registryReads).toBe(2);
  });
  it("limits manual rounds to two concurrent reads and polls only after completion", async () => {
    vi.useFakeTimers();
    targets.push(
      targetFixture({ node_id: "BAQEBAQEBAQEBAQEBAQEBA", state: "paused" }),
    );
    const pending = ids.map(() => Promise.withResolvers<Response>());
    const respond = remote;
    remote = (url) => pending[ids.indexOf(url.pathname.split("/")[4])].promise;
    await act(async () => {
      mount();
    });
    expect(registryReads).toBe(0);
    expect(requests).toHaveLength(0);
    await act(async () => click("fleet.start"));
    await act(async () => vi.advanceTimersByTimeAsync(1000));
    expect(requests).toHaveLength(2);
    await act(async () => pending[0].resolve(jsonResponse(page(ids[0]))));
    expect(requests.map(({ url }) => url.pathname.split("/")[4])).toEqual(ids);
    expect(registryReads).toBe(1);
    expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
    await act(async () => {
      pending[1].resolve(jsonResponse(page(ids[1])));
      pending[2].resolve(jsonResponse(page(ids[2])));
    });
    expect(screen.getByText(messages["fleet.state.paused"])).toBeTruthy();
    expect(screen.getAllByText(messages["fleet.state.read"])).toHaveLength(4);
    expect(registryReads).toBe(2);
    for (const { url } of requests) {
      expect(url.searchParams.get("limit")).toBe("1");
      expect(url.searchParams.has("after")).toBe(false);
    }
    const card = screen.getByText("Child 0").closest<HTMLElement>(".ant-card")!;
    expect(within(card).getByRole("link").getAttribute("href")).toBe(
      `/alerts?target=${ids[0]}`,
    );

    remote = respond;
    await act(async () => vi.advanceTimersByTimeAsync(FLEET_POLL_MS - 1));
    expect(requests).toHaveLength(3);
    await act(async () => vi.advanceTimersByTimeAsync(1));
    expect(requests).toHaveLength(6);
    expect(registryReads).toBe(4);
    await act(async () => click("fleet.stop"));
    expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
  });
  it.each(["hidden", "session"])(
    "cancels on %s change and ignores late replies until explicit restart",
    async (change) => {
      const pending = Promise.withResolvers<Response>();
      remote = () => pending.promise;
      mount();
      fireEvent.click(
        await screen.findByRole("button", { name: messages["fleet.start"] }),
      );
      await waitFor(() => expect(requests).toHaveLength(2));
      if (change === "hidden") {
        visibility = "hidden";
        act(() => {
          document.dispatchEvent(new Event("visibilitychange"));
        });
      } else {
        fireEvent.click(screen.getByRole("button", { name: "test.session" }));
      }
      await waitFor(() =>
        expect(requests.every((row) => row.signal?.aborted)).toBe(true),
      );
      await act(async () => {
        if (change === "hidden") {
          visibility = "visible";
          document.dispatchEvent(new Event("visibilitychange"));
        }
        pending.resolve(jsonResponse(page(ids[0])));
      });
      expect(
        await screen.findByRole("button", { name: messages["fleet.start"] }),
      ).toHaveProperty("disabled", false);
      expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
      expect(requests).toHaveLength(2);
      expect(registryReads).toBe(1);
    },
  );
  it("marks a completed round unknown when target revision drifts instead of publishing successful old results or rescanning indefinitely", async () => {
    localReply = () => {
      targets[0] = { ...targets[0], revision: "2" };
      return jsonResponse(page(ALERT_NODE));
    };
    mount();
    fireEvent.click(
      await screen.findByRole("button", { name: messages["fleet.start"] }),
    );
    await screen.findByText(messages["fleet.registryChanged"]);
    expect(registryReads).toBe(2);
    expect(requests).toHaveLength(3);
    expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
    expect(
      screen
        .getByRole("button", { name: messages["fleet.start"] })
        .hasAttribute("disabled"),
    ).toBe(false);
  });
  it("propagates expired local authentication before any remote node read", async () => {
    localReply = () =>
      jsonResponse({ error: { code: "authentication_required" } }, 403);
    mount();
    fireEvent.click(
      await screen.findByRole("button", { name: messages["fleet.start"] }),
    );
    await screen.findByText("anonymous");
    expect(requests).toHaveLength(0);
    expect(screen.queryByText(messages["fleet.state.read"])).toBeNull();
  });
});
