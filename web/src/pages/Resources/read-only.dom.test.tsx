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
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  LOCAL,
  PEER,
  jsonResponse,
  nodeFixture,
  policyFixture,
  sessionFixture,
  targetFixture,
} from "../../api/client.fixtures";
import type { HealthSnapshot } from "../../api/health";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import { resourcesHref } from "../../routing/scope";
import ResourcesPage from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

const OTHER = "ICEiIyQlJicoKSorLC0uLw";
const ADDRESS = "AwMDAwMDAwMDAwMDAwMDAw";
const SECOND = "BAQEBAQEBAQEBAQEBAQEBA";
const local = "/api/v1";
const peer = `${local}/targets/${PEER}`;
const other = `${local}/targets/${OTHER}`;
const exact = `/proxy/addresses/${ADDRESS}`;
const health = "/proxy/health?limit=10";
const firstTarget = targetFixture();
const secondTarget = targetFixture({ node_id: OTHER, name: "Other child" });
const record = (ip: string, id = ADDRESS) => ({
  revision: "9",
  item: {
    id,
    name: "Directory entry",
    ip,
    prefix_id: null,
    state: "retired",
    revision: "2",
  },
});

let controller: ReturnType<typeof useManagement>["controller"];
let reads: Record<string, () => Response | Promise<Response>>;
let requests: { path: string; signal?: AbortSignal | null }[];
let unexpected: string[];
const paths = () => requests.map(({ path }) => path);

beforeEach(() => {
  requests = [];
  unexpected = [];
  reads = {
    "/api/v1/auth/session": () => jsonResponse(sessionFixture()),
    "/api/v1/targets?limit=25": () =>
      jsonResponse({
        items: [firstTarget, secondTarget],
        next_cursor: null,
        controller_available: true,
      }),
    [peer]: () => jsonResponse(firstTarget),
    [other]: () => jsonResponse(secondTarget),
  };
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      requests.push({ path, signal: init?.signal });
      if (init?.method !== "GET" || !reads[path]) {
        unexpected.push(`${init?.method} ${path}`);
        throw new Error("Unexpected resource request");
      }
      return reads[path]();
    },
  );
});

afterEach(() => {
  expect(unexpected).toEqual([]);
});

function SessionProbe() {
  controller = useManagement().controller;
  return null;
}

function mount(location: string) {
  const router = createMemoryRouter(
    [{ path: "/resources", element: <ResourcesPage /> }],
    { initialEntries: [location] },
  );
  render(
    <ConfigProvider theme={{ token: { motion: false } }}>
      <ManagementProvider>
        <SessionProbe />
        <ManagementGate>
          <RouterProvider router={router} />
        </ManagementGate>
      </ManagementProvider>
    </ConfigProvider>,
  );
  return router;
}

async function expireSession() {
  reads["/api/v1/auth/session"] = () =>
    jsonResponse({ error: { code: "authentication_required" } }, 403);
  await act(() => controller.check());
  expect(controller.snapshot().phase).toBe("anonymous");
}

describe("exact address lookup", () => {
  it("reads the same ID in each scope without loading a catalog or offering edits", async () => {
    reads[local + exact] = () => jsonResponse(record("192.0.2.10"));
    reads[peer + exact] = () => jsonResponse(record("192.0.2.20"));
    reads[other + exact] = () => jsonResponse(record("2001:db8::30"));
    const router = mount(resourcesHref(null, ADDRESS));
    await screen.findByText("192.0.2.10");
    await act(() => router.navigate(resourcesHref(PEER, ADDRESS)));
    await screen.findByText("192.0.2.20");
    expect(screen.queryByText("192.0.2.10")).toBeNull();
    await act(() => router.navigate(resourcesHref(OTHER, ADDRESS)));
    await screen.findByText("2001:db8::30");
    expect(screen.queryByText("192.0.2.20")).toBeNull();
    expect(paths().filter((path) => path.endsWith(exact))).toEqual([
      local + exact,
      peer + exact,
      other + exact,
    ]);
    expect(screen.getByText(messages["resources.lookupReadOnly"])).toBeTruthy();
    expect(screen.getByText(messages["resources.healthHint"])).toBeTruthy();
    for (const key of ["register", "drain", "resume", "retire"] as const)
      expect(
        screen.queryByRole("button", { name: messages[`resources.${key}`] }),
      ).toBeNull();
  });

  it("rejects an IP or overlong ID and reads the list only on explicit return", async () => {
    reads[local + exact] = () => jsonResponse(record("192.0.2.10"));
    const router = mount(resourcesHref(null, ADDRESS));
    await screen.findByText("192.0.2.10");
    const form = screen.getByRole("form", {
      name: messages["resources.lookupTitle"],
    });
    const input = within(form).getByLabelText<HTMLInputElement>(
      messages["resources.lookupId"],
    );
    expect(input.maxLength).toBeGreaterThan(ADDRESS.length + 1);
    const before = requests.length;
    for (const invalid of ["192.0.2.1", `${ADDRESS}x`]) {
      fireEvent.change(input, { target: { value: invalid } });
      fireEvent.submit(form);
      expect(screen.getByText(messages["resources.idRule"])).toBeTruthy();
      expect(input.value).toBe(invalid);
      expect(requests).toHaveLength(before);
    }
    reads[`${local}/proxy/addresses/${SECOND}`] = () =>
      jsonResponse(record("192.0.2.11", SECOND));
    fireEvent.change(input, { target: { value: SECOND } });
    fireEvent.submit(form);
    await screen.findByText("192.0.2.11");
    expect(router.state.location.search).toBe(`?address=${SECOND}`);
    reads["/api/v1/proxy/policy"] = () =>
      jsonResponse(policyFixture(LOCAL, { saved_revision: "9" }));
    reads["/api/v1/proxy/addresses?limit=25"] = () =>
      jsonResponse({
        revision: "9",
        items: [record("192.0.2.12").item],
        next_cursor: null,
      });
    fireEvent.click(screen.getByText(messages["resources.lookupBrowse"]));
    await screen.findByText("192.0.2.12");
    expect(router.state.location.search).toBe("");
    expect(screen.getByText(messages["resources.register"])).toBeTruthy();
  });

  it("separates missing target, missing address, unsupported lookup and failed read", async () => {
    reads[peer] = () =>
      jsonResponse({ error: { code: "resource_not_found" } }, 404);
    mount(resourcesHref(PEER, ADDRESS));
    await screen.findByText(messages["resources.lookupTargetFailed"]);
    for (const [status, code, message] of [
      [403, "node_control_denied", "control.denied"],
      [502, "node_unavailable", "control.unavailable"],
    ] as const) {
      reads[peer] = () => jsonResponse({ error: { code } }, status);
      fireEvent.click(screen.getByText(messages["users.refresh"]));
      await screen.findByText(messages[message]);
    }
    expect(paths()).not.toContain(peer + exact);

    reads[peer] = () => jsonResponse(firstTarget);
    for (const [status, code, message] of [
      [404, "resource_not_found", "resources.lookupNotFound"],
      [502, "node_protocol_unsupported", "resources.upgradeTarget"],
      [403, "node_control_denied", "resources.lookupFailed"],
    ] as const) {
      reads[peer + exact] = () => jsonResponse({ error: { code } }, status);
      fireEvent.click(screen.getByText(messages["users.refresh"]));
      await screen.findByText(messages[message]);
    }
    reads[peer + exact] = () => Promise.reject(new TypeError("Offline"));
    await act(async () =>
      fireEvent.click(screen.getByText(messages["users.refresh"])),
    );
    expect(screen.getByText(messages["resources.lookupFailed"])).toBeTruthy();
    expect(controller.snapshot().phase).toBe("authenticated");
    expect(paths().filter((path) => path === peer + exact)).toHaveLength(4);
  });

  it("cancels both target and record reads across navigation and history", async () => {
    const target = Promise.withResolvers<Response>();
    reads[peer] = () => target.promise;
    reads[other + exact] = () => jsonResponse(record("2001:db8::30"));
    const router = mount(resourcesHref(PEER, ADDRESS));
    await waitFor(() => expect(paths()).toContain(peer));
    const pending = requests.find(({ path }) => path === peer)!;
    await act(() => router.navigate(resourcesHref(OTHER, ADDRESS)));
    await screen.findByText("2001:db8::30");
    expect(pending.signal?.aborted).toBe(true);
    await act(async () => target.resolve(jsonResponse(firstTarget)));
    expect(paths()).not.toContain(peer + exact);

    const address = Promise.withResolvers<Response>();
    reads[peer] = () => jsonResponse(firstTarget);
    reads[peer + exact] = () => address.promise;
    await act(() => router.navigate(-1));
    await waitFor(() => expect(paths()).toContain(peer + exact));
    const request = requests.find(({ path }) => path === peer + exact)!;
    await act(() => router.navigate(1));
    expect(request.signal?.aborted).toBe(true);
    await act(async () => address.resolve(jsonResponse(record("192.0.2.99"))));
    expect(screen.queryByText("192.0.2.99")).toBeNull();
    expect(screen.getByText("2001:db8::30")).toBeTruthy();
    expect(router.state.location.search).toBe(
      `?target=${OTHER}&address=${ADDRESS}`,
    );
  });

  it("ignores late replies after cancel and after session loss", async () => {
    const cancelled = Promise.withResolvers<Response>();
    reads[peer + exact] = () => cancelled.promise;
    mount(resourcesHref(PEER, ADDRESS));
    await waitFor(() => expect(paths()).toContain(peer + exact));
    const request = requests.at(-1)!;
    fireEvent.click(screen.getByText(messages["users.cancel"]));
    expect(request.signal?.aborted).toBe(true);
    await act(async () =>
      cancelled.resolve(jsonResponse(record("192.0.2.98"))),
    );
    expect(
      screen.getByText(messages["resources.lookupCancelled"]),
    ).toBeTruthy();
    expect(screen.queryByText("192.0.2.98")).toBeNull();

    const late = Promise.withResolvers<Response>();
    reads[peer + exact] = () => late.promise;
    await act(async () =>
      fireEvent.click(screen.getByText(messages["users.refresh"])),
    );
    const retry = requests.at(-1)!;
    expect(retry.path).toBe(peer + exact);
    expect(retry.signal?.aborted).toBe(false);
    await expireSession();
    expect(retry.signal?.aborted).toBe(true);
    await act(async () => late.resolve(jsonResponse(record("192.0.2.97"))));
    expect(screen.queryByText("192.0.2.97")).toBeNull();
    expect(screen.queryByText(messages["resources.lookupReadOnly"])).toBeNull();
  });
});

const TCP_TARGET = "198.51.100.10:443";
const EXPIRED_TARGET = "198.51.100.11:443";
const unloaded: HealthSnapshot = {
  boot_id: "BQUFBQUFBQUFBQUFBQUFBQ",
  sequence: "0",
  catalog_revision: null,
  catalog_loaded: false,
  catalog_error: null,
  catalog_observed_at_unix_ms: null,
  catalog_age_millis: null,
  in_flight: 0,
  entries: [],
  next_cursor: null,
};
function snapshot(ip: string): HealthSnapshot {
  const success = {
    outcome: "success",
    sequence: "7",
    observed_at_unix_ms: Date.now() - 10,
    age_millis: 10,
    latency_millis: 0,
  } as const;
  return {
    ...unloaded,
    boot_id: SECOND,
    sequence: "7",
    // An unrelated policy change can be newer than this inventory.
    catalog_revision: "2",
    catalog_loaded: true,
    catalog_observed_at_unix_ms: success.observed_at_unix_ms,
    catalog_age_millis: 10,
    entries: [
      {
        address_id: ADDRESS,
        address_revision: "2",
        ip,
        checks: [
          { ...success, kind: "bind", target: null },
          { ...success, kind: "tcp", target: TCP_TARGET },
          {
            kind: "tcp",
            target: EXPIRED_TARGET,
            outcome: "unknown",
            sequence: "6",
            observed_at_unix_ms: Date.now() - 180_000,
            age_millis: 180_000,
            latency_millis: 0,
          },
        ],
      },
    ],
  };
}

async function openHealthTab() {
  await screen.findByText(messages["users.apiOnly"]);
  const tab = screen.getByRole("tab", {
    name: messages["resources.observations"],
  });
  await waitFor(() =>
    expect(tab.getAttribute("aria-disabled")).not.toBe("true"),
  );
  fireEvent.click(tab);
}

function guidance(caption: string, advice: string) {
  const row = screen.getByText(caption).closest("tr")!;
  const button = within(row).getByRole("button", {
    name: messages["resources.guidanceTitle"],
    expanded: false,
  });
  button.focus();
  fireEvent.keyDown(button, { key: "Enter", code: "Enter", keyCode: 13 });
  expect(within(row).getByText(advice)).toBeTruthy();
  return row;
}

describe("scoped health observations", () => {
  beforeEach(() => {
    reads["/api/v1/node"] = () => jsonResponse(nodeFixture(LOCAL));
    for (const [path, id] of [
      [local, LOCAL],
      [peer, PEER],
      [other, OTHER],
    ]) {
      reads[path + "/proxy/policy"] = () =>
        jsonResponse(policyFixture(id, { saved_revision: "9" }));
      reads[path + "/proxy/prefixes?limit=25"] = () =>
        jsonResponse({ revision: "9", items: [], next_cursor: null });
    }
  });

  it("opens distinct bind, TCP and expired guidance without probing and clears it on restart", async () => {
    reads[local + health] = () => jsonResponse(snapshot("192.0.2.10"));
    mount(resourcesHref());
    await openHealthTab();
    await screen.findByText(EXPIRED_TARGET);
    const before = requests.length;
    const pageSize = screen.getByRole("combobox", {
      name: messages["resources.pageSize"],
    });
    expect(pageSize.tabIndex).toBeGreaterThanOrEqual(0);
    pageSize.focus();
    expect(document.activeElement).toBe(pageSize);
    guidance(
      messages["resources.bind"],
      messages["resources.guidance.bindSuccess"],
    );
    guidance(TCP_TARGET, messages["resources.guidance.tcpSuccess"]);
    const expired = guidance(
      EXPIRED_TARGET,
      messages["resources.guidance.unknown"],
    );
    expect(within(expired).getByText("180000")).toBeTruthy();
    expect(expired.closest(".management-data-table")).not.toBeNull();
    expect(expired.querySelector("td")?.getAttribute("data-label")).toBe(
      messages["resources.ip"],
    );
    expect(
      within(expired).getByRole("link", { name: ADDRESS }).getAttribute("href"),
    ).toBe(`/resources?address=${ADDRESS}`);
    expect(requests).toHaveLength(before);

    const next = Promise.withResolvers<Response>();
    reads[local + health] = () => next.promise;
    fireEvent.click(screen.getByText(messages["resources.readLatestSnapshot"]));
    expect(screen.queryByText(messages["resources.guidanceTitle"])).toBeNull();
    await act(async () => next.resolve(jsonResponse(unloaded)));
    await screen.findByText(messages["resources.catalogNotLoaded"]);
    expect(screen.getByText(messages["resources.restartHint"])).toBeTruthy();
    expect(screen.getByText(unloaded.boot_id)).toBeTruthy();
    expect(screen.queryByText(TCP_TARGET)).toBeNull();
    expect(paths().slice(before)).toEqual([local + health]);
  });

  it("waits for the selected target and drops old evidence on denial without a local retry", async () => {
    const router = mount(resourcesHref(PEER));
    await screen.findByText(messages["users.apiOnly"]);
    const metadata = Promise.withResolvers<Response>();
    reads[peer] = () => metadata.promise;
    reads[peer + health] = () => jsonResponse(snapshot("192.0.2.20"));
    const before = requests.length;
    await openHealthTab();
    expect(paths().slice(before)).toEqual([peer]);
    await act(async () => metadata.resolve(jsonResponse(firstTarget)));
    await screen.findByText(TCP_TARGET);
    const tcp = guidance(TCP_TARGET, messages["resources.guidance.tcpSuccess"]);
    expect(
      within(tcp).getByRole("link", { name: ADDRESS }).getAttribute("href"),
    ).toBe(`/resources?target=${PEER}&address=${ADDRESS}`);
    reads[peer] = () => jsonResponse(firstTarget);
    reads[peer + health] = () =>
      jsonResponse({ error: { code: "node_control_denied" } }, 403);
    fireEvent.click(screen.getByText(messages["resources.readLatestSnapshot"]));
    await screen.findByText(messages["control.denied"]);
    expect(controller.snapshot().phase).toBe("authenticated");
    expect(screen.queryByText(TCP_TARGET)).toBeNull();
    expect(
      screen.queryByText(messages["resources.guidance.tcpSuccess"]),
    ).toBeNull();
    expect(paths().slice(before)).toEqual([
      peer,
      peer + health,
      peer,
      peer + health,
    ]);
    expect(router.state.location.search).toBe(`?target=${PEER}`);
  });

  it("discards old observations across node changes and session loss", async () => {
    const late = Promise.withResolvers<Response>();
    reads[peer + health] = () => late.promise;
    reads[other + health] = () => jsonResponse(snapshot("192.0.2.30"));
    const router = mount(resourcesHref(PEER));
    await openHealthTab();
    await waitFor(() => expect(paths()).toContain(peer + health));
    const first = requests.at(-1)!;
    await act(() => router.navigate(resourcesHref(OTHER)));
    await openHealthTab();
    await screen.findByText(TCP_TARGET);
    guidance(TCP_TARGET, messages["resources.guidance.tcpSuccess"]);
    expect(first.signal?.aborted).toBe(true);
    await act(async () => late.resolve(jsonResponse(snapshot("192.0.2.20"))));
    expect(screen.queryByText("192.0.2.20")).toBeNull();
    expect(screen.getAllByText("192.0.2.30")).toHaveLength(3);
    expect(
      screen.getByText(messages["resources.guidance.tcpSuccess"]),
    ).toBeTruthy();

    const refresh = Promise.withResolvers<Response>();
    reads[other + health] = () => refresh.promise;
    await act(async () =>
      fireEvent.click(
        screen.getByText(messages["resources.readLatestSnapshot"]),
      ),
    );
    const pending = requests.at(-1)!;
    expect(pending.path).toBe(other + health);
    expect(
      screen.queryByText(messages["resources.guidance.tcpSuccess"]),
    ).toBeNull();
    await expireSession();
    expect(pending.signal?.aborted).toBe(true);
    await act(async () =>
      refresh.resolve(jsonResponse(snapshot("192.0.2.30"))),
    );
    expect(screen.queryByText(TCP_TARGET)).toBeNull();
    expect(screen.queryByText(messages["resources.guidanceTitle"])).toBeNull();
    expect(paths().filter((path) => path.endsWith(health))).toEqual([
      peer + health,
      other + health,
      other + health,
    ]);
  });
});
