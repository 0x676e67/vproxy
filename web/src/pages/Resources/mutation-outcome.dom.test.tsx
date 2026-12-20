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
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { Pool } from "../../api/routing";
import { capabilityFixture } from "../../api/presets.fixtures";
import { ManagementProvider } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import ResourcesPage from "./index";

// Keep Resources, forms, session ownership and strict response decoders real.
// Only Umi exports, captions, synthetic fetch and missing jsdom APIs differ.
vi.mock("@umijs/max", () => import("react-router-dom"));
vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({
    t: (key: string) => key,
    intl: { locale: "en-US" },
  }),
}));

const LOCAL = "A".repeat(22);
const POOL = "AQEBAQEBAQEBAQEBAQEBAQ";
const ADDRESS = "AgICAgICAgICAgICAgICAg";
const PEER = "AwMDAwMDAwMDAwMDAwMDAw";
const POOL_NAME = "Shared fixture pool";
const target = targetFixture({
  node_id: PEER,
  name: "Remote resource fixture",
  origin: "https://child.example:9443",
  revision: "7",
  observed: { epoch: "2", policy_revision: "1" },
});
const direct = `/targets/${PEER}/proxy/changes`;
let writes: { path: string; method: string; body: unknown }[];
let unexpected: string[];
let revision: string;
let offline: boolean;
let memberIds: string[];
let pools: Pool[];
let owner: string | null;
const poolValue = (): Pool => ({
  id: POOL,
  name: POOL_NAME,
  family: "v4",
  state: "active",
  member_count: memberIds.length,
  revision,
});

beforeEach(() => {
  writes = [];
  unexpected = [];
  offline = false;
  revision = "1";
  pools = [];
  owner = LOCAL;
  memberIds = [];
});
afterEach(() => {
  expect(unexpected).toEqual([]);
});

function mount(
  peer: string | null,
  write?: (request: RequestInit) => Response | Promise<Response>,
) {
  const base = peer ? `/targets/${peer}` : "";
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const path = new URL(
        String(input),
        "https://manager.example",
      ).pathname.replace(/^\/api\/v1/, "");
      const method = init.method ?? "GET";
      if (method !== "GET") {
        writes.push({ path, method, body: JSON.parse(String(init.body)) });
        if (write) return write(init);
      } else {
        if (path === "/auth/session") return jsonResponse(sessionFixture());
        if (path === "/targets")
          return jsonResponse({
            items: peer ? [target] : [],
            next_cursor: null,
            controller_available: true,
          });
        if (peer && path === "/node")
          return jsonResponse(nodeFixture(LOCAL, { name: "Manager" }));
        if (peer && path === base) return jsonResponse(target);
        if (offline && path === base + "/proxy/policy")
          return jsonResponse({ error: { code: "node_unavailable" } }, 502);
        if (path === base + "/proxy/policy")
          return jsonResponse(
            policyFixture(peer ?? LOCAL, {
              saved_revision: revision,
              controller_node_id: peer ? owner : null,
              controller_epoch: peer ? "2" : "1",
            }),
          );
        if (path === base + "/proxy/prefixes" || path === base + "/proxy/pools")
          return jsonResponse({
            revision,
            items: path.endsWith("/pools") ? pools : [],
            next_cursor: null,
          });
        if (path === `${base}/proxy/pools/${POOL}/members`)
          return jsonResponse({
            revision,
            items: memberIds,
            next_cursor: null,
          });
        if (path === base + "/proxy/presets")
          return jsonResponse({
            ...capabilityFixture(),
            node_id: peer ?? LOCAL,
          });
        if (path === `${base}/proxy/pools/${POOL}/presets`)
          return jsonResponse({
            revision,
            item: { pool_id: POOL, default_preset: null },
          });
      }
      unexpected.push(`${method} ${path}`);
      throw new Error("Unexpected resource request");
    },
  );
  const router = createMemoryRouter(
    [
      { path: "/resources", element: <ResourcesPage /> },
      { path: "/users", element: <p>Other fixture page</p> },
    ],
    { initialEntries: [peer ? `/resources?target=${peer}` : "/resources"] },
  );
  render(
    <ConfigProvider
      theme={{ token: { motion: false } }}
      wave={{ disabled: true }}
    >
      <ManagementProvider>
        <ManagementGate>
          <RouterProvider router={router} />
        </ManagementGate>
      </ManagementProvider>
    </ConfigProvider>,
  );
  return router;
}
function button(caption: string, region: HTMLElement = document.body) {
  return within(region).getByText(caption).closest("button")!;
}
function catalogRefresh() {
  return button(
    "users.refresh",
    document.querySelector<HTMLElement>(".ant-pro-table")!,
  );
}

async function openPools() {
  const tab = await screen.findByRole("tab", { name: "resources.pools" });
  await waitFor(() => expect(catalogRefresh().disabled).toBe(false));
  fireEvent.click(tab);
  await waitFor(() => expect(catalogRefresh().disabled).toBe(false));
}
async function submitPool() {
  fireEvent.click(button("resources.register"));
  const dialog = await screen.findByRole("dialog");
  fireEvent.change(within(dialog).getByLabelText("resources.name"), {
    target: { value: POOL_NAME },
  });
  await act(async () => fireEvent.click(button("users.save", dialog)));
}
function poolRow() {
  return screen.getByText(POOL_NAME).closest("tr")!;
}
async function proposePoolPreset() {
  fireEvent.click(button("presets.title", poolRow()));
  const drawer = await screen.findByRole("dialog");
  const input = await within(drawer).findByLabelText("presets.default");
  fireEvent.mouseDown(input);
  expect(input.getAttribute("aria-expanded")).toBe("true");
  fireEvent.click(
    await screen.findByText("linux", {
      selector: ".ant-select-item-option-content",
    }),
  );
  await act(async () => fireEvent.click(button("users.save", drawer)));
  const title = await screen.findByText("presets.confirm");
  return title.closest<HTMLElement>('[role="dialog"]')!;
}

describe("direct resource changes", () => {
  it("refreshes a saved pool and uses the new revision for its preset", async () => {
    const reply = Promise.withResolvers<Response>();
    mount(PEER, () => {
      if (writes.length === 1) {
        revision = "2";
        pools = [poolValue()];
        return jsonResponse({
          revision,
          controller_epoch: "2",
          applied: false,
          result: { kind: "routing", data: { kind: "pool", data: pools[0] } },
        });
      }
      return reply.promise;
    });
    await openPools();
    await submitPool();
    await screen.findByText("change.saved");
    await screen.findByText(POOL_NAME);
    const confirmation = await proposePoolPreset();
    const confirm = button("users.confirm", confirmation);
    await act(async () => {
      fireEvent.click(confirm);
      fireEvent.click(confirm);
    });
    expect(writes).toHaveLength(2);
    expect(confirmation.isConnected).toBe(true);
    expect(button("users.cancel", confirmation).disabled).toBe(true);
    revision = "3";
    await act(async () =>
      reply.resolve(
        jsonResponse({
          revision,
          controller_epoch: "2",
          applied: true,
          result: {
            kind: "pool_preset",
            data: { pool_id: POOL, default_preset: "linux" },
          },
        }),
      ),
    );
    await screen.findByText("change.applied");
    const commands = [
      {
        kind: "routing",
        data: { action: "create_pool", name: POOL_NAME, family: "v4" },
      },
      { kind: "pool_preset", data: { pool_id: POOL, default_preset: "linux" } },
    ];
    expect(writes).toEqual(
      commands.map((change, index) => ({
        path: direct,
        method: "POST",
        body: {
          expected_target_revision: "7",
          request: {
            expected_node_id: PEER,
            expected_epoch: "2",
            expected_revision: String(index + 1),
            change,
          },
        },
      })),
    );
  });

  it("distinguishes an offline peer from a lost reply and never retries on refresh", async () => {
    mount(PEER, () => {
      if (writes.length === 1)
        return jsonResponse({ error: { code: "node_unavailable" } }, 502);
      revision = "2";
      pools = [poolValue()];
      return jsonResponse({ error: { code: "node_change_unknown" } }, 502);
    });
    await openPools();
    await submitPool();
    await screen.findByText("control.unavailable");
    expect(screen.queryByText("change.unknown")).toBeNull();
    expect(writes).toHaveLength(1);
    fireEvent.click(catalogRefresh());
    await waitFor(() =>
      expect(button("resources.register").disabled).toBe(false),
    );
    expect(writes).toHaveLength(1);
    await submitPool();
    await screen.findByText("change.unknown");
    expect(button("resources.register").disabled).toBe(true);
    offline = true;
    fireEvent.click(catalogRefresh());
    await screen.findByText("control.unavailable");
    expect(screen.getByText("change.unknown")).toBeTruthy();
    offline = false;
    fireEvent.click(catalogRefresh());
    await screen.findByText(POOL_NAME);
    expect(screen.queryByText("change.unknown")).toBeNull();
    expect(screen.queryByText("change.saved")).toBeNull();
    expect(writes.map(({ path }) => path)).toEqual([direct, direct]);
  });

  it("keeps members readable but blocks edits without delegated ownership", async () => {
    owner = null;
    pools = [poolValue()];
    memberIds = [ADDRESS];
    mount(PEER);
    await openPools();
    await screen.findByText(POOL_NAME);
    expect(button("resources.register").disabled).toBe(true);
    fireEvent.click(button("resources.members", poolRow()));
    await screen.findByText(ADDRESS);
    expect(button("resources.addMember").disabled).toBe(true);
    expect(button("resources.removeMember").disabled).toBe(true);
    expect(writes).toHaveLength(0);
  });

  it("uses the latest member list revision on the second change", async () => {
    pools = [poolValue()];
    mount(null, () => {
      memberIds = writes.length === 1 ? [ADDRESS] : [];
      revision = writes.length === 1 ? "2" : "3";
      return jsonResponse({
        revision,
        controller_epoch: "1",
        applied: false,
        result: { kind: "routing", data: { kind: "pool", data: poolValue() } },
      });
    });
    await openPools();
    await screen.findByText(POOL_NAME);
    fireEvent.click(button("resources.members", poolRow()));
    const drawer = await screen.findByRole("dialog");
    await waitFor(() =>
      expect(button("resources.addMember", drawer).disabled).toBe(false),
    );
    fireEvent.click(button("resources.addMember", drawer));
    const input = await screen.findByLabelText("resources.id");
    fireEvent.change(input, { target: { value: ADDRESS } });
    await act(async () => fireEvent.click(button("users.save")));
    const memberCell = (await within(drawer).findByText(ADDRESS)).closest("td");
    expect(writes).toHaveLength(1);
    expect(memberCell?.getAttribute("data-label")).toBe("resources.id");
    expect(memberCell?.closest(".management-data-table")).not.toBeNull();
    fireEvent.click(button("resources.removeMember", drawer));
    await screen.findByText("resources.removeHint");
    await act(async () => fireEvent.click(button("users.confirm")));
    await waitFor(() => {
      expect(button("resources.addMember", drawer).disabled).toBe(false);
      expect(within(drawer).queryByText(ADDRESS)).toBeNull();
    });
    expect(writes).toEqual(
      ["add_pool_member", "remove_pool_member"].map((action, index) => ({
        path: "/proxy/changes",
        method: "POST",
        body: {
          expected_node_id: LOCAL,
          expected_epoch: "1",
          expected_revision: String(index + 1),
          change: {
            kind: "routing",
            data: { action, pool_id: POOL, address_id: ADDRESS },
          },
        },
      })),
    );
  });

  it("cancels an outstanding save on navigation and never applies its reply to another view", async () => {
    let signal: AbortSignal | null | undefined;
    const { promise: pending, resolve: finish } =
      Promise.withResolvers<Response>();
    const router = mount(null, (request) => {
      signal = request.signal;
      return pending;
    });
    await openPools();
    await submitPool();
    await waitFor(() => expect(writes).toHaveLength(1));
    const dialog = screen.getByRole("dialog");
    expect(
      within(dialog).getByLabelText("resources.name").hasAttribute("disabled"),
    ).toBe(true);
    expect(button("users.cancel", dialog).disabled).toBe(true);
    await act(() => router.navigate("/users"));
    expect(signal?.aborted).toBe(true);
    await act(() => router.navigate("/resources"));
    await openPools();
    await act(async () =>
      finish(
        jsonResponse({
          revision: "2",
          controller_epoch: "1",
          applied: false,
          result: {
            kind: "routing",
            data: { kind: "pool", data: { ...poolValue(), revision: "2" } },
          },
        }),
      ),
    );
    expect(screen.queryByText("resources.saved")).toBeNull();
    expect(writes).toHaveLength(1);
  });
});
