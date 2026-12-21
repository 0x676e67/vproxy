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
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  LOCAL,
  PEER,
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { Address, Pool } from "../../api/routing";
import { POOL, capabilityFixture } from "../../api/presets.fixtures";
import { ManagementProvider } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import { resourcesHref } from "../../routing/scope";
import ResourcesPage from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

const ADDRESS = "AwMDAwMDAwMDAwMDAwMDAw";
const pool: Pool = {
  id: POOL,
  name: "Shared fixture pool",
  family: "v4",
  state: "active",
  member_count: 0,
  revision: "1",
};
const unavailable = () =>
  jsonResponse({ error: { code: "node_unavailable" } }, 502);
const savedPool = (revision: string, member_count = 0) =>
  jsonResponse({
    revision,
    controller_epoch: "1",
    applied: false,
    result: {
      kind: "routing",
      data: { kind: "pool", data: { ...pool, revision, member_count } },
    },
  });
let unexpected: string[];
afterEach(() => {
  expect(unexpected).toEqual([]);
});

function mount(
  peer: string | null,
  ...replies: (Response | Promise<Response>)[]
) {
  const base = peer ? `/api/v1/targets/${peer}` : "/api/v1";
  const proxy = base + "/proxy";
  const target = targetFixture({ revision: "7" });
  const policy = policyFixture(peer ?? LOCAL, {
    controller_node_id: peer ? LOCAL : null,
    controller_epoch: peer ? "2" : "1",
  });
  const catalog = {
    addresses: [] as Address[],
    pools: [] as Pool[],
    members: [] as string[],
    offline: false,
  };
  const writes: { body: unknown; signal?: AbortSignal | null }[] = [];
  const page = (items: Address[] | Pool[] | string[]) =>
    jsonResponse({ revision: policy.saved_revision, items, next_cursor: null });
  unexpected = [];
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).split("?")[0];
      if (init?.method === "POST" && path === proxy + "/changes") {
        writes.push({
          body: JSON.parse(String(init.body)),
          signal: init.signal,
        });
        const reply = replies.shift();
        if (reply) return reply;
      }
      if (init?.method === "GET") {
        if (path === "/api/v1/auth/session")
          return jsonResponse(sessionFixture());
        if (path === "/api/v1/targets")
          return jsonResponse({
            items: [target],
            next_cursor: null,
            controller_available: true,
          });
        if (peer && path === "/api/v1/node")
          return jsonResponse(nodeFixture(LOCAL));
        if (peer && path === base) return jsonResponse(target);
        if (path === proxy + "/policy")
          return catalog.offline ? unavailable() : jsonResponse(policy);
        if (path === proxy + "/addresses") return page(catalog.addresses);
        if (path === proxy + "/pools") return page(catalog.pools);
        if (path === `${proxy}/pools/${POOL}/members`)
          return page(catalog.members);
        if (path === proxy + "/presets")
          return jsonResponse({
            ...capabilityFixture(),
            node_id: policy.node_id,
          });
        if (path === `${proxy}/pools/${POOL}/presets`)
          return jsonResponse({
            revision: policy.saved_revision,
            item: { pool_id: POOL, default_preset: null },
          });
      }
      unexpected.push(`${init?.method} ${path}`);
      throw new Error("Unexpected resource request");
    },
  );
  const router = createMemoryRouter(
    [
      { path: "/resources", element: <ResourcesPage /> },
      { path: "/users", element: <p>Other page</p> },
    ],
    { initialEntries: [resourcesHref(peer)] },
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
  return { router, catalog, policy, target, writes };
}

function button(
  key: keyof typeof messages,
  region: HTMLElement = document.body,
) {
  return within(region).getByText(messages[key]).closest("button")!;
}

async function openPools() {
  const tab = await screen.findByRole("tab", {
    name: messages["resources.pools"],
  });
  await waitFor(() => expect(tab.getAttribute("aria-disabled")).toBe("false"));
  fireEvent.click(tab);
  await waitFor(() => {
    expect(tab.getAttribute("aria-selected")).toBe("true");
    expect(button("users.refresh").disabled).toBe(false);
  });
}

async function openPreset() {
  fireEvent.click(button("users.moreActions"));
  fireEvent.click(
    await screen.findByRole("menuitem", { name: messages["presets.title"] }),
  );
}

async function submitPool() {
  fireEvent.click(button("resources.register.pools"));
  const dialog = await screen.findByRole("dialog");
  fireEvent.change(within(dialog).getByLabelText(messages["resources.name"]), {
    target: { value: pool.name },
  });
  await act(async () => fireEvent.click(button("users.save", dialog)));
}

describe("direct resource changes", () => {
  it("uses the refreshed target and policy for a single confirmed pool preset save", async () => {
    const reply = Promise.withResolvers<Response>();
    const { catalog, policy, target, writes } = mount(PEER, reply.promise);
    catalog.pools = [pool];
    await openPools();
    // The editor must reread both revisions after the pool list loads.
    policy.saved_revision = "5";
    target.revision = "8";
    await openPreset();
    const drawer = await screen.findByRole("dialog");
    fireEvent.mouseDown(
      await within(drawer).findByLabelText(messages["presets.default"]),
    );
    fireEvent.click(
      await screen.findByText("linux", {
        selector: ".ant-select-item-option-content",
      }),
    );
    await act(async () => fireEvent.click(button("users.save", drawer)));
    const title = await screen.findByText(messages["presets.confirm"]);
    const confirmation = title.closest<HTMLElement>('[role="dialog"]')!;
    expect(writes).toHaveLength(0);
    const confirm = button("users.confirm", confirmation);
    await act(async () => {
      fireEvent.click(confirm);
      fireEvent.click(confirm);
    });
    expect(writes).toHaveLength(1);
    expect(confirmation.isConnected).toBe(true);
    expect(button("users.cancel", confirmation).disabled).toBe(true);
    const preset = {
      kind: "pool_preset",
      data: { pool_id: POOL, default_preset: "linux" },
    };
    expect(writes[0].body).toEqual({
      expected_target_revision: "8",
      request: {
        expected_node_id: PEER,
        expected_epoch: "2",
        expected_revision: "5",
        change: preset,
      },
    });
    policy.saved_revision = "6";
    await act(async () =>
      reply.resolve(
        jsonResponse({
          revision: "6",
          controller_epoch: "2",
          applied: true,
          result: preset,
        }),
      ),
    );
    await screen.findByText(messages["change.applied"]);
  });

  it("distinguishes an offline peer from a lost reply and never retries on refresh", async () => {
    const { catalog, policy, writes } = mount(
      PEER,
      unavailable(),
      jsonResponse({ error: { code: "node_change_unknown" } }, 502),
    );
    await openPools();
    await submitPool();
    await screen.findByText(messages["control.unavailable"]);
    expect(screen.queryByText(messages["change.unknown"])).toBeNull();
    fireEvent.click(button("users.refresh"));
    await waitFor(() =>
      expect(button("resources.register.pools").disabled).toBe(false),
    );
    expect(writes).toHaveLength(1);
    expect(writes[0].body).toEqual({
      expected_target_revision: "7",
      request: {
        expected_node_id: PEER,
        expected_epoch: "2",
        expected_revision: "1",
        change: {
          kind: "routing",
          data: { action: "create_pool", name: pool.name, family: "v4" },
        },
      },
    });
    await submitPool();
    await screen.findByText(messages["change.unknown"]);
    expect(button("resources.register.pools").disabled).toBe(true);
    catalog.offline = true;
    fireEvent.click(button("users.refresh"));
    await screen.findByText(messages["control.unavailable"]);
    expect(screen.getByText(messages["change.unknown"])).toBeTruthy();
    catalog.offline = false;
    policy.saved_revision = "2";
    catalog.pools = [{ ...pool, revision: "2" }];
    fireEvent.click(button("users.refresh"));
    await screen.findByText(pool.name);
    expect(button("resources.register.pools").disabled).toBe(false);
    expect(screen.queryByText(messages["change.unknown"])).toBeNull();
    expect(screen.queryByText(messages["change.saved"])).toBeNull();
    expect(writes).toHaveLength(2);
  });

  it("keeps pools and members readable but blocks edits without delegated ownership", async () => {
    const { policy, catalog, writes } = mount(PEER);
    policy.controller_node_id = null;
    catalog.pools = [{ ...pool, member_count: 1 }];
    catalog.members = [ADDRESS];
    await openPools();
    expect(button("resources.register.pools").disabled).toBe(true);
    await openPreset();
    await screen.findByLabelText(messages["presets.default"]);
    expect(button("users.save").disabled).toBe(true);
    fireEvent.click(button("users.cancel"));
    await waitFor(() =>
      expect(button("resources.members").disabled).toBe(false),
    );
    fireEvent.click(button("resources.members"));
    await screen.findByText(ADDRESS);
    expect(button("resources.enterId").disabled).toBe(true);
    expect(button("resources.addMember").disabled).toBe(true);
    expect(button("resources.removeMember").disabled).toBe(true);
    expect(writes).toHaveLength(0);
  });

  it("binds the selected address to the pool only on explicit add", async () => {
    const { catalog, writes } = mount(null, savedPool("2", 1));
    catalog.pools = [pool];
    const address: Address = {
      id: ADDRESS,
      ip: "192.0.2.1",
      name: "Egress",
      state: "active",
      prefix_id: null,
      revision: "1",
    };
    catalog.addresses = [
      address,
      { ...address, id: "BAQEBAQEBAQEBAQEBAQEBA", ip: "2001:db8::1" },
    ];
    await openPools();
    fireEvent.click(button("resources.members"));
    const picker = await screen.findByLabelText(
      messages["resources.chooseAddress"],
    );
    await waitFor(() => expect(picker).toHaveProperty("disabled", false));
    fireEvent.mouseDown(picker);
    const option = await screen.findByText(/192\.0\.2\.1 · Egress/);
    expect(screen.queryByText(/2001:db8::1/)).toBeNull();
    fireEvent.click(option);
    expect(writes).toHaveLength(0);
    await act(async () => fireEvent.click(button("resources.addMember")));
    expect(writes).toHaveLength(1);
    expect(writes[0].body).toMatchObject({
      change: {
        kind: "routing",
        data: { action: "add_pool_member", pool_id: POOL, address_id: ADDRESS },
      },
    });
  });

  it("removes a member at the reread list revision even if it advanced past the add receipt", async () => {
    const { catalog, policy, writes } = mount(
      null,
      savedPool("2", 1),
      savedPool("6"),
    );
    catalog.pools = [pool];
    await openPools();
    fireEvent.click(button("resources.members"));
    const drawer = await screen.findByRole("dialog");
    await waitFor(() =>
      expect(button("resources.enterId", drawer).disabled).toBe(false),
    );
    fireEvent.click(button("resources.enterId", drawer));
    const input = await screen.findByLabelText<HTMLInputElement>(
      messages["resources.lookupId"],
    );
    fireEvent.change(input, { target: { value: ADDRESS } });
    policy.saved_revision = "5";
    catalog.members = [ADDRESS];
    await act(async () =>
      fireEvent.click(button("resources.addMember", drawer)),
    );
    const memberCell = (await within(drawer).findByText(ADDRESS)).closest("td");
    expect(writes).toHaveLength(1);
    expect(memberCell?.getAttribute("data-label")).toBe(
      messages["resources.memberAddress"],
    );
    expect(memberCell?.closest(".management-data-table")).not.toBeNull();
    fireEvent.click(button("resources.removeMember", drawer));
    await screen.findByText(messages["resources.removeHint"]);
    catalog.members = [];
    policy.saved_revision = "6";
    await act(async () => fireEvent.click(button("users.confirm")));
    await waitFor(() => {
      expect(input.disabled).toBe(false);
      expect(input.value).toBe("");
      expect(within(drawer).queryByText(ADDRESS)).toBeNull();
    });
    expect(writes.map(({ body }) => body)).toEqual(
      [
        ["add_pool_member", "1"],
        ["remove_pool_member", "5"],
      ].map(([action, expected_revision]) => ({
        expected_node_id: LOCAL,
        expected_epoch: "1",
        expected_revision,
        change: {
          kind: "routing",
          data: { action, pool_id: POOL, address_id: ADDRESS },
        },
      })),
    );
  });

  it("cancels an outstanding save on navigation and ignores its reply after returning", async () => {
    const pending = Promise.withResolvers<Response>();
    const { router, writes } = mount(null, pending.promise);
    await openPools();
    await submitPool();
    await waitFor(() => expect(writes).toHaveLength(1));
    const dialog = screen.getByRole("dialog");
    expect(
      within(dialog).getByLabelText(messages["resources.name"]),
    ).toHaveProperty("disabled", true);
    expect(button("users.cancel", dialog).disabled).toBe(true);
    await act(() => router.navigate("/users"));
    expect(writes[0].signal?.aborted).toBe(true);
    await act(() => router.navigate("/resources"));
    await openPools();
    await act(async () => pending.resolve(savedPool("2")));
    expect(
      screen.queryByText(
        messages["resources.saved"].replace("{revision}", "2"),
      ),
    ).toBeNull();
    expect(screen.queryByText(pool.name)).toBeNull();
    expect(writes).toHaveLength(1);
  });
});
