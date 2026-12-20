// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://localhost/"}
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ConfigProvider } from "antd";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  nodeFixture,
  targetFixture,
  policyFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import {
  settingsFixture,
  LOCAL,
  PEER,
  LISTENER,
  GENERATION,
} from "../../api/endpointSettings.fixtures";
import { ManagementProvider } from "../../auth/context";
import EndpointButton from "./Endpoints";

vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: string) => key }),
}));
let settings: ReturnType<typeof settingsFixture>;
let write: ReturnType<
  typeof vi.fn<(path: string, init: RequestInit) => Promise<Response>>
>;
let paths: string[];
let settingsDelay: Promise<Response> | null;
let settingsSignal: AbortSignal | null;
let settingsDenied: boolean;

function savedEndpoint(listener_id: string) {
  return jsonResponse({
    controller_epoch: "1",
    revision: "5",
    applied: null,
    result: { kind: "endpoint", data: { listener_id } },
  });
}

beforeEach(() => {
  settings = settingsFixture();
  write = vi.fn();
  paths = [];
  settingsDelay = null;
  settingsSignal = null;
  settingsDenied = false;
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).replace(/^\/api\/v1/, "");
      paths.push(path);
      if (path === "/auth/session") return jsonResponse(sessionFixture());
      if (init?.method !== "GET") return write(path, init!);
      if (path === "/proxy/policy")
        return jsonResponse(policyFixture(LOCAL, { saved_revision: "9" }));
      if (path === "/node")
        return jsonResponse(nodeFixture(LOCAL, { os: "windows" }));
      if (path === "/targets/" + PEER)
        return jsonResponse(
          targetFixture({
            node_id: PEER,
            revision: "3",
            observed: { epoch: "2", policy_revision: "9" },
          }),
        );
      if (path === "/targets/" + PEER + "/proxy/policy")
        return jsonResponse(
          policyFixture(PEER, {
            saved_revision: "9",
            controller_node_id: LOCAL,
            controller_epoch: "2",
          }),
        );
      if (path.endsWith("/proxy/endpoint-settings")) {
        settingsSignal = init?.signal ?? null;
        if (settingsDenied)
          return jsonResponse({ error: { code: "node_control_denied" } }, 403);
        return settingsDelay ?? jsonResponse(settings);
      }
      throw new Error("unexpected test read");
    },
  );
});
function mount(peer: string | null = null) {
  const tree = (selected: string | null) => (
    <ConfigProvider theme={{ token: { motion: false } }}>
      <MemoryRouter>
        <ManagementProvider>
          <EndpointButton peer={selected} nodeId={selected ?? LOCAL} />
        </ManagementProvider>
      </MemoryRouter>
    </ConfigProvider>
  );
  const mounted = render(tree(peer));
  return {
    ...mounted,
    changeTarget: (selected: string | null) => mounted.rerender(tree(selected)),
  };
}
// Match each real button by its rendered caption without repeatedly computing
// the accessibility tree of the whole AntD modal in every lifecycle step.
function button(caption: string) {
  return screen.getByText(caption).closest("button")!;
}
function addressCopyButtons(): HTMLButtonElement[] {
  // These are AntD's real accessible copy controls, not a clipboard mock.
  return within(screen.getByRole("dialog")).queryAllByRole("button", {
    name: "Copy",
  }) as HTMLButtonElement[];
}
function expectAddressesNotCopyable() {
  expect(addressCopyButtons().every((copy) => copy.disabled)).toBe(true);
}
async function openEndpoints() {
  const open = button("connections.open");
  await waitFor(() => expect(open.disabled).toBe(false));
  fireEvent.click(open);
}
async function edit() {
  const name = "connections.editAddress";
  const editButton = (await screen.findByText(name)).closest("button")!;
  fireEvent.click(
    within(editButton.parentElement!).getByRole("button", { name }),
  );
  return screen.findByLabelText("connections.mode.hidden");
}
async function hide() {
  fireEvent.click(await edit());
  fireEvent.click(button("connections.saveDeclaration"));
}
describe("persistent selected-node endpoint modal", () => {
  it("requires explicit refresh after CAS conflict without rebasing a dirty form", async () => {
    mount();
    await openEndpoints();
    const hidden = await edit();
    settings = { ...settings, revision: "5" };
    write.mockResolvedValue(
      jsonResponse({ error: { code: "endpoint_revision_changed" } }, 409),
    );
    expect(screen.queryByRole("combobox")).toBeNull();
    expect(screen.getByText("AUTO")).toBeTruthy();
    expect(screen.queryByLabelText(/password/i)).toBeNull();
    fireEvent.click(hidden);
    await screen.findByText("connections.hiddenHint");
    expect(screen.queryByLabelText("connections.clientHost")).toBeNull();
    fireEvent.click(button("connections.saveDeclaration"));
    await screen.findByText("connections.declarationChanged");
    expect(write).toHaveBeenCalledTimes(1);
    expect(
      JSON.parse(String(write.mock.calls[0][1].body)).expected_revision,
    ).toBe("4");
    expect(button("connections.saveDeclaration").disabled).toBe(true);
    fireEvent.click(button("connections.readLatest"));
    await screen.findByText("connections.editAddress");
    // Refresh discards the old draft; a second mutation requires a new edit.
    expect(screen.queryByRole("radio")).toBeNull();
    expect(within(screen.getByRole("dialog")).getByText("5")).toBeTruthy();
    expect(button("connections.editAddress").disabled).toBe(false);
    expect(write).toHaveBeenCalledTimes(1);
  });

  it("keeps a lost save observation-only after a fresh read and same-scope reopen", async () => {
    write.mockRejectedValue(new Error("transport lost"));
    mount();
    await openEndpoints();
    await hide();
    const notice = await screen.findByText("connections.writeUnknown");
    expect(notice.closest(".ant-collapse")).toBeNull();
    fireEvent.click(button("connections.saveDeclaration"));
    fireEvent.click(button("connections.readLatest"));
    await screen.findByText("connections.editAddress");
    expect(button("connections.editAddress").disabled).toBe(true);
    fireEvent.click(button("connections.close"));
    await openEndpoints();
    await screen.findByText("connections.writeUnknown");
    await screen.findByText("connections.editAddress");
    expect(button("connections.editAddress").disabled).toBe(true);
    expectAddressesNotCopyable();
    expect(button("connections.beginNewDeclaration").disabled).toBe(true);
    fireEvent.click(button("connections.readLatest"));
    await waitFor(() => {
      expect(button("connections.beginNewDeclaration").disabled).toBe(false);
      const readLatest = button("connections.readLatest");
      expect(readLatest.disabled).toBe(false);
      expect(readLatest.classList.contains("ant-btn-loading")).toBe(false);
    });
    expect(button("connections.editAddress").disabled).toBe(true);
    const { promise, resolve: finish } = Promise.withResolvers<Response>();
    settingsSignal = null;
    settingsDelay = promise;
    const readLatest = button("connections.readLatest");
    const beginNew = button("connections.beginNewDeclaration");
    const readStart = paths.length;
    try {
      // Prove the read claimed its slot before this old button can start intent.
      act(() => {
        fireEvent.click(readLatest);
        expect(paths.slice(readStart)).toEqual(["/proxy/policy"]);
        expect(beginNew.disabled).toBe(false);
        fireEvent.click(beginNew);
      });
      await waitFor(() => expect(settingsSignal).not.toBeNull());
      expect(settingsSignal!.aborted).toBe(false);
      expect(screen.getByText("connections.writeUnknown")).toBeTruthy();
      expect(button("connections.beginNewDeclaration").disabled).toBe(true);
      expect(button("connections.editAddress").disabled).toBe(true);
      expectAddressesNotCopyable();
      expect(write).toHaveBeenCalledTimes(1);
    } finally {
      settingsDelay = null;
      await act(async () => {
        finish(jsonResponse(settings));
      });
    }
    await waitFor(() =>
      expect(button("connections.beginNewDeclaration").disabled).toBe(false),
    );
    fireEvent.click(button("connections.beginNewDeclaration"));
    expect(button("connections.editAddress").disabled).toBe(false);
    expect(screen.queryByText("connections.writeUnknown")).toBeNull();
    expect(screen.getByText("connections.newDeclarationNotice")).toBeTruthy();
    expect(addressCopyButtons()).toHaveLength(3);
    expect(write).toHaveBeenCalledTimes(1);
  });

  it("shows a denied refresh alongside an unknown save without exposing stale endpoints", async () => {
    settings = settingsFixture(PEER);
    write.mockResolvedValue(
      jsonResponse({ error: { code: "node_change_unknown" } }, 502),
    );
    mount(PEER);
    await openEndpoints();
    await hide();
    await screen.findByText("connections.writeUnknown");
    const [path, request] = write.mock.calls[0];
    expect(path).toBe(`/targets/${PEER}/proxy/changes`);
    expect(JSON.parse(String(request.body))).toMatchObject({
      expected_target_revision: "3",
      request: {
        expected_epoch: "2",
        expected_revision: "4",
        change: { data: { listener_id: LISTENER, generation: GENERATION } },
      },
    });
    settingsDenied = true;
    fireEvent.click(button("connections.readLatest"));
    await screen.findByText("control.denied");
    expect(screen.getByText("connections.writeUnknown")).toBeTruthy();
    expect(screen.queryByText("connections.editAddress")).toBeNull();
    expect(screen.queryByText("http://startup.example:1080")).toBeNull();
    expect(button("connections.beginNewDeclaration").disabled).toBe(true);
    expect(write).toHaveBeenCalledTimes(1);
    expect(paths).not.toContain("/proxy/endpoint-settings");
  });

  it("cancels a read on close and ignores an abort-insensitive late response", async () => {
    const { promise, resolve: finish } = Promise.withResolvers<Response>();
    settingsDelay = promise;
    mount();
    await openEndpoints();
    await waitFor(() => expect(settingsSignal).not.toBeNull());
    fireEvent.click(button("connections.close"));
    expect(settingsSignal!.aborted).toBe(true);
    await act(async () => {
      finish(jsonResponse(settingsFixture()));
    });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(write).not.toHaveBeenCalled();
  });

  it("discards an old node's late read when the target changes without remounting auth", async () => {
    const { promise, resolve: finish } = Promise.withResolvers<Response>();
    settingsDelay = promise;
    const mounted = mount();
    await openEndpoints();
    await waitFor(() => expect(settingsSignal).not.toBeNull());
    const oldSignal = settingsSignal!;
    settingsDelay = null;
    settings = settingsFixture(PEER);
    mounted.changeTarget(PEER);
    await screen.findByRole("button", { name: "connections.editAddress" });
    expect(oldSignal.aborted).toBe(true);
    await act(async () => {
      finish(jsonResponse(settingsFixture()));
    });
    expect(within(screen.getByRole("dialog")).queryByText(LOCAL)).toBeNull();
    expect(within(screen.getByRole("dialog")).getByText(PEER)).toBeTruthy();
    expect(write).not.toHaveBeenCalled();
  });

  it("keeps a closed dispatched write unknown despite a late reply without polluting another node", async () => {
    const { promise, resolve: finish } = Promise.withResolvers<Response>();
    write.mockReturnValue(promise);
    const mounted = mount();
    await openEndpoints();
    await hide();
    await waitFor(() => expect(write).toHaveBeenCalledTimes(1));
    fireEvent.click(
      screen.getByRole("button", { name: /connections\.saveDeclaration$/ }),
    );
    const oldSignal = write.mock.calls[0][1].signal!;
    fireEvent.click(button("connections.close"));
    expect(oldSignal.aborted).toBe(true);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("connections.declarationSaved")).toBeNull();
    expect(write).toHaveBeenCalledTimes(1);
    await openEndpoints();
    await screen.findByText("connections.writeUnknown");
    await screen.findByText("connections.editAddress");
    expect(button("connections.editAddress").disabled).toBe(true);
    expectAddressesNotCopyable();
    expect(button("connections.beginNewDeclaration").disabled).toBe(true);
    // The real client races cancellation, so its caller settles even though
    // this fake fetch deliberately ignores abort and returns much later.
    await act(async () => {
      finish(savedEndpoint(LISTENER));
    });
    expect(screen.queryByText("connections.declarationSaved")).toBeNull();
    expect(button("connections.beginNewDeclaration").disabled).toBe(true);
    expect(button("connections.editAddress").disabled).toBe(true);
    fireEvent.click(button("connections.readLatest"));
    await waitFor(() =>
      expect(button("connections.beginNewDeclaration").disabled).toBe(false),
    );
    expect(button("connections.editAddress").disabled).toBe(true);
    expectAddressesNotCopyable();
    settings = settingsFixture(PEER);
    mounted.changeTarget(PEER);
    await screen.findByText("connections.editAddress");
    await waitFor(() =>
      expect(button("connections.editAddress").disabled).toBe(false),
    );
    expect(screen.queryByText("connections.writeUnknown")).toBeNull();
    expect(addressCopyButtons()).toHaveLength(3);
    expect(write).toHaveBeenCalledTimes(1);
  });

  it("clears a detached override only after a separate confirmation and only with inherit", async () => {
    write.mockImplementation(async () => {
      settings = { ...settings, revision: "5", detached: [] };
      return savedEndpoint(PEER);
    });
    settings.detached = [
      {
        id: PEER,
        protocol: "http",
        bind: "127.0.0.1:9090",
        selection: { mode: "hidden" },
      },
    ];
    mount();
    await openEndpoints();
    fireEvent.click(await screen.findByText("connections.detached (1)"));
    fireEvent.click(
      await screen.findByRole("button", { name: "connections.clearDetached" }),
    );
    await screen.findByText("connections.clearDetachedHint");
    expect(write).not.toHaveBeenCalled();
    expect(screen.queryByRole("radio")).toBeNull();
    fireEvent.click(
      screen.getByRole("button", { name: "connections.clearDetached" }),
    );
    await screen.findByText("connections.declarationSaved");
    expect(write).toHaveBeenCalledTimes(1);
    const [path, request] = write.mock.calls[0];
    expect(path).toBe("/proxy/changes");
    expect(new Headers(request.headers).get("X-CSRF-Token")).toBe(
      sessionFixture().csrf_token,
    );
    expect(JSON.parse(String(request.body))).toEqual({
      expected_node_id: LOCAL,
      expected_epoch: "1",
      expected_revision: "4",
      change: {
        kind: "endpoint",
        data: {
          listener_id: PEER,
          generation: GENERATION,
          selection: { mode: "inherit" },
        },
      },
    });
  });
});
