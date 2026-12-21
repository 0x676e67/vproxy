// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import {
  nodeFixture,
  targetFixture,
  policyFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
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
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import { drainFixture } from "../../api/runtime.fixtures";
import { NodeChanges } from "../../auth/node-changes";
import { browserJournal, JOURNAL_PREFIX } from "../../auth/review-journal";
import LiveNodes from "./LiveNodes";

// Keep the page, target form, confirmation, session and client decoders real.
// Only captions, Umi's Router re-export and the synthetic HTTP boundary differ.
vi.mock("@umijs/max", () => import("react-router-dom"));
vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({
    t: (key: string) => key,
    intl: { locale: "en-US" },
  }),
}));

const LOCAL = "A".repeat(22);
const CHILD = "AQEBAQEBAQEBAQEBAQEBAQ";
const OTHER_CHILD = "AgICAgICAgICAgICAgICAg";
const CHANGED_ORIGIN = "https://changed.example:9443";
const NEXT_ORIGIN = "https://next.example:9443";
const target = targetFixture({
  node_id: CHILD,
  name: "Remote fixture",
  origin: "https://child.example:9443",
  revision: "3",
});
const changed = { ...target, origin: CHANGED_ORIGIN, revision: "4" };
const directory = (item = target, next_cursor: string | null = null) =>
  jsonResponse({ items: [item], next_cursor, controller_available: true });
type RequestRecord = { path: string; method: string; body: unknown };
let requests: RequestRecord[];
let unexpected: string[];
let onRead: (
  path: string,
  signal: AbortSignal | null,
) => Response | Promise<Response> | undefined;
let onWrite: () => Response | Promise<Response>;
let checkSession: () => Promise<void>;
let lastWriteSignal: AbortSignal | null;
let targetQueries: URLSearchParams[];

const mutations = () => requests.filter(({ method }) => method !== "GET");
const targetPath = `/targets/${CHILD}`;
const originalEdit = {
  path: targetPath,
  method: "PUT",
  body: {
    expected_revision: "3",
    origin: CHANGED_ORIGIN,
    active: true,
    server_ip: null,
  },
};
const lostReply = () =>
  new Response("{", { headers: { "Content-Type": "application/json" } });
const readsAt = (path: string) =>
  requests.filter((item) => item.method === "GET" && item.path === path);
const targetReview = [
  ["GET", "/node"],
  ["GET", "/proxy/policy"],
  ["GET", targetPath],
];

beforeEach(() => {
  requests = [];
  unexpected = [];
  onRead = () => undefined;
  onWrite = lostReply;
  lastWriteSignal = null;
  targetQueries = [];
  vi.stubGlobal("__VPROXY_DEMO__", false);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "https://manager.example");
      const path = url.pathname.replace(/^\/api\/v1/, "");
      if (path === "/targets") targetQueries.push(url.searchParams);
      const method = init?.method ?? "GET";
      const body = init?.body
        ? (JSON.parse(String(init.body)) as unknown)
        : null;
      requests.push({ path, method, body });
      if (method === "GET") {
        const intercepted = onRead(path, init?.signal ?? null);
        if (intercepted) return intercepted;
        if (path === "/auth/session") return jsonResponse(sessionFixture());
        if (path === "/node") return jsonResponse(nodeFixture(LOCAL));
        if (path === "/proxy/policy")
          return jsonResponse(policyFixture(LOCAL, { saved_revision: "9" }));
        if (path === "/targets") return directory();
        if (path === targetPath) return jsonResponse(target);
      } else {
        lastWriteSignal = init?.signal ?? null;
        return onWrite();
      }
      unexpected.push(`${method} ${path}`);
      throw new Error("Unexpected node mutation fixture request");
    },
  );
});

afterEach(() => {
  cleanup();
  expect(unexpected).toEqual([]);
});

function SessionProbe() {
  const { controller, state } = useManagement();
  checkSession = () => controller.check();
  return <output data-testid="session-phase">{state.phase}</output>;
}
function mount() {
  const router = createMemoryRouter(
    [
      { path: "/nodes", element: <LiveNodes /> },
      { path: "/users", element: <p>Other fixture page</p> },
    ],
    { initialEntries: ["/nodes"] },
  );
  const view = render(
    <ConfigProvider
      theme={{ token: { motion: false } }}
      wave={{ disabled: true }}
    >
      <ManagementProvider>
        <SessionProbe />
        <ManagementGate>
          <RouterProvider router={router} />
        </ManagementGate>
      </ManagementProvider>
    </ConfigProvider>,
  );
  return { ...view, router };
}
function button(caption: string, region: HTMLElement = document.body) {
  return within(region).getByText(caption).closest("button")!;
}
function remoteCard() {
  return screen.getByText("Remote fixture").closest<HTMLElement>(".node-card")!;
}
async function ready() {
  await screen.findByText("Remote fixture");
  await settled();
}
async function reopen(router: ReturnType<typeof createMemoryRouter>) {
  await act(() => router.navigate("/users"));
  expect(screen.getByText("Other fixture page")).toBeTruthy();
  await act(() => router.navigate("/nodes"));
  await ready();
}
async function settled() {
  await waitFor(() => {
    const refresh = button("nodes.refresh");
    expect(refresh.disabled).toBe(false);
    expect(refresh.classList).not.toContain("ant-btn-loading");
  });
}
async function expand(card: HTMLElement, name: string) {
  const header = within(card).getByRole("button", { name });
  if (header.getAttribute("aria-expanded") !== "true")
    await act(async () => fireEvent.click(header));
}
async function openDetails() {
  await ready();
  const card = remoteCard();
  await expand(card, "control.nodeDetails");
  return card;
}
function dialog(caption: string) {
  return screen.findByLabelText(caption, { selector: '[role="dialog"]' });
}
async function edit(origin = CHANGED_ORIGIN, previous = target) {
  const card = await openDetails();
  fireEvent.click(button("control.editTarget", card));
  const form = await dialog("control.editTarget");
  const field = within(form).getByLabelText(
    "control.origin",
  ) as HTMLInputElement;
  expect(field.value).toBe(previous.origin);
  fireEvent.change(field, { target: { value: origin } });
  const submit = button("users.save", form);
  await act(async () => fireEvent.click(submit));
  return { form, submit };
}
async function unavailable(
  submit: HTMLButtonElement,
  message = "users.mutationUncertain",
) {
  await screen.findAllByText(message);
  await waitFor(() =>
    expect(submit.classList).not.toContain("ant-btn-loading"),
  );
  if (submit.isConnected) await act(async () => fireEvent.click(submit));
  expect(mutations()).toHaveLength(1);
}
async function closeEditor(form: HTMLElement) {
  if (form.isConnected)
    await act(async () => fireEvent.click(button("users.cancel", form)));
  await waitFor(() => expect(form.isConnected).toBe(false));
}
async function unknownEdit() {
  const { form, submit } = await edit();
  await unavailable(submit);
  expect(mutations()).toEqual([originalEdit]);
  await closeEditor(form);
}
async function review() {
  const before = requests.length;
  fireEvent.click(button("control.readChangeState"));
  await screen.findByText("control.changeObservationHint");
  await ready();
  return requests.slice(before);
}

it("withdraws guidance while refreshing, on failure and after session loss", async () => {
  mount();
  await ready();
  await expand(document.body, "setup.firstUse.title");
  const guide = () =>
    within(screen.getByRole("region", { name: "setup.firstUse.title" }));
  expect(guide().getByText("setup.firstUse.userHint")).toBeTruthy();
  const failed = Promise.withResolvers<Response>();
  onRead = (path) => (path === "/proxy/policy" ? failed.promise : undefined);
  fireEvent.click(button("nodes.refresh"));
  await waitFor(() => expect(readsAt("/proxy/policy")).toHaveLength(2));
  expect(guide().getByText("setup.firstUse.ownerUnknown")).toBeTruthy();
  expect(guide().queryByText("setup.firstUse.userHint")).toBeNull();
  await act(async () =>
    failed.resolve(jsonResponse({ error: { code: "policy_busy" } }, 503)),
  );
  expect(guide().getByText("setup.firstUse.endpointUnavailable")).toBeTruthy();
  const late = Promise.withResolvers<Response>();
  let pending: AbortSignal | null = null;
  onRead = (path, signal) => {
    if (path === "/auth/session")
      return jsonResponse({ error: { code: "authentication_required" } }, 403);
    if (path === "/proxy/policy") {
      pending = signal;
      return late.promise;
    }
    return undefined;
  };
  fireEvent.click(button("api.retry"));
  await waitFor(() => expect(pending).toBeTruthy());
  await act(() => checkSession());
  await waitFor(() => expect(pending?.aborted).toBe(true));
  await act(async () => late.resolve(jsonResponse(policyFixture(LOCAL))));
  expect(screen.queryByText("setup.firstUse.title")).toBeNull();
  expect(mutations()).toHaveLength(0);
});

describe("control verification from a registered node", () => {
  const policyPath = `${targetPath}/proxy/policy`;
  const policy = policyFixture(CHILD, { controller_node_id: LOCAL });

  async function openGuide() {
    await ready();
    fireEvent.click(button("setup.continue", remoteCard()));
    return dialog("setup.continue");
  }

  it.each([
    [{ state: "paused" }, true],
    [{ rollback_detected: true }, true],
    [{}, false],
  ] as const)(
    "blocks verification for %j with outbound TLS %s",
    async (patch, available) => {
      onRead = (path) =>
        path === "/targets"
          ? jsonResponse({
              items: [{ ...target, ...patch }],
              next_cursor: null,
              controller_available: available,
            })
          : undefined;
      mount();
      const guide = await openGuide();
      expect(
        within(guide).getByText(
          available ? "setup.inactive" : "control.tlsUnavailable",
        ),
      ).toBeTruthy();
      const verify = button("setup.verifyAction", guide);
      expect(verify.disabled).toBe(true);
      fireEvent.click(verify);
      expect(readsAt(policyPath)).toHaveLength(0);
      expect(screen.queryByText("setup.verified")).toBeNull();
    },
  );

  it("withdraws verified control of an API-only node when its registration changes during a later read", async () => {
    onRead = (path) => (path === policyPath ? jsonResponse(policy) : undefined);
    mount();
    const guide = await openGuide();
    const verify = button("setup.verifyAction", guide);
    expect(readsAt(policyPath)).toHaveLength(0);
    expect(screen.queryByText("setup.verified")).toBeNull();
    const before = requests.length;
    fireEvent.click(verify);
    await screen.findByText("setup.verified");
    expect(requests.slice(before).map(({ path }) => path)).toEqual([
      targetPath,
      policyPath,
      targetPath,
    ]);
    await waitFor(() =>
      expect(verify.classList).not.toContain("ant-btn-loading"),
    );
    onRead = (path) => {
      if (path === policyPath) return jsonResponse(policy);
      if (path === targetPath && readsAt(path).length === 4)
        return jsonResponse({ ...target, revision: changed.revision });
      return undefined;
    };
    await act(async () => fireEvent.click(button("setup.recheck", guide)));
    expect(readsAt(policyPath)).toHaveLength(2);
    expect(readsAt(targetPath)).toHaveLength(4);
    expect(within(guide).getByText("setup.changed")).toBeTruthy();
    expect(screen.queryByText("setup.verified")).toBeNull();
    expect(within(guide).queryByText("control.manageUsers")).toBeNull();
    // A changed registration still belongs to an existing installation.
    fireEvent.click(button("setup.instructions", guide));
    const instructions = within(guide);
    expect(instructions.getByText("setup.existingLocked")).toBeTruthy();
    fireEvent.click(instructions.getByText("setup.commands"));
    expect(guide.textContent).toContain("vproxy manage status --data-dir");
    expect(guide.textContent).not.toContain("vproxy manage setup prepare");
    expect(mutations()).toHaveLength(0);
  });

  it.each(["close", "session"])(
    "discards a late verification after %s",
    async (boundary) => {
      const late = Promise.withResolvers<Response>();
      const pending = Promise.withResolvers<AbortSignal | null>();
      onRead = (path, signal) => {
        if (path !== policyPath) return;
        pending.resolve(signal);
        return late.promise;
      };
      mount();
      const guide = await openGuide();
      fireEvent.click(button("setup.verifyAction", guide));
      const signal = await pending.promise;
      if (boundary === "close") fireEvent.click(button("setup.close", guide));
      else await act(() => checkSession());
      await waitFor(() => expect(guide.isConnected).toBe(false));
      expect(signal?.aborted).toBe(true);
      await act(async () => late.resolve(jsonResponse(policy)));
      await openGuide();
      expect(screen.queryByText("setup.verified")).toBeNull();
      expect(readsAt(targetPath)).toHaveLength(1);
      expect(readsAt(policyPath)).toHaveLength(1);
    },
  );

  it("loses the session if verification requires authentication", async () => {
    onRead = (path) =>
      path === policyPath
        ? jsonResponse({ error: { code: "authentication_required" } }, 403)
        : undefined;
    mount();
    fireEvent.click(button("setup.verifyAction", await openGuide()));
    await waitFor(() =>
      expect(screen.getByTestId("session-phase").textContent).toBe("anonymous"),
    );
    expect(screen.queryByText("setup.verified")).toBeNull();
    expect(readsAt(targetPath)).toHaveLength(1);
  });
});

describe("node mutations with an unavailable first result", () => {
  it("searches the registry on submit, resets pagination, retains filters and only performs reads", async () => {
    const found = { ...target, node_id: OTHER_CHILD, name: "Elsewhere node" };
    const empty = { items: [], next_cursor: null, controller_available: true };
    const lists = [
      directory(target, CHILD),
      jsonResponse(empty),
      directory(found, OTHER_CHILD),
      jsonResponse(empty),
      directory(found),
      jsonResponse({ ...empty, items: [target, found] }),
    ];
    onRead = (path) => (path === "/targets" ? lists.shift() : undefined);
    mount();
    await ready();
    fireEvent.click(button("users.next"));
    await waitFor(() => expect(targetQueries.at(-1)?.get("after")).toBe(CHILD));
    await settled();
    const search = screen.getByRole("searchbox", {
      name: "control.searchNodes",
    });
    const before = targetQueries.length;
    fireEvent.change(search, { target: { value: "Elsewhere" } });
    expect(targetQueries).toHaveLength(before);
    fireEvent.keyDown(search, { key: "Enter", code: "Enter", keyCode: 13 });
    fireEvent.keyUp(search, { key: "Enter", code: "Enter", keyCode: 13 });
    await screen.findByText("Elsewhere node");
    await settled();
    expect(targetQueries.at(-1)?.get("q")).toBe("Elsewhere");
    expect(targetQueries.at(-1)?.has("after")).toBe(false);
    fireEvent.click(button("users.next"));
    await waitFor(() =>
      expect(targetQueries.at(-1)?.get("after")).toBe(OTHER_CHILD),
    );
    await settled();
    expect(targetQueries.at(-1)?.get("q")).toBe("Elsewhere");
    fireEvent.click(
      screen.getByRole("checkbox", { name: "control.includeRetired" }),
    );
    await waitFor(() =>
      expect(targetQueries.at(-1)?.get("include_retired")).toBe("true"),
    );
    await settled();
    expect(targetQueries.at(-1)?.get("q")).toBe("Elsewhere");
    expect(targetQueries.at(-1)?.has("after")).toBe(false);
    const clear = search
      .closest(".node-filter")
      ?.querySelector(".ant-input-clear-icon");
    expect(clear).toBeTruthy();
    const readsBeforeClear = targetQueries.length;
    fireEvent.click(clear!);
    await ready();
    expect(targetQueries.at(-1)?.has("q")).toBe(false);
    expect(targetQueries).toHaveLength(readsBeforeClear + 1);
    expect(targetQueries.at(-1)?.get("include_retired")).toBe("true");
    for (const node of [target, found]) {
      const row = within(screen.getByRole("group", { name: node.name }));
      expect(row.getByText("menu.users").getAttribute("href")).toBe(
        `/users?target=${node.node_id}`,
      );
      expect(row.getByText("menu.alerts").getAttribute("href")).toBe(
        `/alerts?target=${node.node_id}`,
      );
      expect(row.queryByText("service.title")).toBeNull();
    }
    expect(mutations()).toHaveLength(0);
  });
  it("finds a retired target outside the filter and reactivates it without replaying its unresolved drain", async () => {
    const changes = new NodeChanges(browserJournal);
    const token = await changes.begin(
      { administratorId: sessionFixture().administrator.id, nodeId: LOCAL },
      {
        kind: "runtime-drain",
        targetId: CHILD,
        targetRevision: "2",
        request: { ...drainFixture(true), expected_node_id: CHILD },
      },
    );
    changes.runtimeAccepted(token!);
    changes.release(token!);
    const active = { ...target, revision: "4" };
    const lists = [
      jsonResponse({
        items: [],
        next_cursor: null,
        controller_available: true,
      }),
      directory({ ...target, state: "retired" }),
      directory(active),
    ];
    onRead = (path) => (path === "/targets" ? lists.shift() : undefined);
    onWrite = () => jsonResponse(active);

    mount();
    const locate = await screen.findByRole("button", {
      name: /runtime.locate/,
    });
    expect(screen.queryByText("Remote fixture")).toBeNull();
    fireEvent.click(locate);
    const card = await openDetails();
    expect(targetQueries.at(-1)?.get("q")).toBe(CHILD);
    expect(targetQueries.at(-1)?.get("include_retired")).toBe("true");
    expect(within(card).getByText("runtime.lookup")).toBeTruthy();
    fireEvent.click(button("control.reactivate", card));
    const confirmation = await dialog("control.reactivate");
    fireEvent.click(button("users.confirm", confirmation));
    await waitFor(() => expect(confirmation.isConnected).toBe(false));
    await ready();
    expect(within(remoteCard()).getByText("runtime.unknown")).toBeTruthy();
    expect(within(remoteCard()).queryByText("runtime.start")).toBeNull();
    expect(mutations()).toEqual([
      {
        path: `/targets/${CHILD}/state`,
        method: "POST",
        body: { expected_revision: "3", state: "active" },
      },
    ]);
  });

  it("does not redispatch an uncertain pause from its original confirmation", async () => {
    mount();
    const card = await openDetails();
    fireEvent.click(button("control.pause", card));
    const confirmation = await dialog("control.pause");
    expect(within(confirmation).getByText(CHILD)).toBeTruthy();
    const submit = button("users.confirm", confirmation);
    await act(async () => fireEvent.click(submit));
    await unavailable(submit);
    expect(mutations()).toEqual([
      {
        path: targetPath + "/state",
        method: "POST",
        body: { expected_revision: "3", state: "paused" },
      },
    ]);
    const operations = within(card).getByRole("button", {
      name: "control.nodeDetails",
    });
    await act(async () => fireEvent.click(operations));
    expect(operations.getAttribute("aria-expanded")).toBe("true");
    expect(mutations()).toHaveLength(1);
  });

  it("keeps an unknown edit but invalidates the exact review across navigation, session checks and reload", async () => {
    const view = mount();
    await unknownEdit();
    const name = `${JOURNAL_PREFIX}nodes.${LOCAL}:${LOCAL}`;
    const stored = window.localStorage.getItem(name)!;
    expect(JSON.parse(stored).value.intent).toEqual({
      kind: "target",
      action: "configure",
      targetId: CHILD,
      expectedRevision: "3",
    });
    expect(stored).not.toContain(CHANGED_ORIGIN);
    expect(stored).not.toMatch(/csrf|origin|observation|Remote fixture/);

    for (const boundary of ["route", "session", "reload"]) {
      await review();
      expect(button("control.continueChange").disabled).toBe(false);
      const before = readsAt(targetPath).length;
      if (boundary === "route") await reopen(view.router);
      if (boundary === "session") {
        const checks = readsAt("/auth/session").length;
        await act(() => checkSession());
        await ready();
        expect(readsAt("/auth/session")).toHaveLength(checks + 1);
      }
      if (boundary === "reload") {
        view.unmount();
        mount();
        await ready();
      }
      expect(
        screen.getAllByText("users.mutationUncertain").length,
      ).toBeGreaterThan(0);
      expect(screen.queryByText("control.changeObservationHint")).toBeNull();
      expect(button("control.continueChange").disabled).toBe(true);
      expect(button("setup.title").disabled).toBe(true);
      expect(readsAt(targetPath)).toHaveLength(before);
      expect(window.localStorage.getItem(name)).toBe(stored);
      expect(mutations()).toEqual([originalEdit]);
    }
  });

  it("does not send a mutation when its review note cannot be saved and leaves reads available", async () => {
    mount();
    await ready();
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("Synthetic full storage", "QuotaExceededError");
    });
    const { submit } = await edit();
    await screen.findByText("control.changeStorage.unavailable");
    await waitFor(() =>
      expect(submit.classList).not.toContain("ant-btn-loading"),
    );
    expect(mutations()).toEqual([]);
    expect(window.localStorage.length).toBe(0);
    const reads = readsAt("/targets").length;
    fireEvent.click(button("nodes.refresh"));
    await waitFor(() => expect(readsAt("/targets")).toHaveLength(reads + 1));
    await ready();
    expect(mutations()).toEqual([]);
  });

  it("does not dispatch a stale editor when authentication changes during journal admission", async () => {
    mount();
    await ready();
    const persisted = vi.spyOn(Storage.prototype, "setItem");
    const lockRequests = vi.spyOn(navigator.locks, "request");
    const entered = Promise.withResolvers<void>();
    const held = Promise.withResolvers<void>();
    const registry = navigator.locks.request(
      `${JOURNAL_PREFIX}nodes.registry`,
      async () => {
        entered.resolve();
        await held.promise;
      },
    );
    await entered.promise;
    try {
      await edit();
      await screen.findByText("control.changePending");
      await waitFor(() =>
        expect(
          lockRequests.mock.calls.filter(
            ([name]) => name === `${JOURNAL_PREFIX}nodes.registry`,
          ),
        ).toHaveLength(2),
      );
      expect(mutations()).toEqual([]);
      await act(() => checkSession());
    } finally {
      await act(async () => {
        held.resolve();
        await registry;
      });
    }
    await waitFor(() =>
      expect(screen.queryByText("control.changePending")).toBeNull(),
    );
    await ready();
    expect(screen.queryByText("control.changeStorageBlocked")).toBeNull();
    expect(mutations()).toEqual([]);
    expect(persisted).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
  });

  it("requires an exact target and owner read before acknowledgement, then uses a fresh editor and revision", async () => {
    onWrite = () => {
      throw new TypeError("Network unavailable after dispatch");
    };
    mount();
    await unknownEdit();
    onRead = (path) => (path === "/targets" ? directory(changed) : undefined);
    const before = readsAt("/targets").length;
    fireEvent.click(button("nodes.refresh"));
    await waitFor(() => expect(readsAt("/targets")).toHaveLength(before + 1));
    await ready();
    expect(within(remoteCard()).getByText(CHANGED_ORIGIN)).toBeTruthy();
    expect(mutations()).toHaveLength(1);
    expect(
      screen.getAllByText("users.mutationUncertain").length,
    ).toBeGreaterThan(0);
    expect(button("control.continueChange").disabled).toBe(true);
    expect(readsAt(targetPath)).toHaveLength(0);

    const exact = Promise.withResolvers<Response>();
    onRead = (path) => (path === targetPath ? exact.promise : undefined);
    const start = requests.length;
    try {
      fireEvent.click(button("control.readChangeState"));
      await waitFor(() => expect(readsAt(targetPath)).toHaveLength(1));
      expect(button("control.continueChange").disabled).toBe(true);
      expect(mutations()).toHaveLength(1);
    } finally {
      await act(async () => exact.resolve(jsonResponse(changed)));
    }
    await ready();
    expect(
      requests.slice(start).map(({ path, method }) => [method, path]),
    ).toEqual(targetReview);
    expect(button("control.continueChange").disabled).toBe(false);
    await act(async () => fireEvent.click(button("control.continueChange")));
    expect(mutations()).toHaveLength(1);
    expect(screen.queryByText("control.readChangeState")).toBeNull();
    expect(
      window.localStorage.getItem(`${JOURNAL_PREFIX}nodes.${LOCAL}:${LOCAL}`),
    ).toBeNull();

    const next = { ...target, origin: NEXT_ORIGIN, revision: "5" };
    onRead = (path) => (path === "/targets" ? directory(next) : undefined);
    onWrite = () => jsonResponse(next);
    await edit(NEXT_ORIGIN, changed);
    await waitFor(() => expect(mutations()).toHaveLength(2));
    await ready();
    expect(mutations()[1]).toEqual({
      path: targetPath,
      method: "PUT",
      body: {
        expected_revision: "4",
        origin: NEXT_ORIGIN,
        active: true,
        server_ip: null,
      },
    });
    expect(within(remoteCard()).getByText(NEXT_ORIGIN)).toBeTruthy();
  });

  it("retains an unknown owner grant and reviews the owner without another grant", async () => {
    onWrite = () => {
      throw new TypeError("Synthetic owner reply unavailable after dispatch");
    };
    mount();
    await ready();
    const card = screen
      .getByText("Local fixture")
      .closest<HTMLElement>(".node-card")!;
    await expand(card, "control.operations");
    await expand(card, "setup.firstUse.title");
    await expand(card, "control.localOwner");
    fireEvent.click(button("control.grant"));
    const form = await dialog("control.grant");
    fireEvent.change(within(form).getByLabelText("control.nodeId"), {
      target: { value: OTHER_CHILD },
    });
    const submit = button("users.confirm", form);
    await act(async () => fireEvent.click(submit));
    await unavailable(submit);
    expect(mutations()).toEqual([
      {
        path: "/proxy/owner",
        method: "PUT",
        body: { expected_epoch: "1", controller_node_id: OTHER_CHILD },
      },
    ]);
    await closeEditor(form);
    expect(button("control.continueChange").disabled).toBe(true);
    const delegated = policyFixture(LOCAL, {
      controller_node_id: OTHER_CHILD,
      controller_epoch: "2",
    });
    onRead = (path) =>
      path === "/proxy/policy" ? jsonResponse(delegated) : undefined;
    const reads = await review();
    expect(screen.getByText("control.locallyManaged")).toBeTruthy();
    expect(screen.getByText("setup.firstUse.ownerUnknown")).toBeTruthy();
    expect(reads.map(({ path, method }) => [method, path])).toEqual([
      ["GET", "/node"],
      ["GET", "/proxy/policy"],
    ]);
    expect(button("control.continueChange").disabled).toBe(false);
    expect(
      screen.queryAllByText("users.mutationUncertain").length,
    ).toBeGreaterThan(0);
    fireEvent.click(button("control.continueChange"));
    await screen.findByText("setup.firstUse.delegated");
    expect(screen.queryByText("setup.firstUse.userHint")).toBeNull();
    expect(mutations()).toHaveLength(1);
  });

  it("labels a known invalid-CSRF rejection separately but still requires current-state review", async () => {
    onWrite = () => jsonResponse({ error: { code: "invalid_csrf" } }, 403);
    mount();
    const { form, submit } = await edit();
    await unavailable(submit, "users.operationRejected");
    expect(screen.queryByText("users.mutationUncertain")).toBeNull();
    expect(mutations()).toEqual([originalEdit]);
    await closeEditor(form);
    expect(button("control.continueChange").disabled).toBe(true);
    const reads = await review();
    expect(reads.map(({ path }) => path)).toEqual([
      "/node",
      "/proxy/policy",
      targetPath,
    ]);
    expect(button("control.continueChange").disabled).toBe(false);
    expect(
      screen.queryAllByText("users.operationRejected").length,
    ).toBeGreaterThan(0);
    expect(mutations()).toHaveLength(1);
  });

  it.each(["route", "session"] as const)(
    "retains an admitted write as unknown after %s cancellation and ignores its late success",
    async (boundary) => {
      const late = Promise.withResolvers<Response>();
      onWrite = () => late.promise;
      const view = mount();
      const first = await edit();
      await screen.findByText("control.changePending");
      expect(mutations()).toHaveLength(1);
      const signal = lastWriteSignal;
      if (!signal) throw new Error("Expected the admitted write signal");
      expect(signal.aborted).toBe(false);
      try {
        if (boundary === "route") await reopen(view.router);
        else {
          await act(() => checkSession());
          await ready();
        }
        expect(signal.aborted).toBe(true);
        await screen.findAllByText("users.mutationUncertain");
        await waitFor(() => expect(first.form.isConnected).toBe(false));
        expect(button("control.continueChange").disabled).toBe(true);
        expect(button("setup.title").disabled).toBe(true);
      } finally {
        // Even a failed assertion releases the synthetic transport before the
        // session/provider fixture is cleaned up. It deliberately ignores abort.
        await act(async () => late.resolve(jsonResponse(changed)));
      }
      expect(
        screen.queryAllByText("users.mutationUncertain").length,
      ).toBeGreaterThan(0);
      expect(screen.queryByText("control.changePending")).toBeNull();
      expect(button("control.continueChange").disabled).toBe(true);
      expect(first.form.isConnected).toBe(false);
      expect(mutations()).toEqual([originalEdit]);
    },
  );

  it("discards the previous exact observation when another review fails and never unlocks from a list refresh", async () => {
    mount();
    await unknownEdit();
    await review();
    expect(button("control.continueChange").disabled).toBe(false);
    const failed = Promise.withResolvers<Response>();
    onRead = (path) => (path === targetPath ? failed.promise : undefined);
    const start = requests.length;
    try {
      fireEvent.click(button("control.readChangeState"));
      await waitFor(() => expect(readsAt(targetPath)).toHaveLength(2));
      expect(screen.queryByText("control.changeObservationHint")).toBeNull();
      expect(button("control.continueChange").disabled).toBe(true);
    } finally {
      await act(async () =>
        failed.resolve(jsonResponse({ error: { code: "policy_busy" } }, 503)),
      );
    }
    await screen.findByText("users.busy");
    await ready();
    expect(
      requests.slice(start).map(({ path, method }) => [method, path]),
    ).toEqual(targetReview);
    expect(screen.queryByText("control.changeObservationHint")).toBeNull();
    expect(button("control.continueChange").disabled).toBe(true);
    fireEvent.click(button("nodes.refresh"));
    await ready();
    expect(screen.queryByText("control.changeObservationHint")).toBeNull();
    expect(button("control.continueChange").disabled).toBe(true);
    expect(
      screen.queryAllByText("users.mutationUncertain").length,
    ).toBeGreaterThan(0);
    expect(readsAt(targetPath)).toHaveLength(2);

    // A typed 404 permits review but cannot prove that the earlier edit failed.
    onRead = (path) =>
      path === targetPath
        ? jsonResponse({ error: { code: "resource_not_found" } }, 404)
        : undefined;
    fireEvent.click(button("control.readChangeState"));
    await screen.findByText("control.changeMissing");
    await waitFor(() =>
      expect(button("control.continueChange").disabled).toBe(false),
    );
    expect(
      screen.getAllByText("users.mutationUncertain").length,
    ).toBeGreaterThan(0);
    expect(mutations()).toHaveLength(1);
  });
});
