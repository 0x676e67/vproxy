// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://localhost/"}
import { createRequire } from "node:module";
import {
  act,
  createEvent,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { ConfigProvider } from "antd";
import { createMemoryHistory } from "history";
import { useId } from "react";
import { renderClient } from "@umijs/renderer-react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { ProxyCredential, ProxyUser } from "../../api/proxy";
import type { UserOperation } from "../../api/userOperations";
import { LOCAL, PEER } from "../../api/endpointSettings.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import { useScopeNavigation } from "../../routing/ScopeNavigation";
import { scopeHref } from "../../routing/scope";
import UsersPage from "./index";

const require = createRequire(import.meta.url);
const rcIdModule = require("@rc-component/util/lib/hooks/useId") as {
  default: (id?: string) => string;
};
let history: ReturnType<typeof createMemoryHistory>;

// Keep the actual page, forms, drawers, Router, session and transport parsers.
// Boundaries are requests, captions, Umi re-exports and the documented adapters.
vi.mock("@umijs/max", async () => ({
  ...(await import("react-router-dom")),
  get history() {
    return history;
  },
}));
vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: string) => key, intl: { locale: "en-US" } }),
}));

const USER = "AgICAgICAgICAgICAgICAg";
const OTHER_USER = "BgYGBgYGBgYGBgYGBgYGBg";
const CREDENTIAL = "AwMDAwMDAwMDAwMDAwMDAw";
const remoteProxy = `/targets/${PEER}/proxy`;
const changes = `${remoteProxy}/changes`;
const user: ProxyUser = {
  id: USER,
  name: "Existing user",
  active: true,
  deleted: false,
  protocols: ["http"],
  concurrent_limit: 8,
  revision: "9",
};
const credential: ProxyCredential = {
  id: CREDENTIAL,
  user_id: USER,
  login: `vp2_${"03".repeat(16)}`,
  syntax_version: 2,
  active: true,
  revoked: false,
  verifier_revision: "1",
};
const target = () =>
  targetFixture({
    node_id: PEER,
    name: "Remote fixture",
    origin: "https://child.example:9443",
    revision: targetRevision,
    observed: { epoch: "2", policy_revision: "9" },
  });
let revision: string;
let targetRevision: string;
let controllerNodeId: string | null;
let users: ProxyUser[];
let readFailure: boolean;
let requests: {
  path: string;
  query: URLSearchParams;
  method: string;
  body: unknown;
  signal: AbortSignal | null;
}[];
let onWrite: () => Promise<Response>;
let onRead: (path: string) => Response | Promise<Response> | undefined;
let onSearch: () => Response | Promise<Response>;

function page(
  items: ProxyUser[] | ProxyCredential[],
  saved = revision,
  next_cursor: string | null = null,
) {
  return jsonResponse({ revision: saved, items, next_cursor });
}

function policy(remote = false) {
  return policyFixture(remote ? PEER : LOCAL, {
    controller_node_id: remote ? controllerNodeId : null,
    controller_epoch: remote ? "2" : "1",
    saved_revision: revision,
    user_count: users.length,
    credential_count: 1,
  });
}
beforeEach(() => {
  // rc-util's test mode replaces every ID with "test-id". Portal deduplicates
  // Escape handlers by ID, falsely merging a real Drawer and Modal into one.
  // Bypass only that test override, not the components or their event handling.
  vi.spyOn(rcIdModule, "default").mockImplementation((id?: string) => {
    const generatedId = useId();
    return id || generatedId;
  });
  revision = "9";
  targetRevision = "3";
  controllerNodeId = LOCAL;
  users = [user];
  readFailure = false;
  requests = [];
  onWrite = async () => {
    throw new Error("Unexpected fixture mutation");
  };
  onRead = () => undefined;
  onSearch = () => page([]);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "https://localhost");
      const path = url.pathname.replace(/^\/api\/v1/, "");
      const method = init?.method ?? "GET";
      requests.push({
        path,
        query: url.searchParams,
        method,
        body: init?.body ? JSON.parse(String(init.body)) : null,
        signal: init?.signal ?? null,
      });
      if (method !== "GET") return onWrite();
      const intercepted = onRead(path);
      if (intercepted) return intercepted;
      if (path.endsWith("/users/search")) return onSearch();
      if (path === "/auth/session") return jsonResponse(sessionFixture());
      if (path === "/node") return jsonResponse(nodeFixture(LOCAL));
      if (path === "/targets")
        return jsonResponse({
          items: [target()],
          next_cursor: null,
          controller_available: true,
        });
      if (path === `/targets/${PEER}`) return jsonResponse(target());
      if (readFailure && path.endsWith("/policy"))
        return jsonResponse({ error: { code: "policy_busy" } }, 503);
      if (path === "/proxy/policy") return jsonResponse(policy());
      if (path === `${remoteProxy}/policy`) return jsonResponse(policy(true));
      if (path === "/proxy/users" || path === `${remoteProxy}/users`)
        return page(users);
      if (
        path === "/proxy/credentials" ||
        path === `${remoteProxy}/credentials`
      )
        return page([credential]);
      if (path.endsWith(`/proxy/users/${USER}/routing`))
        return jsonResponse({
          revision,
          item: { user_id: USER, legacy_allowed: true, exits: [], pools: [] },
        });
      throw new Error(`Unexpected fixture read ${path}`);
    },
  );
});

const requestsAt = (path: string) =>
  requests.filter((request) => request.path === path);
const searchRequests = () =>
  requests.filter((request) => request.path.endsWith("/users/search"));
async function searchFor(query: string) {
  const form = screen.getByRole("form", { name: "users.searchTitle" });
  fireEvent.change(within(form).getByLabelText("users.searchQuery"), {
    target: { value: query },
  });
  await act(async () =>
    fireEvent.click(namedButton("users.searchSubmit", form)),
  );
}
async function listingReady() {
  await waitFor(() => {
    const refresh = screen.getByText("users.refresh").closest("button")!;
    expect(refresh.getAttribute("aria-busy")).toBe("false");
    expect(refresh.disabled).toBe(false);
  });
}

it("keeps writes disabled after local retries stop and recovers from transient busy on explicit read", async () => {
  onRead = (path) =>
    path === "/proxy/policy" && requestsAt(path).length <= 4
      ? jsonResponse({ error: { code: "policy_busy" } }, 503)
      : undefined;
  mount();
  await screen.findByText("users.busy", {}, { timeout: 2500 });
  expect(requestsAt("/proxy/policy")).toHaveLength(3);
  expect(namedButton("users.create").disabled).toBe(true);
  fireEvent.click(namedButton("users.readAgain"));
  await userRow();
  await listingReady();
  expect(requestsAt("/proxy/policy")).toHaveLength(5);
  expect(screen.queryByText("users.busy")).toBeNull();
  expect(namedButton("users.create").disabled).toBe(false);
  expect(mutations()).toHaveLength(0);
});

describe("cross-node search handoff to the managed user page", () => {
  const match = { ...user, id: OTHER_USER, name: "Search-only account" };
  const located = { ...match, name: "Fresh located account" };
  const exactRequests = () =>
    searchRequests().filter(({ query }) => query.get("mode") === "id");
  const main = () =>
    screen.getByLabelText("users.title", { selector: "section" });
  async function crossMatch(remote = false, includeDeleted = false) {
    const region = main();
    const open = namedButton("users.crossOpen", region);
    await waitFor(() => expect(open.disabled).toBe(false));
    fireEvent.click(open);
    return matchInOpenModal(remote, includeDeleted);
  }
  async function matchInOpenModal(remote: boolean, includeDeleted = false) {
    onSearch = () => page([match]);
    const modal = await screen.findByLabelText("users.crossNodeSearch", {
      selector: '[role="dialog"]',
    });
    const caption = remote ? `Remote fixture · ${PEER}` : "control.localScope";
    const checkbox =
      await within(modal).findByLabelText<HTMLInputElement>(caption);
    await waitFor(() => expect(checkbox.disabled).toBe(false));
    fireEvent.click(checkbox);
    if (includeDeleted)
      fireEvent.click(within(modal).getByLabelText("users.includeDeleted"));
    const form = within(modal).getByLabelText("users.crossSearchForm", {
      selector: "form",
    });
    const query = within(form).getByLabelText("users.searchQuery");
    const queryIds = screen
      .getAllByLabelText("users.searchQuery")
      .map((field) => field.id);
    expect(queryIds).toHaveLength(2);
    expect(queryIds.every(Boolean)).toBe(true);
    expect(new Set(queryIds).size).toBe(2);
    fireEvent.change(query, { target: { value: match.name } });
    await act(async () => fireEvent.submit(form));
    const submit = namedButton("users.searchSubmit", form);
    await waitFor(() => expect(submit.disabled).toBe(false));
    const label = within(modal).getByText(caption, {
      selector: '[role="button"] span',
    });
    const item = label.closest<HTMLElement>(".ant-collapse-item")!;
    const header = within(item).getByRole("button", {
      name: (name) => name.includes(caption),
      expanded: false,
    });
    fireEvent.click(header);
    expect(header.getAttribute("aria-expanded")).toBe("true");
    const result = await within(item).findByLabelText(caption, {
      selector: "section",
    });
    await within(result).findByText(OTHER_USER);
    return namedButton("users.crossLocate", result);
  }

  it.each(["Close", "Escape"] as const)(
    "returns ordinary cross-search %s focus to its connected trigger without searching",
    async (action) => {
      await openList();
      const region = main();
      const open = namedButton("users.crossOpen", region);
      open.focus();
      fireEvent.click(open);
      const modal = await screen.findByLabelText("users.crossNodeSearch", {
        selector: '[role="dialog"]',
      });
      await within(modal).findByLabelText("control.localScope");
      await waitFor(() =>
        expect(modal.contains(document.activeElement)).toBe(true),
      );
      if (action === "Close")
        fireEvent.click(namedButton("users.crossClose", modal));
      else pressEscape(document.activeElement!);
      await waitFor(() => expect(modal.isConnected).toBe(false));
      await waitFor(() => expect(document.activeElement).toBe(open));
      expect(open.isConnected).toBe(true);
      expect(main()).toBe(region);
      expect(open.disabled).toBe(false);
      expect(searchRequests()).toHaveLength(0);
      expect(mutations()).toHaveLength(0);
    },
  );

  it("reserves the same page before background handlers can race, cancels exact lookup and explicitly reads it again", async () => {
    const late = Promise.withResolvers<Response>();
    await openList();
    const region = main();
    const oldRow = await userRow(USER, region);
    const credentials = namedButton("users.credentials", oldRow);
    const refresh = namedButton("users.refresh", region);
    const open = namedButton("users.crossOpen", region);
    const policyReads = requestsAt("/proxy/policy").length;
    // Deliberate underlay dispatch is a handler-race test, not a claim that the
    // browser lets a person click through the real Modal's mask.
    await act(async () => {
      fireEvent.click(open);
      fireEvent.click(refresh);
      fireEvent.click(credentials);
    });
    const locate = await matchInOpenModal(false);
    expect(requestsAt("/proxy/policy")).toHaveLength(policyReads);
    expect(requestsAt("/proxy/credentials")).toHaveLength(0);
    onSearch = () => late.promise;
    await act(async () => {
      fireEvent.click(locate);
      fireEvent.click(refresh);
      fireEvent.click(credentials);
    });
    await waitFor(() => expect(exactRequests()).toHaveLength(1));
    expect(main()).toBe(region);
    expect(Object.fromEntries(exactRequests()[0].query)).toEqual({
      mode: "id",
      q: OTHER_USER,
      limit: "1",
      include_deleted: "false",
    });
    expect(within(region).queryByText(USER)).toBeNull();
    expect(within(region).queryByText(OTHER_USER)).toBeNull();
    expect(requestsAt("/proxy/policy")).toHaveLength(policyReads + 1);
    expect(requests.some(({ path }) => path.endsWith("/credentials"))).toBe(
      false,
    );
    fireEvent.click(namedButton("users.crossLocateCancel", region));
    await within(region).findByText("users.crossLocationCancelled");
    expect(exactRequests()[0].signal?.aborted).toBe(true);
    await act(async () =>
      late.resolve(page([{ ...match, name: "Late cancelled account" }])),
    );
    expect(within(region).queryByText("Late cancelled account")).toBeNull();
    onSearch = () => page([located]);
    fireEvent.click(namedButton("users.refresh", region));
    await within(region).findByText("Fresh located account");
    await within(region).findByText("users.crossLocated");
    expect(
      within(region).queryByText("users.crossLocationCancelled"),
    ).toBeNull();
    expect(within(region).queryByText("Search-only account")).toBeNull();
    expect(exactRequests()).toHaveLength(2);
    const query =
      within(region).getByLabelText<HTMLInputElement>("users.searchQuery");
    expect(query.value).toBe(OTHER_USER);
    fireEvent.change(query, { target: { value: "Unsubmitted draft" } });
    fireEvent.click(within(region).getByLabelText("users.includeDeleted"));
    await waitFor(() => expect(exactRequests()).toHaveLength(3));
    await listingReady();
    expect(query.value).toBe("Unsubmitted draft");
    expect(exactRequests()[2].query.get("q")).toBe(OTHER_USER);
    expect(exactRequests()[2].query.get("include_deleted")).toBe("true");
    // Repeating the already-applied ID is still an explicit location intent;
    // unlike an ordinary filter read, it must replace the unsubmitted draft.
    const repeat = await crossMatch(false, true);
    onSearch = () => page([located]);
    fireEvent.click(repeat);
    await waitFor(() => expect(exactRequests()).toHaveLength(4));
    await within(region).findByText("users.crossLocated");
    expect(main()).toBe(region);
    expect(query.value).toBe(OTHER_USER);
    expect(exactRequests()[3].query.get("limit")).toBe("1");
    expect(searchRequests().map(({ query }) => query.get("q"))).not.toContain(
      "Unsubmitted draft",
    );
    expect(mutations()).toHaveLength(0);
  });

  it.each([
    ["missing", "users.crossMissing"],
    ["revision", "users.searchChangedHint"],
    ["denied", "control.denied"],
  ] as const)(
    "does not install a search snapshot, old row or local fallback after a %s remote lookup",
    async (failure, expected) => {
      await openList();
      const locate = await crossMatch(true);
      onSearch = () =>
        failure === "missing" ? page([]) : page([located], "10");
      if (failure === "denied")
        onRead = (path) =>
          path === `${remoteProxy}/policy`
            ? jsonResponse({ error: { code: "node_control_denied" } }, 403)
            : undefined;
      const lists = requestsAt("/proxy/users").length;
      const oldRegion = main();
      fireEvent.click(locate);
      await waitFor(() => expect(main()).not.toBe(oldRegion));
      const destination = within(main());
      await destination.findByText(expected);
      expect(destination.queryByText(USER)).toBeNull();
      expect(destination.queryByText(match.name)).toBeNull();
      expect(destination.queryByText(located.name)).toBeNull();
      expect(requestsAt("/proxy/users")).toHaveLength(lists);
      expect(searchRequests().map(({ path }) => path)).toEqual(
        Array(failure === "denied" ? 1 : 2).fill(`${remoteProxy}/users/search`),
      );
      expect(exactRequests()).toHaveLength(failure === "denied" ? 0 : 1);
      expect(requests.some(({ path }) => path.endsWith("/credentials"))).toBe(
        false,
      );
      expect(mutations()).toHaveLength(0);
    },
  );

  it("locks the old page, uses only the fresh remote user and never replays the Umi handoff", async () => {
    const storage = vi.spyOn(Storage.prototype, "setItem");
    const fresh = Promise.withResolvers<Response>();
    onRead = (path) =>
      path === `${remoteProxy}/credentials` ? page([]) : undefined;
    await openList();
    const oldRegion = main();
    const oldCredentials = namedButton(
      "users.credentials",
      await userRow(USER, oldRegion),
    );
    const oldRefresh = namedButton("users.refresh", oldRegion);
    const locate = await crossMatch(true, true);
    onSearch = () => fresh.promise;
    const localPolicyReads = requestsAt("/proxy/policy").length;
    await act(async () => {
      fireEvent.click(locate);
      fireEvent.click(oldRefresh);
      fireEvent.click(oldCredentials);
    });
    await waitFor(() => expect(exactRequests()).toHaveLength(1));
    const [exact] = exactRequests();
    expect(exact.path).toBe(`${remoteProxy}/users/search`);
    expect(Object.fromEntries(exact.query)).toEqual({
      mode: "id",
      q: OTHER_USER,
      limit: "1",
      include_deleted: "true",
    });
    expect(main()).not.toBe(oldRegion);
    expect(within(main()).queryByText(USER)).toBeNull();
    expect(within(main()).queryByText(OTHER_USER)).toBeNull();
    expect(requestsAt("/proxy/policy")).toHaveLength(localPolicyReads);
    expect(requests.some(({ path }) => path.endsWith("/credentials"))).toBe(
      false,
    );
    await act(async () => fresh.resolve(page([located])));
    const row = await userRow(OTHER_USER, main());
    expect(within(row).getByText(located.name)).toBeTruthy();
    const { item } = await rowAction(row, "users.edit");
    fireEvent.click(item);
    const form = await screen.findByRole("dialog", { name: "users.edit" });
    expect(
      within(form).getByLabelText<HTMLInputElement>("users.name").value,
    ).toBe(located.name);
    fireEvent.click(namedButton("users.cancel", form));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(
      namedButton("users.credentials", await userRow(OTHER_USER, main())),
    );
    const drawer = await screen.findByRole("dialog", {
      name: "users.credentialsFor",
    });
    await within(drawer).findByText("users.noCredentials");
    const reads = requestsAt(`${remoteProxy}/credentials`);
    expect(reads).toHaveLength(1);
    expect(reads[0].query.get("user_id")).toBe(OTHER_USER);
    expect(requestsAt("/proxy/credentials")).toHaveLength(0);
    expect(history.location.search).toBe(`?target=${PEER}`);
    expect(history.location.state).toBeNull();
    await act(async () => history.back());
    await userRow();
    await listingReady();
    await act(async () => history.forward());
    await userRow();
    await listingReady();
    expect(requestsAt(`${remoteProxy}/users`)).toHaveLength(1);
    expect(exactRequests()).toHaveLength(1);
    expect(history.location.search).toBe(`?target=${PEER}`);
    expect(within(main()).queryByText("users.crossLocated")).toBeNull();
    expect(within(main()).queryByText(OTHER_USER)).toBeNull();
    expect(storage).not.toHaveBeenCalled();
    expect(mutations()).toHaveLength(0);
  });
});

describe("node-scoped user search", () => {
  it("submits only on Search/Enter, keeps the explicit mode and does not send an unsubmitted draft on filter changes", async () => {
    await openList();
    const form = screen.getByRole("form", { name: "users.searchTitle" });
    fireEvent.change(within(form).getByLabelText("users.searchQuery"), {
      target: { value: "  %_用户 + /  " },
    });
    expect(searchRequests()).toHaveLength(0);
    await act(async () => fireEvent.submit(form));
    await screen.findByText("users.searchEmpty");
    expect(searchRequests()).toHaveLength(1);
    expect(searchRequests()[0].query.get("q")).toBe("%_用户 + /");
    expect(searchRequests()[0].query.get("mode")).toBe("name");
    fireEvent.change(screen.getByLabelText("users.searchQuery"), {
      target: { value: "draft not submitted" },
    });
    fireEvent.click(
      screen.getByRole("checkbox", { name: "users.includeDeleted" }),
    );
    await listingReady();
    expect(searchRequests()).toHaveLength(2);
    const applied = searchRequests()[1].query;
    expect(applied.get("q")).toBe("%_用户 + /");
    expect(applied.get("include_deleted")).toBe("true");
    fireEvent.mouseDown(screen.getByLabelText("users.searchMode"));
    fireEvent.click(
      await screen.findByText("users.searchId", {
        selector: ".ant-select-item-option-content",
      }),
    );
    await searchFor(USER);
    await waitFor(() => expect(searchRequests()).toHaveLength(3));
    await listingReady();
    expect(searchRequests()[2].query.get("mode")).toBe("id");
    expect(mutations()).toHaveLength(0);
  });

  it("keeps unsupported remote search explicit and returns to that node's user list only after Clear", async () => {
    onSearch = async () =>
      jsonResponse({ error: { code: "node_protocol_unsupported" } }, 502);
    await openList(true);
    const oldPages = requestsAt(`${remoteProxy}/users`).length;
    await searchFor("outside first page");
    await screen.findByText("resources.upgradeTarget");
    await listingReady();
    expect(searchRequests()[0].path).toBe(`${remoteProxy}/users/search`);
    expect(requestsAt(`${remoteProxy}/users`)).toHaveLength(oldPages);
    expect(requestsAt("/proxy/users")).toHaveLength(0);
    fireEvent.click(namedButton("users.searchClear"));
    await userRow();
    await listingReady();
    expect(requestsAt(`${remoteProxy}/users`)).toHaveLength(oldPages + 1);
    expect(searchRequests()).toHaveLength(1);
  });

  it("stops opaque pagination at a changed revision and explicitly restarts from the first page", async () => {
    const cursor = `us1_${"A".repeat(98)}`;
    const matches = Array.from({ length: 25 }, (_, index) => ({
      ...user,
      id: String.fromCharCode(65 + index) + "A".repeat(21),
    }));
    onSearch = () => page(matches, revision, cursor);
    await openList();
    await searchFor("same name");
    const next = () => screen.getByText("users.next").closest("button")!;
    await waitFor(() => expect(next().disabled).toBe(false));
    onSearch = () =>
      jsonResponse({ error: { code: "user_search_changed" } }, 409);
    fireEvent.click(next());
    await screen.findByText("users.searchChangedHint");
    await listingReady();
    expect(searchRequests()).toHaveLength(2);
    expect(searchRequests()[1].query.get("after")).toBe(cursor);
    expect(next().disabled).toBe(true);
    revision = "10";
    onSearch = () => page([]);
    fireEvent.click(namedButton("users.readAgain"));
    await waitFor(() => expect(searchRequests()).toHaveLength(3));
    await listingReady();
    expect(searchRequests()[2].query.has("after")).toBe(false);
    expect(screen.queryByText("users.searchChangedHint")).toBeNull();
    expect(mutations()).toHaveLength(0);
  });

  it.each(["query", "node"])(
    "aborts the replaced %s and ignores its late results",
    async (change) => {
      const late = Promise.withResolvers<Response>();
      onSearch = () => late.promise;
      await openList(change === "node");
      await searchFor("old query");
      await waitFor(() => expect(searchRequests()).toHaveLength(1));
      if (change === "node") {
        fireEvent.click(namedButton("test.local"));
        await userRow();
      } else {
        onSearch = () =>
          page([{ ...user, id: OTHER_USER, name: "New search result" }]);
        await searchFor("new query");
        await screen.findByText("New search result");
      }
      await listingReady();
      expect(searchRequests()[0].signal?.aborted).toBe(true);
      await act(async () =>
        late.resolve(page([{ ...user, name: "Late obsolete result" }])),
      );
      expect(screen.queryByText("Late obsolete result")).toBeNull();
      expect(searchRequests()).toHaveLength(change === "node" ? 1 : 2);
      if (change === "node") {
        expect(
          screen.getByLabelText<HTMLInputElement>("users.searchQuery").value,
        ).toBe("");
        expect(searchRequests()[0].path).toBe(`${remoteProxy}/users/search`);
      } else expect(screen.getByText("New search result")).toBeTruthy();
      expect(mutations()).toHaveLength(0);
    },
  );

  it("keeps the active node and unknown write locked through search and clear", async () => {
    onWrite = async () => jsonResponse({}, 201);
    onSearch = () =>
      page([{ ...user, id: OTHER_USER, name: "Search fixture" }]);
    await createUser();
    await screen.findByText("change.unknown");
    const cross = namedButton("users.crossOpen");
    expect(cross.disabled).toBe(true);
    fireEvent.click(cross);
    expect(
      screen.queryByRole("dialog", { name: "users.crossNodeSearch" }),
    ).toBeNull();
    expect(searchRequests()).toHaveLength(0);
    await searchFor("Search fixture");
    await screen.findByText("Search fixture", { selector: "strong" });
    await listingReady();
    expect(namedButton("users.create").disabled).toBe(true);
    fireEvent.click(namedButton("users.searchClear"));
    await userRow();
    await listingReady();
    expect(screen.getByText("change.unknown")).toBeTruthy();
    expect(namedButton("users.create").disabled).toBe(true);
    expect(mutations().map(({ path }) => path)).toEqual(["/proxy/changes"]);
  });
});

function Harness() {
  const selectScope = useScopeNavigation();
  const { controller } = useManagement();
  return (
    <>
      <button onClick={() => selectScope(scopeHref("/users", null))}>
        test.local
      </button>
      <button onClick={() => selectScope(scopeHref("/users", PEER))}>
        test.remote
      </button>
      <button onClick={() => void controller.check()}>test.session</button>
      <ManagementGate>
        <UsersPage />
      </ManagementGate>
    </>
  );
}
function mount(remote = false) {
  // The page reads Umi's history.action when it consumes a cross-node handoff.
  history = createMemoryHistory({
    initialEntries: [remote ? `/users?target=${PEER}` : "/users"],
  });
  const Browser = renderClient({
    routes: { users: { id: "users", path: "/users" } },
    routeComponents: { users: Harness },
    history,
    rootElement: {} as HTMLElement,
    components: true,
    pluginManager: {
      applyPlugins: ({ initialValue }: { initialValue?: unknown }) =>
        initialValue,
    },
    __INTERNAL_DO_NOT_USE_OR_YOU_WILL_BE_FIRED: { pureApp: true },
  });
  if (!Browser) throw new Error("Umi must return its real browser component");
  render(
    <ConfigProvider theme={{ token: { motion: false } }}>
      <ManagementProvider>
        <Browser />
      </ManagementProvider>
    </ConfigProvider>,
  );
}
async function openList(remote = false) {
  mount(remote);
  await userRow();
  await listingReady();
}
const mutations = () => requests.filter((request) => request.method !== "GET");
function namedButton(name: string, region: HTMLElement = document.body) {
  // Keep the accessible-name check local to the control in the table or drawer.
  const button = within(region).getByText(name).closest("button")!;
  return within(button.parentElement!).getByRole<HTMLButtonElement>("button", {
    name,
  });
}
function pressEscape(element: Element) {
  fireEvent.keyDown(element, {
    key: "Escape",
    code: "Escape",
    keyCode: 27,
    which: 27,
  });
}
async function userRow(id = USER, region: HTMLElement = document.body) {
  const identity = await within(region).findByText(id);
  const row = identity.closest("tr");
  expect(row).not.toBeNull();
  return row!;
}
async function rowAction(row: HTMLElement, action: string) {
  const source = namedButton(
    action === "users.credentials" ? action : "users.moreActions",
    row,
  );
  await waitFor(() => expect(source.disabled).toBe(false));
  if (action === "users.credentials") return { source, item: source };
  fireEvent.click(source);
  const item = await screen.findByRole("menuitem", { name: action });
  await waitFor(() =>
    expect(item.getAttribute("aria-disabled")).not.toBe("true"),
  );
  return { source, item };
}
async function openRowDialog(action: string) {
  const { item } = await rowAction(await userRow(), action);
  fireEvent.click(item);
  return screen.findByRole("dialog");
}

it("consumes Enter activation before focus moves from a menu item into the editor", async () => {
  await openList();
  const { source, item } = await rowAction(await userRow(), "users.edit");
  const region = source.closest("section")!;
  item.focus();
  const enter = createEvent.keyDown(item, {
    key: "Enter",
    code: "Enter",
    keyCode: 13,
    which: 13,
  });
  fireEvent(item, enter);
  expect(enter.defaultPrevented).toBe(true);
  const dialog = await screen.findByRole("dialog", { name: "users.edit" });
  expect(mutations()).toHaveLength(0);
  fireEvent.click(within(dialog).getByRole("button", { name: "users.cancel" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await returnedFocus(source, region);
});

it.each([
  ["users.credentials", "关闭"],
  ["resources.permission", "关闭"],
  ["presets.title", "关闭"],
  ["users.create", "users.cancel"],
] as const)(
  "returns %s dismissal to its control or scoped list without writing",
  async (action, cancel) => {
    await openList();
    const { source, item = source } =
      action === "users.create"
        ? { source: namedButton(action) }
        : await rowAction(await userRow(), action);
    const region = source.closest("section")!;
    fireEvent.click(item);
    const dialog = await screen.findByRole("dialog");
    await waitFor(() =>
      expect(dialog.querySelector(".ant-btn-loading")).toBeNull(),
    );
    const close = within(dialog).getByRole("button", { name: cancel });
    close.focus();
    fireEvent.click(close);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await returnedFocus(source, region);
    if (source.isConnected && !source.hasAttribute("disabled"))
      expect(document.activeElement).toBe(source);
    expect(mutations()).toHaveLength(0);
  },
);

async function openCredentialReview(drawer: HTMLElement, action: string) {
  const button = await waitFor(() => namedButton(action, drawer));
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
  const title =
    action === "users.createCredentialAndConnect"
      ? "users.createCredential"
      : action;
  return screen.findByLabelText(title, { selector: '[role="dialog"]' });
}
function reviewField(dialog: HTMLElement, label: string) {
  const row = within(dialog).getByText(label).closest("tr");
  expect(row).not.toBeNull();
  return within(row!);
}
async function returnedFocus(source: HTMLElement, region: HTMLElement) {
  await waitFor(() => {
    const focused = document.activeElement;
    expect(focused?.isConnected).toBe(true);
    expect(focused).not.toBe(document.body);
    expect(focused === source || focused === region).toBe(true);
  });
}
async function createUser(remote = false) {
  await openList(remote);
  const create = namedButton("users.create");
  expect(create.disabled).toBe(false);
  fireEvent.click(create);
  const dialog = await screen.findByRole("dialog", { name: "users.create" });
  fireEvent.change(within(dialog).getByLabelText("users.name"), {
    target: { value: "New fixture user" },
  });
  fireEvent.click(within(dialog).getByRole("button", { name: "users.save" }));
}

it.each([false, true])(
  "shows service setup only for a stopped local proxy (remote=%s)",
  async (remote) => {
    await openList(remote);
    const start = () => screen.queryByRole("link", { name: "service.start" });
    expect(screen.getByText("users.apiOnly")).toBeTruthy();
    expect(screen.getByText("users.proxyNotStarted")).toBeTruthy();
    expect(screen.getByText("users.proxyNotStartedHint")).toBeTruthy();
    expect(!!start()).toBe(!remote);
    expect(screen.getByText("users.admissionHint")).toBeTruthy();

    const path = remote ? `${remoteProxy}/policy` : "/proxy/policy";
    onRead = (requested) =>
      requested === path
        ? jsonResponse({
            ...policy(remote),
            proxy_running: true,
            applied_revision: remote ? "9" : "8",
          })
        : undefined;
    fireEvent.click(namedButton("users.refresh"));
    await screen.findByText(remote ? "users.running" : "users.pending");
    expect(screen.queryByText("users.proxyNotStarted")).toBeNull();
    expect(screen.queryByText("users.proxyNotStartedHint")).toBeNull();
    expect(start()).toBeNull();
    expect(screen.getByText("users.admissionHint")).toBeTruthy();
    expect(mutations()).toHaveLength(0);
  },
);

it("expands observed policy details without making requests", async () => {
  await openList();
  expect(screen.queryByText("users.savedRevision")).toBeNull();
  const before = requests.length;
  fireEvent.click(screen.getByRole("button", { name: "users.policy" }));
  await screen.findByText("users.savedRevision");
  expect(screen.getByText("users.appliedRevision")).toBeTruthy();
  expect(screen.getByText("users.durableRevision")).toBeTruthy();
  expect(screen.getByText("users.revisionHint")).toBeTruthy();
  expect(requests).toHaveLength(before);
});

describe("safe next steps after user and credential mutations", () => {
  const created = {
    ...user,
    id: OTHER_USER,
    name: "New fixture user",
    revision: "10",
  };
  function savedUser(remote = true) {
    return jsonResponse({
      controller_epoch: remote ? "2" : "1",
      revision: created.revision,
      applied: false,
      result: {
        kind: "identity",
        data: { user: created, credential: null, secret: null },
      },
    });
  }

  it.each([false, true])(
    "uses the exact new user outside the current page and waits for a separate credential confirmation (remote=%s)",
    async (remote) => {
      const prefix = remote ? remoteProxy : "/proxy";
      const credentialReply = Promise.withResolvers<Response>();
      onWrite = async () => {
        if (mutations().length > 1) return credentialReply.promise;
        revision = created.revision;
        return savedUser(remote);
      };
      onRead = (path) =>
        path === `${prefix}/credentials` ? page([]) : undefined;
      await createUser(remote);
      const drawer = await screen.findByRole("dialog", {
        name: "users.credentialsFor",
      });
      await within(drawer).findByText("users.deliveryCreated");
      expect(within(drawer).getByText("change.saved")).toBeTruthy();
      expect(mutations().map(({ path }) => path)).toEqual([
        prefix + "/changes",
      ]);
      expect(searchRequests()).toHaveLength(0);
      expect(
        requests.some(({ path }) => /command|user-operations/.test(path)),
      ).toBe(false);
      expect(requestsAt(`${prefix}/credentials`)[0].query.get("user_id")).toBe(
        OTHER_USER,
      );
      const review = await openCredentialReview(
        drawer,
        "users.createCredentialAndConnect",
      );
      expect(
        reviewField(review, "users.reviewUser").getByText(OTHER_USER),
      ).toBeTruthy();
      expect(mutations()).toHaveLength(1);
      const confirm = within(review).getByRole("button", {
        name: "users.createCredential",
      });
      await act(async () => {
        fireEvent.click(confirm);
        fireEvent.click(confirm);
      });
      expect(mutations()).toHaveLength(2);
      expect(review.isConnected).toBe(true);
      const request = {
        expected_revision: "10",
        change: {
          kind: "credential",
          data: { action: "create_credential", user_id: OTHER_USER },
        },
      };
      expect(mutations()[1]).toMatchObject({
        path: prefix + "/changes",
        body: remote ? { request } : request,
      });
    },
  );

  it("retains a known save after a failed read and blocks stale credentials and changed authority", async () => {
    onWrite = async () => {
      readFailure = true;
      revision = created.revision;
      return savedUser();
    };
    onRead = (path) =>
      path === `${remoteProxy}/credentials` ? page([], "9") : undefined;
    await createUser(true);
    await screen.findByText("users.busy");
    expect(screen.getByText("change.saved")).toBeTruthy();
    expect(screen.queryByText("change.unknown")).toBeNull();
    readFailure = false;
    fireEvent.click(namedButton("users.readAgain"));
    await screen.findByText("users.deliveryCreated");
    expect(mutations().map(({ path }) => path)).toEqual([changes]);
    const drawer = await screen.findByRole("dialog", {
      name: "users.credentialsFor",
    });
    await within(drawer).findByText("users.conflict");
    const next = namedButton("users.createCredentialAndConnect", drawer);
    expect(next.disabled).toBe(true);
    fireEvent.click(next);
    targetRevision = "4";
    onRead = (path) =>
      path === `${remoteProxy}/credentials` ? page([]) : undefined;
    fireEvent.click(namedButton("users.readLatest", drawer));
    await screen.findByText("users.reviewChanged");
    expect(namedButton("users.createCredentialAndConnect").disabled).toBe(true);
    expect(mutations()).toHaveLength(1);
  });

  it("keeps remote reads available without a grant but denies writes", async () => {
    controllerNodeId = OTHER_USER;
    mount(true);
    await userRow();
    expect(namedButton("users.create").disabled).toBe(true);
    const drawer = await openRowDialog("users.credentials");
    await within(drawer).findByText(credential.login);
    expect(namedButton("users.rotate").disabled).toBe(true);
    expect(mutations()).toHaveLength(0);
  });

  it("reports an offline node without a receipt, queue or replay", async () => {
    onWrite = async () =>
      jsonResponse({ error: { code: "node_unavailable" } }, 502);
    await createUser(true);
    await screen.findByText("control.unavailable");
    expect(screen.queryByText("change.unknown")).toBeNull();
    fireEvent.click(namedButton("users.readLatest"));
    await listingReady();
    expect(mutations().map(({ path }) => path)).toEqual([changes]);
    expect(requests.some(({ path }) => path.includes("command"))).toBe(false);
  });

  it("keeps a failed publication locked through a failed read and requires review even after a same-name match", async () => {
    onWrite = async () => {
      revision = created.revision;
      users = [created];
      readFailure = true;
      return jsonResponse(
        { error: { code: "policy_publication_failed" } },
        503,
      );
    };
    await createUser(true);
    await screen.findByText("change.unknown");
    expect(screen.getByText("users.create New fixture user")).toBeTruthy();
    expect(namedButton("users.create").disabled).toBe(true);
    fireEvent.click(namedButton("users.readLatest"));
    await screen.findByText("users.readFailedHint");
    expect(screen.getByText("change.unknown")).toBeTruthy();
    expect(namedButton("users.create").disabled).toBe(true);
    expect(screen.queryByText("users.reviewNewOperation")).toBeNull();
    readFailure = false;
    fireEvent.click(namedButton("users.readAgain"));
    await userRow(OTHER_USER);
    expect(screen.getByText("change.unknown")).toBeTruthy();
    expect(screen.queryByText("users.deliveryCreated")).toBeNull();
    expect(namedButton("users.create").disabled).toBe(true);
    expect(namedButton("users.reviewNewOperation").disabled).toBe(false);
    expect(mutations().map(({ path }) => path)).toEqual([changes]);
  });

  it("locks credential creation, rotation and state changes after losing a one-time result", async () => {
    onWrite = async () => {
      revision = "10";
      return new Response("{", {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };
    mount();
    const drawer = await openRowDialog("users.credentials");
    const confirmation = await openCredentialReview(
      drawer,
      "users.createCredential",
    );
    fireEvent.click(
      within(confirmation).getByRole("button", {
        name: "users.createCredential",
      }),
    );
    const unknown = await screen.findByText("change.unknown");
    expect(mutations()).toHaveLength(1);
    const before = requests.length;
    fireEvent.click(
      namedButton(
        "users.readLatest",
        unknown.closest<HTMLElement>(".ant-alert")!,
      ),
    );
    // Wait for the replacement drawer and its own list before testing the lock.
    await waitFor(() => expect(drawer.isConnected).toBe(false));
    const currentDrawer = await screen.findByRole("dialog", {
      name: "users.credentialsFor",
    });
    await within(currentDrawer).findByText(credential.login);
    expect(requests.slice(before).map(({ path }) => path)).toEqual([
      "/proxy/policy",
      "/proxy/users",
      "/proxy/credentials",
    ]);
    expect(namedButton("users.readLatest", currentDrawer).disabled).toBe(false);
    expect(
      namedButton("users.refresh", currentDrawer).classList.contains(
        "ant-btn-loading",
      ),
    ).toBe(false);
    for (const name of [
      "users.createCredential",
      "users.rotate",
      "users.disable",
    ]) {
      const button = namedButton(name, currentDrawer);
      expect(button.disabled).toBe(true);
      fireEvent.click(button);
    }
    expect(screen.queryByText("users.secretTitle")).toBeNull();
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    expect(mutations()).toHaveLength(1);
  });

  it.each(["node", "session"])(
    "ignores a late mutation response after %s changes",
    async (change) => {
      const pending = Promise.withResolvers<Response>();
      onWrite = async () => pending.promise;
      await createUser(true);
      await waitFor(() => expect(mutations()).toHaveLength(1));
      const signal = mutations()[0].signal;
      fireEvent.click(
        namedButton(change === "node" ? "test.local" : "test.session"),
      );
      await waitFor(() => expect(signal?.aborted).toBe(true));
      await act(async () => pending.resolve(savedUser()));
      await listingReady();
      expect(namedButton("users.create").disabled).toBe(false);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.queryByText("change.saved")).toBeNull();
      expect(screen.queryByText("change.unknown")).toBeNull();
      expect(mutations()).toHaveLength(1);
    },
  );
});

describe("review the exact operation before dispatch", () => {
  it("confirms removing all routes and reloads authority after a lost reply without replaying", async () => {
    onRead = (path) =>
      path.endsWith("/routing")
        ? jsonResponse({ error: { code: "policy_busy" } }, 503)
        : undefined;
    onWrite = async () =>
      jsonResponse({ error: { code: "node_change_unknown" } }, 502);
    mount(true);
    const drawer = await openRowDialog("resources.permission");
    const form = within(drawer);
    await form.findByText("resources.permissionUnknown");
    expect(form.queryByText("users.save")).toBeNull();
    onRead = () => undefined;
    fireEvent.click(form.getByRole("button", { name: "users.refresh" }));
    fireEvent.click(
      await form.findByRole("checkbox", { name: "resources.legacyAllowed" }),
    );
    fireEvent.click(form.getByRole("button", { name: "users.save" }));
    await screen.findByText("resources.denyAllHint");
    expect(mutations()).toHaveLength(0);
    fireEvent.click(namedButton("users.confirm"));
    await form.findByText("change.unknown");
    expect(mutations()[0].body).toMatchObject({
      request: {
        change: {
          data: { permission: { user_id: USER, legacy_allowed: false } },
        },
      },
    });
    controllerNodeId = null;
    fireEvent.click(form.getByRole("button", { name: "users.refresh" }));
    await form.findByText("resources.remoteWriteHint");
    expect(
      form.getByRole("button", { name: "users.save" }).hasAttribute("disabled"),
    ).toBe(true);
    expect(mutations()).toHaveLength(1);
  });

  it("identifies the local management origin and exact same-name user, and cancels without a write", async () => {
    users = [user, { ...user, id: OTHER_USER }];
    mount();
    const { source, item } = await rowAction(
      await userRow(OTHER_USER),
      "users.delete",
    );
    const before = requests.length;
    fireEvent.click(item);
    const dialog = await screen.findByRole("dialog");
    const node = reviewField(dialog, "users.reviewNode");
    expect(node.getByText("users.reviewLocalNode")).toBeTruthy();
    expect(
      reviewField(dialog, "users.reviewOrigin").getByText("https://localhost"),
    ).toBeTruthy();
    expect(node.queryByText(LOCAL)).toBeNull();
    const selected = reviewField(dialog, "users.reviewUser");
    expect(selected.getByText("Existing user")).toBeTruthy();
    expect(selected.getByText(OTHER_USER)).toBeTruthy();
    expect(selected.queryByText(USER)).toBeNull();
    expect(within(dialog).getByText("users.deleteHint")).toBeTruthy();
    const confirm = within(dialog).getByRole("button", {
      name: "users.delete",
    });
    expect(document.activeElement).not.toBe(confirm);
    const cancel = within(dialog).getByRole("button", { name: "users.cancel" });
    await waitFor(() => expect(document.activeElement).toBe(cancel));
    fireEvent.click(cancel);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await returnedFocus(
      source,
      screen.getByRole("region", { name: "users.title" }),
    );
    expect(document.activeElement).not.toBe(confirm);
    expect(requests).toHaveLength(before);
    expect(mutations()).toHaveLength(0);
  });

  it("identifies the remote credential and reports a missing password when rotation is unconfirmed", async () => {
    onWrite = async () =>
      jsonResponse({ error: { code: "node_change_unknown" } }, 502);
    mount(true);
    const drawer = await openRowDialog("users.credentials");
    const dialog = await openCredentialReview(drawer, "users.rotate");
    const node = reviewField(dialog, "users.reviewNode");
    expect(node.getByText("Remote fixture")).toBeTruthy();
    expect(node.getByText(PEER)).toBeTruthy();
    const parent = reviewField(dialog, "users.reviewUser");
    expect(parent.getByText("Existing user")).toBeTruthy();
    expect(parent.getByText(USER)).toBeTruthy();
    const identity = reviewField(dialog, "users.reviewCredential");
    expect(identity.getByText(credential.login)).toBeTruthy();
    expect(identity.getByText(CREDENTIAL)).toBeTruthy();
    expect(within(dialog).getByText("users.rotateHint")).toBeTruthy();
    expect(within(dialog).queryByText("users.secretTitle")).toBeNull();
    expect(dialog.querySelector('input[type="password"]')).toBeNull();
    expect(dialog.querySelector("a[href]")).toBeNull();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "users.rotate" }),
    );
    await screen.findByText("change.unknown");
    expect(screen.getByText("users.operationSecretMissing")).toBeTruthy();
    expect(screen.queryByText("users.secretTitle")).toBeNull();
    expect(mutations().map(({ path }) => path)).toEqual([changes]);
  });

  it("shows permanent credential revocation impact and returns Escape focus within its drawer without a write", async () => {
    mount(true);
    const drawer = await openRowDialog("users.credentials");
    const source = await within(drawer).findByRole("button", {
      name: "users.revoke",
    });
    const dialog = await openCredentialReview(drawer, "users.revoke");
    expect(
      reviewField(dialog, "users.reviewCredential").getByText(CREDENTIAL),
    ).toBeTruthy();
    expect(
      reviewField(dialog, "users.reviewUser").getByText(USER),
    ).toBeTruthy();
    expect(within(dialog).getByText("users.revokeHint")).toBeTruthy();
    const before = requests.length;
    const cancel = within(dialog).getByRole("button", { name: "users.cancel" });
    await waitFor(() => expect(document.activeElement).toBe(cancel));
    pressEscape(cancel);
    await waitFor(() => expect(screen.getAllByRole("dialog")).toHaveLength(1));
    await returnedFocus(
      source,
      screen.getByRole("region", { name: "users.credentialsFor" }),
    );
    expect(document.activeElement).not.toBe(cancel);
    expect(requests).toHaveLength(before);
    expect(mutations()).toHaveLength(0);
  });

  it.each([
    ["remote confirmation", "users.disable", `${remoteProxy}/policy`],
    ["credential preview", "users.rotate", "/proxy/credentials"],
  ] as const)(
    "invalidates a %s on re-read even when authority and revision are unchanged",
    async (_, action, path) => {
      const remote = action === "users.disable";
      mount(remote);
      const drawer = remote
        ? undefined
        : await openRowDialog("users.credentials");
      const dialog = drawer
        ? await openCredentialReview(drawer, action)
        : await openRowDialog(action);
      const refresh = namedButton("users.refresh", drawer);
      const confirm = within(dialog).getByRole<HTMLButtonElement>("button", {
        name: action,
      });
      const result = Promise.withResolvers<Response>();
      onRead = (requested) => (requested === path ? result.promise : undefined);
      const previous = requestsAt(path).length;
      // Force an observation through the live underlay while the modal is open.
      fireEvent.click(refresh);
      await waitFor(() => expect(requestsAt(path)).toHaveLength(previous + 1));
      await waitFor(() => expect(confirm.disabled).toBe(true));
      fireEvent.click(confirm);
      expect(mutations()).toHaveLength(0);
      await act(async () =>
        result.resolve(
          remote ? jsonResponse(policy(true)) : page([credential]),
        ),
      );
      if (remote) await listingReady();
      await within(dialog).findByText("users.reviewChanged");
      expect(confirm.disabled).toBe(true);
      fireEvent.click(confirm);
      expect(mutations()).toHaveLength(0);
      fireEvent.click(
        within(dialog).getByRole("button", { name: "users.cancel" }),
      );
      await waitFor(() => expect(dialog.isConnected).toBe(false));
    },
  );

  it.each(["node", "session"])(
    "discards an unsubmitted confirmation and ignores its late read after the %s changes",
    async (change) => {
      mount(true);
      await openRowDialog("users.delete");
      const oldRegion = screen.getByRole("region", { name: "users.title" });
      const oldSource = namedButton("users.moreActions", oldRegion);
      const refresh = namedButton("users.refresh");
      const result = Promise.withResolvers<Response>();
      const policyPath = `${remoteProxy}/policy`;
      onRead = (path) => (path === policyPath ? result.promise : undefined);
      fireEvent.click(refresh);
      await waitFor(() => expect(requestsAt(policyPath)).toHaveLength(2));
      const pending = requestsAt(policyPath)[1];
      onRead = () => undefined;
      fireEvent.click(
        namedButton(change === "node" ? "test.local" : "test.session"),
      );
      await waitFor(() => expect(pending.signal?.aborted).toBe(true));
      await act(async () => result.resolve(jsonResponse(policy(true))));
      await listingReady();
      expect(namedButton("users.create").disabled).toBe(false);
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
      expect(screen.queryByText("users.reviewChanged")).toBeNull();
      expect(document.activeElement).not.toBe(oldRegion);
      expect(document.activeElement).not.toBe(oldSource);
      expect(mutations()).toHaveLength(0);
    },
  );
});

const BASE = "/proxy/user-operations";
const OP = "DAwMDAwMDAwMDAwMDAwMDA";
const OTHER_OP = "DQ0NDQ0NDQ0NDQ0NDQ0NDQ";
const reserved: UserOperation = {
  id: OP,
  node_id: LOCAL,
  sequence: "1",
  expected_revision: "9",
  expected_epoch: "1",
  action: "create_user",
  user_id: null,
  result: { state: "reserved" },
};
const saved: UserOperation = {
  ...reserved,
  result: { state: "saved", saved_revision: "10" },
  user_id: OTHER_USER,
};
const operationReads = () =>
  requests.filter(({ path }) => path.startsWith(BASE));
async function openHistory() {
  const button = namedButton("users.localOperations");
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
  return screen.findByRole("dialog", { name: "users.localOperations" });
}
async function inspect(drawer: HTMLElement, id: string) {
  const row = (await within(drawer).findByText(id)).closest("tr")!;
  const button = namedButton("users.historyInspect", row);
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
}

describe("read-only local operation history", () => {
  it("ignores the closed drawer's list and only reads the chosen record on explicit inspection", async () => {
    const late = Promise.withResolvers<Response>();
    onRead = (path) => (path === BASE ? late.promise : undefined);
    await openList();
    expect(operationReads()).toHaveLength(0);
    const entry = namedButton("users.localOperations");
    entry.focus();
    expect(document.activeElement).toBe(entry);
    const old = await openHistory();
    await waitFor(() => expect(operationReads()).toHaveLength(1));
    const signal = operationReads()[0].signal;
    fireEvent.click(within(old).getByRole("button", { name: "关闭" }));
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await waitFor(() => expect(document.activeElement).toBe(entry));
    const selected = { ...reserved, id: OTHER_OP, sequence: "2" };
    onRead = (path) => {
      if (path === BASE)
        return jsonResponse({ items: [selected], next_cursor: null });
      if (path === `${BASE}/${OTHER_OP}`)
        return jsonResponse({ ...saved, id: OTHER_OP, sequence: "2" });
      return undefined;
    };
    const current = await openHistory();
    await within(current).findByText(OTHER_OP);
    await act(async () =>
      late.resolve(jsonResponse({ items: [saved], next_cursor: null })),
    );
    expect(within(current).queryByText(OP)).toBeNull();
    expect(operationReads().map(({ path }) => path)).toEqual([BASE, BASE]);
    await inspect(current, OTHER_OP);
    await within(current).findByText("users.historySaved");
    expect(within(current).getByText(OTHER_USER)).toBeTruthy();
    expect(operationReads().map(({ path }) => path)).toEqual([
      BASE,
      BASE,
      `${BASE}/${OTHER_OP}`,
    ]);
    expect(screen.queryByLabelText("users.name")).toBeNull();
    const input = within(current).getByRole("textbox", {
      name: "users.operationId",
    });
    expect((input as HTMLInputElement).disabled).toBe(false);
    input.focus();
    expect(document.activeElement).toBe(input);
    pressEscape(input);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(entry));
    expect(mutations()).toHaveLength(0);
  });

  it("discards a late exact result when checking the session proves authentication was lost", async () => {
    const late = Promise.withResolvers<Response>();
    onRead = (path) =>
      path === BASE
        ? jsonResponse({ items: [reserved], next_cursor: null })
        : path === `${BASE}/${OP}`
          ? late.promise
          : undefined;
    await openList();
    const drawer = await openHistory();
    await inspect(drawer, OP);
    const exact = `${BASE}/${OP}`;
    await waitFor(() => expect(requestsAt(exact)).toHaveLength(1));
    const signal = requestsAt(exact)[0].signal;
    onRead = (path) =>
      path === "/auth/session"
        ? jsonResponse({ error: { code: "authentication_required" } }, 403)
        : undefined;
    fireEvent.click(namedButton("test.session"));
    await screen.findByRole("button", { name: "auth.signIn" });
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await act(async () => late.resolve(jsonResponse(saved)));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText(OP)).toBeNull();
    expect(screen.queryByText("users.historySaved")).toBeNull();
    expect(mutations()).toHaveLength(0);
  });

  it("does not move a late local history list into a newly selected remote scope", async () => {
    const late = Promise.withResolvers<Response>();
    onRead = (path) => (path === BASE ? late.promise : undefined);
    await openList();
    await openHistory();
    await waitFor(() => expect(operationReads()).toHaveLength(1));
    const signal = operationReads()[0].signal;
    fireEvent.click(namedButton("test.remote"));
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "users.localOperations" }),
      ).toBeNull(),
    );
    await act(async () =>
      late.resolve(jsonResponse({ items: [saved], next_cursor: null })),
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText(OP)).toBeNull();
    expect(operationReads()).toHaveLength(1);
    expect(mutations()).toHaveLength(0);
  });
});
