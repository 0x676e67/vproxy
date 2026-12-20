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
import { ConfigProvider } from "antd";
import { useEffect, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import CrossNodeSearch, { type UserLocation } from "./CrossNodeSearch";

vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: string) => key }),
}));

const targetId = (index: number) =>
  `T${String(index).padStart(2, "0")}${"A".repeat(19)}`;
const userId = (index: number) =>
  `U${String(index).padStart(2, "0")}${"A".repeat(19)}`;
const CURSOR_ONE = `us1_${"A".repeat(98)}`;
const CURSOR_TWO = `us1_${"B".repeat(97)}Q`;
const targets = Array.from({ length: 26 }, (_, index) =>
  targetFixture({
    node_id: targetId(index + 1),
    name: `Node ${index + 1}`,
    origin: `https://node-${index + 1}.example:9443`,
  }),
);
const groupCaption = (index: number | null) =>
  index === null ? "control.localScope" : `Node ${index} · ${targetId(index)}`;
const user = (index = 1, name = "Shared account", deleted = false) => ({
  id: userId(index),
  name,
  active: !deleted,
  deleted,
  protocols: ["http"],
  concurrent_limit: 8,
  revision: "9",
});
const page = (
  items: ReturnType<typeof user>[] = [],
  next_cursor: string | null = null,
  revision = "9",
) => jsonResponse({ revision, items, next_cursor });
const fullPage = (name: string, cursor: string, revision = "9", first = 1) =>
  page(
    Array.from({ length: 25 }, (_, index) => user(first + index, name)),
    cursor,
    revision,
  );
const firstDirectory = {
  items: targets.slice(0, 25),
  next_cursor: targetId(25),
  controller_available: true,
};

interface RequestRecord {
  target: string | null;
  query: URLSearchParams;
  signal: AbortSignal | null;
}
let searches: RequestRecord[];
let directoryReads: RequestRecord[];
let unexpected: string[];
let active: number;
let peak: number;
let onDirectory: (url: URL) => Promise<Response>;
const onSearch = vi.fn<() => Promise<Response>>();
const locate = vi.fn<(location: UserLocation) => void>();
const close = vi.fn<() => void>();

function Harness() {
  const { controller, state } = useManagement();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (state.phase === "authenticated") setOpen(true);
  }, [state.phase]);
  return (
    <>
      <output data-testid="session-phase">{state.phase}</output>
      <button onClick={() => void controller.check()}>test.session</button>
      {open && (
        <CrossNodeSearch
          onClose={() => {
            close();
            setOpen(false);
          }}
          onLocate={locate}
        />
      )}
    </>
  );
}
function mount() {
  return render(
    <ConfigProvider
      theme={{ token: { motion: false } }}
      wave={{ disabled: true }}
    >
      <ManagementProvider>
        <Harness />
      </ManagementProvider>
    </ConfigProvider>,
  );
}
function group(index: number | null) {
  const region = screen.getByLabelText(groupCaption(index), {
    selector: "section",
  });
  return {
    ...within(region),
    button: (label: string) => button(label, region),
  };
}
function button(name: string, root: HTMLElement = document.body) {
  return within(root).getByText(name).closest("button")!;
}
function formElement() {
  return screen.getByLabelText("users.crossSearchForm", { selector: "form" });
}
async function openGroup(index: number | null) {
  const caption = groupCaption(index);
  const label = screen.getByText(caption, { selector: '[role="button"] span' });
  const item = label.closest<HTMLElement>(".ant-collapse-item")!;
  const header = within(item).getByRole("button", {
    name: (name) => name.includes(caption),
    expanded: false,
  });
  await act(async () => fireEvent.click(header));
  expect(header.getAttribute("aria-expanded")).toBe("true");
  return waitFor(() => group(index));
}
async function ready() {
  const submit = button("users.searchSubmit", formElement());
  await waitFor(() => expect(submit.disabled).toBe(false));
}
async function selectTarget(index: number) {
  const checkbox = await screen.findByLabelText<HTMLInputElement>(
    groupCaption(index),
  );
  await waitFor(() => expect(checkbox.disabled).toBe(false));
  fireEvent.click(checkbox);
  expect(checkbox.checked).toBe(true);
}
async function search(query = "Shared account") {
  const form = formElement();
  fireEvent.change(within(form).getByLabelText("users.searchQuery"), {
    target: { value: query },
  });
  await act(async () => fireEvent.submit(form));
}

beforeEach(() => {
  searches = [];
  directoryReads = [];
  unexpected = [];
  active = 0;
  peak = 0;
  locate.mockClear();
  close.mockClear();
  onDirectory = async (url) =>
    jsonResponse(
      url.searchParams.has("after")
        ? {
            items: targets.slice(25),
            next_cursor: null,
            controller_available: true,
          }
        : firstDirectory,
    );
  onSearch.mockReset().mockImplementation(async () => page());
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "https://localhost");
      const path = url.pathname.replace(/^\/api\/v1/, "");
      const method = init?.method ?? "GET";
      if (path === "/auth/session" && method === "GET")
        return jsonResponse(sessionFixture());
      const target = /^\/targets\/([^/]+)\/proxy\/users\/search$/.exec(
        path,
      )?.[1];
      if (
        method !== "GET" ||
        !(path === "/targets" || path === "/proxy/users/search" || target)
      ) {
        unexpected.push(`${method} ${path}`);
        throw new Error("Unexpected cross-node fixture request");
      }
      const records = path === "/targets" ? directoryReads : searches;
      records.push({
        target: target ?? null,
        query: url.searchParams,
        signal: init?.signal ?? null,
      });
      active++;
      peak = Math.max(peak, active);
      try {
        return await (path === "/targets" ? onDirectory(url) : onSearch());
      } finally {
        active--;
      }
    },
  );
});
afterEach(() => {
  expect(peak).toBe(1);
  expect(unexpected).toEqual([]);
});

describe("cross-node user search", () => {
  it.each(["selection", "includeDeleted"] as const)(
    "requires another explicit submit after %s changes during Form validation",
    async (change) => {
      mount();
      await selectTarget(1);
      const form = formElement();
      fireEvent.change(within(form).getByLabelText("users.searchQuery"), {
        target: { value: "Shared account" },
      });
      await act(async () => {
        fireEvent.submit(form);
        fireEvent.click(
          screen.getByLabelText(
            change === "selection" ? groupCaption(2) : "users.includeDeleted",
          ),
        );
      });
      await ready();
      expect(searches).toHaveLength(0);

      await act(async () => fireEvent.submit(form));
      await ready();
      expect(searches.map(({ target }) => target)).toEqual(
        change === "selection" ? [targetId(1), targetId(2)] : [targetId(1)],
      );
      for (const request of searches)
        expect(request.query.get("include_deleted")).toBe(
          change === "includeDeleted" ? "true" : "false",
        );
    },
  );

  it("keeps loading the directory while editing and stops at a repeated cursor", async () => {
    const first = Promise.withResolvers<Response>();
    onDirectory = vi
      .fn()
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(
        jsonResponse({
          items: targets.slice(24, 25),
          next_cursor: null,
          controller_available: true,
        }),
      );
    mount();
    await waitFor(() => expect(directoryReads).toHaveLength(1));
    fireEvent.click(screen.getByLabelText("control.localScope"));
    expect(directoryReads[0].signal?.aborted).toBe(false);
    await act(async () => first.resolve(jsonResponse(firstDirectory)));
    await selectTarget(1);
    fireEvent.click(button("users.crossDirectoryNext"));
    const directory = screen.getByLabelText("users.crossDirectory", {
      selector: "section",
    });
    await within(directory).findByText("api.format");
    expect(directoryReads).toHaveLength(2);
    expect(directoryReads[1].query.get("after")).toBe(targetId(25));
    expect(within(directory).queryByLabelText(groupCaption(25))).toBeNull();
    expect(button("users.crossDirectoryNext", directory).disabled).toBe(true);
    expect(button("users.crossDirectoryRefresh", directory).disabled).toBe(
      false,
    );
    expect(searches).toHaveLength(0);
  });

  it("keeps selections through the 26th node and locates same-name users by node and ID", async () => {
    const name = "\uFEFFShared account";
    onSearch.mockImplementation(async () => page([user(1, name, true)]));
    mount();
    await selectTarget(1);
    expect(directoryReads).toHaveLength(1);
    expect(searches).toHaveLength(0);
    expect(screen.queryByLabelText(groupCaption(26))).toBeNull();
    fireEvent.click(button("users.crossDirectoryNext"));
    await selectTarget(26);
    fireEvent.click(screen.getByLabelText("control.localScope"));
    fireEvent.click(screen.getByLabelText("users.includeDeleted"));
    await search(name);
    await waitFor(() => expect(searches).toHaveLength(3));
    await ready();
    expect(directoryReads).toHaveLength(2);
    expect(directoryReads[1].query.get("after")).toBe(targetId(25));
    expect(searches.map(({ target }) => target)).toEqual([
      targetId(1),
      targetId(26),
      null,
    ]);
    for (const request of searches) {
      expect(Object.fromEntries(request.query)).toEqual({
        mode: "name",
        q: name,
        limit: "25",
        include_deleted: "true",
      });
    }
    for (const index of [null, 1, 26]) {
      const result = await openGroup(index);
      expect(result.getByText("Shared account")).toBeTruthy();
      fireEvent.click(result.button("users.crossLocate"));
      expect(locate).toHaveBeenLastCalledWith({
        targetId: index === null ? null : targetId(index),
        userId: userId(1),
        includeDeleted: true,
      });
    }
    expect(locate).toHaveBeenCalledTimes(3);
  });

  it("serializes deferred group reads and advances each opaque cursor independently", async () => {
    const first = Promise.withResolvers<Response>();
    const next = Promise.withResolvers<Response>();
    onSearch
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(fullPage("Second first page", CURSOR_TWO, "21"))
      .mockReturnValueOnce(next.promise)
      .mockResolvedValueOnce(page([user(50, "Second page two")], null, "21"));
    mount();
    await selectTarget(1);
    await selectTarget(2);
    await search();
    await waitFor(() => expect(searches).toHaveLength(1));
    expect(searches[0].target).toBe(targetId(1));
    expect(active).toBe(1);
    await act(async () =>
      first.resolve(fullPage("First first page", CURSOR_ONE)),
    );
    await waitFor(() => expect(searches).toHaveLength(2));
    await ready();
    const firstGroup = await openGroup(1);
    const secondGroup = await openGroup(2);
    fireEvent.click(firstGroup.button("users.crossNext"));
    await waitFor(() => expect(searches).toHaveLength(3));
    expect(secondGroup.button("users.crossNext").disabled).toBe(true);
    expect(button("users.crossDirectoryNext").disabled).toBe(true);
    await act(async () => next.resolve(page([user(49, "First page two")])));
    await ready();
    expect(firstGroup.getByText("First page two")).toBeTruthy();
    expect(secondGroup.getAllByText("Second first page")).toHaveLength(25);
    fireEvent.click(secondGroup.button("users.crossNext"));
    await waitFor(() => expect(searches).toHaveLength(4));
    await ready();
    expect(secondGroup.getByText("Second page two")).toBeTruthy();
    expect(firstGroup.getByText("First page two")).toBeTruthy();
    expect(
      searches.map(({ target, query }) => [target, query.get("after")]),
    ).toEqual([
      [targetId(1), null],
      [targetId(2), null],
      [targetId(1), CURSOR_ONE],
      [targetId(2), CURSOR_TWO],
    ]);
  });

  it.each([
    "next revision",
    "previous first revision",
    "cursor cycle",
  ] as const)(
    "rejects a group's %s while preserving another node and requiring an explicit restart",
    async (boundary) => {
      const cycle = boundary === "cursor cycle";
      const previous = boundary === "previous first revision";
      onSearch
        .mockResolvedValueOnce(fullPage("First page", CURSOR_ONE))
        .mockResolvedValueOnce(page([user(80, "Other node")], null, "21"));
      if (previous)
        onSearch.mockResolvedValueOnce(page([user(50, "Stable second page")]));
      if (cycle)
        onSearch.mockResolvedValueOnce(
          fullPage("Stable second page", CURSOR_TWO, "9", 26),
        );
      // The cycle returns the first cursor while the request carries the second.
      const invalid = cycle
        ? fullPage("Unaccepted page", CURSOR_ONE, "9", 51)
        : previous
          ? fullPage("Unaccepted page", CURSOR_ONE, "10")
          : page([user(50, "Unaccepted page")], null, "10");
      onSearch
        .mockResolvedValueOnce(invalid)
        .mockResolvedValueOnce(page([user(90, "Fresh user")], null, "10"));
      mount();
      await selectTarget(1);
      await selectTarget(2);
      await search();
      await waitFor(() => expect(searches).toHaveLength(2));
      await ready();
      const first = await openGroup(1);
      const second = await openGroup(2);
      fireEvent.click(first.button("users.crossNext"));
      await ready();
      if (previous || cycle) {
        expect(first.getAllByText("Stable second page")).toHaveLength(
          cycle ? 25 : 1,
        );
        fireEvent.click(
          first.button(previous ? "users.crossPrevious" : "users.crossNext"),
        );
        await ready();
      }
      const error = cycle ? "api.format" : "users.searchChanged";
      expect(first.getByText(error)).toBeTruthy();
      expect(first.queryAllByText("Unaccepted page")).toHaveLength(0);
      expect(first.button("users.crossNext").disabled).toBe(true);
      expect(first.button("users.crossPrevious").disabled).toBe(true);
      expect(second.getByText("Other node")).toBeTruthy();
      const expected = [
        [targetId(1), null],
        [targetId(2), null],
        [targetId(1), CURSOR_ONE],
      ];
      if (previous || cycle)
        expected.push([targetId(1), previous ? null : CURSOR_TWO]);
      const reads = () =>
        searches.map(({ target, query }) => [target, query.get("after")]);
      expect(reads()).toEqual(expected);
      fireEvent.click(first.button("users.crossReadAgain"));
      await first.findByText("Fresh user");
      await ready();
      expect(reads()).toEqual([...expected, [targetId(1), null]]);
      expect(first.queryByText("users.searchChanged")).toBeNull();
      expect(first.queryByText("api.format")).toBeNull();
      fireEvent.click(second.button("users.crossLocate"));
      expect(locate).toHaveBeenLastCalledWith({
        targetId: targetId(2),
        userId: userId(80),
        includeDeleted: false,
      });
    },
  );

  it("keeps unsupported, busy, changed and malformed pages distinct from empty results without retrying", async () => {
    const failures = [
      [
        jsonResponse({ error: { code: "node_protocol_unsupported" } }, 502),
        "resources.upgradeTarget",
      ],
      [jsonResponse({ error: { code: "policy_busy" } }, 503), "users.busy"],
      [
        jsonResponse({ error: { code: "user_search_changed" } }, 409),
        "users.searchChanged",
      ],
      [page([], "not-a-search-cursor"), "api.format"],
    ] as const;
    for (const [response] of failures) onSearch.mockResolvedValueOnce(response);
    mount();
    for (const index of [1, 2, 3, 4]) await selectTarget(index);
    await search();
    await waitFor(() => expect(searches).toHaveLength(4));
    await ready();
    for (const [index, [, error]] of failures.entries()) {
      const failed = await openGroup(index + 1);
      expect(failed.getByText(error)).toBeTruthy();
      expect(failed.queryByText("users.crossEmpty")).toBeNull();
      expect(failed.button("users.crossNext").disabled).toBe(true);
    }
    expect(searches.map(({ target }) => target)).toEqual(
      [1, 2, 3, 4].map(targetId),
    );
    fireEvent.click(group(2).button("users.crossReadAgain"));
    await waitFor(() => expect(searches).toHaveLength(5));
    await ready();
    expect(group(2).getByText("users.crossEmpty")).toBeTruthy();
    expect(searches[4].target).toBe(targetId(2));
    expect(searches[4].query.has("after")).toBe(false);
    expect(group(1).getByText("resources.upgradeTarget")).toBeTruthy();
  });

  it("invalidates changed conditions and explicit cancellation before an abort-ignoring result can start another node", async () => {
    const changed = Promise.withResolvers<Response>();
    const cancelled = Promise.withResolvers<Response>();
    onSearch
      .mockReturnValueOnce(changed.promise)
      .mockReturnValueOnce(cancelled.promise);
    mount();
    await selectTarget(1);
    await selectTarget(2);
    await search("old query");
    await waitFor(() => expect(searches).toHaveLength(1));
    expect(searches[0].query.get("q")).toBe("old query");
    fireEvent.change(screen.getByLabelText("users.searchQuery"), {
      target: { value: "replacement query" },
    });
    expect(searches[0].signal?.aborted).toBe(true);
    expect(button("users.searchSubmit").disabled).toBe(true);
    await act(async () => changed.resolve(page([user(1, "Late old query")])));
    await ready();
    expect(screen.queryByText("Late old query")).toBeNull();
    expect(searches).toHaveLength(1);
    await search("replacement query");
    await waitFor(() => expect(searches).toHaveLength(2));
    expect(searches[1].query.get("q")).toBe("replacement query");
    fireEvent.click(button("users.crossCancel"));
    expect(searches[1].signal?.aborted).toBe(true);
    await act(async () =>
      cancelled.resolve(page([user(2, "Late cancelled query")])),
    );
    await ready();
    expect(screen.queryByText("Late cancelled query")).toBeNull();
    expect(searches).toHaveLength(2);
    expect(locate).not.toHaveBeenCalled();
  });

  it.each(["session", "close", "unmount"] as const)(
    "ignores a late group and stops the remaining nodes after %s",
    async (boundary) => {
      const late = Promise.withResolvers<Response>();
      onSearch.mockReturnValueOnce(late.promise);
      const view = mount();
      await selectTarget(1);
      await selectTarget(2);
      await search();
      await waitFor(() => expect(searches).toHaveLength(1));
      if (boundary === "session") {
        fireEvent.click(button("test.session"));
        await waitFor(() =>
          expect(screen.getByTestId("session-phase").textContent).toBe(
            "authenticated",
          ),
        );
      } else if (boundary === "close") {
        fireEvent.click(button("users.crossClose"));
        expect(close).toHaveBeenCalledTimes(1);
      } else view.unmount();
      expect(searches[0].signal?.aborted).toBe(true);
      await act(async () =>
        late.resolve(page([user(1, "Late replaced session")])),
      );
      expect(screen.queryByText("Late replaced session")).toBeNull();
      expect(searches).toHaveLength(1);
      expect(locate).not.toHaveBeenCalled();
    },
  );
});
