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
import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  eventPageFixture,
  episodeFixture,
  summaryFixture,
  EVENT_NODE,
  EVENT_OTHER,
} from "../../api/alertEvents.fixtures";
import {
  nodeFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import AlertInbox, { ALERT_SUMMARY_POLL_MS } from "../../components/AlertInbox";
import messages from "../../locales/en-US";
import EventHistory from "./EventHistory";

vi.mock("@umijs/max", () => import("../../test/umi"));

let requests: {
  path: string;
  method: string;
  body: unknown;
  signal: AbortSignal | null;
}[];
let reply: (path: string, method: string) => Promise<Response>;
let check: () => Promise<void>;
let visibility: DocumentVisibilityState;
beforeEach(() => {
  requests = [];
  visibility = "visible";
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    get: () => visibility,
  });
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).replace(/^\/api\/v1/, ""),
        method = init?.method ?? "GET";
      requests.push({
        path,
        method,
        body: init?.body ? JSON.parse(String(init.body)) : null,
        signal: init?.signal ?? null,
      });
      if (path === "/auth/session") return jsonResponse(sessionFixture());
      if (path === "/node")
        return jsonResponse(nodeFixture(EVENT_NODE, { name: "Local" }));
      return reply(path, method);
    },
  );
});
function Host({ badge = false }: { badge?: boolean | "with-history" }) {
  const { controller } = useManagement(),
    [origin, setOrigin] = useState<string | null>(null);
  check = () => controller.check();
  return (
    <ManagementGate>
      <button onClick={() => setOrigin(EVENT_OTHER)}>test.origin</button>
      {badge && <AlertInbox />}
      {badge !== true && <EventHistory origin={origin} initialEvent={null} />}
    </ManagementGate>
  );
}
function mount(badge: boolean | "with-history" = false) {
  return render(
    <MemoryRouter>
      <ConfigProvider
        theme={{ token: { motion: false } }}
        wave={{ disabled: true }}
      >
        <ManagementProvider>
          <Host badge={badge} />
        </ManagementProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}
const posts = () => requests.filter((row) => row.method === "POST");
const click = (key: keyof typeof messages) =>
  fireEvent.click(screen.getByRole("button", { name: messages[key] }));
async function acknowledgeEpisode() {
  await screen.findByText(messages["alerts.code.policy_not_applied"]);
  click("alertEvents.openEpisode");
  await screen.findByText(messages["alertEvents.episodeHint"]);
  click("alertEvents.ack");
  const modal = await screen.findByRole("dialog", {
    name: messages["alertEvents.confirm"],
  });
  fireEvent.click(
    within(modal).getByRole("button", { name: messages["alertEvents.ack"] }),
  );
}
describe("durable event history and original acknowledgement outcomes", () => {
  it("reads preserved remote observations from local history and offers only an explicit source-node view", async () => {
    reply = async () =>
      jsonResponse({
        ...eventPageFixture(),
        items: [
          {
            ...eventPageFixture().items[0],
            origin_node_id: EVENT_OTHER,
            kind: "node_tls",
            code: "node_tls_identity_expired",
          },
        ],
      });
    mount();
    await screen.findByText(messages["alerts.code.node_tls_identity_expired"]);
    expect(
      screen.getByText(messages["alerts.foreignObservation"]),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: messages["alerts.sourceNode"] })
        .getAttribute("href"),
    ).toBe(`/alerts?target=${EVENT_OTHER}`);
    expect(posts()).toHaveLength(0);
    expect(requests.some((row) => row.path.startsWith("/targets/"))).toBe(
      false,
    );
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
  });
  it("restores an unknown POST after remount, reads only the original episode and ends review explicitly without replay", async () => {
    let acknowledged = false;
    reply = async (path, method) => {
      if (method === "POST")
        throw new TypeError("synthetic first response lost");
      if (path === "/alert-episodes/1")
        return jsonResponse(
          acknowledged
            ? { ...episodeFixture(true), acknowledged_by: EVENT_OTHER }
            : episodeFixture(),
        );
      return jsonResponse(eventPageFixture());
    };
    const first = mount();
    await acknowledgeEpisode();
    await screen.findAllByText(messages["alertEvents.unknown"]);
    expect(posts()).toHaveLength(1);
    first.unmount();
    acknowledged = true;
    mount();
    await screen.findAllByText(messages["alertEvents.unknown"]);
    click("alertEvents.readOriginal");
    await screen.findByText(messages["alertEvents.covered"]);
    expect(posts()).toHaveLength(1);
    expect(
      requests
        .filter(
          (row) =>
            row.path.startsWith("/alert-episodes/") && row.method === "GET",
        )
        .every((row) => row.path === "/alert-episodes/1"),
    ).toBe(true);
    expect(screen.getByText(EVENT_OTHER)).toBeTruthy();
    click("alertEvents.finish");
    const modal = await screen.findByRole("dialog", {
      name: messages["alertEvents.finish"],
    });
    fireEvent.click(
      within(modal).getByRole("button", {
        name: messages["alertEvents.finish"],
      }),
    );
    await waitFor(() =>
      expect(screen.queryByText(messages["alertEvents.covered"])).toBeNull(),
    );
    expect(posts()).toHaveLength(1);
  });
  it("allows explicit local review completion only after the original exact episode has a typed 404, not a busy or generic missing response", async () => {
    let episode = jsonResponse(episodeFixture());
    reply = async (path, method) => {
      if (method === "POST")
        throw new TypeError("synthetic first response lost");
      if (path === "/alert-episodes/1") return episode;
      return jsonResponse(eventPageFixture());
    };
    mount();
    await acknowledgeEpisode();
    await screen.findAllByText(messages["alertEvents.unknown"]);
    const readOriginal = () =>
      fireEvent.click(
        screen.getAllByRole("button", {
          name: messages["alertEvents.readOriginal"],
        })[0],
      );
    for (const [response, error] of [
      [jsonResponse({ error: { code: "policy_busy" } }, 503), "users.busy"],
      [
        jsonResponse({ error: { code: "resource_not_found" } }, 404),
        "users.notFound",
      ],
    ] as const) {
      episode = response;
      readOriginal();
      await screen.findByText(messages[error]);
      expect(
        screen.queryByText(messages["alertEvents.missingReview"]),
      ).toBeNull();
      expect(
        screen.getByRole("button", { name: messages["alertEvents.finish"] }),
      ).toHaveProperty("disabled", true);
    }
    episode = jsonResponse(
      { error: { code: "alert_history_not_queryable" } },
      404,
    );
    readOriginal();
    await screen.findByText(messages["alertEvents.missingReview"]);
    expect(posts()).toHaveLength(1);
    click("alertEvents.finish");
    const modal = await screen.findByRole("dialog", {
      name: messages["alertEvents.finish"],
    });
    expect(
      within(modal).getByText(messages["alertEvents.missingReview"]),
    ).toBeTruthy();
    fireEvent.click(
      within(modal).getByRole("button", {
        name: messages["alertEvents.finish"],
      }),
    );
    await waitFor(() =>
      expect(screen.queryByText(messages["alertEvents.unknown"])).toBeNull(),
    );
    expect(posts()).toHaveLength(1);
  });
  it("does not allow a late exact-episode 404 from a previous origin view to clear an unknown acknowledgement", async () => {
    const { promise: late, resolve } = Promise.withResolvers<Response>();
    let delayed = false;
    reply = async (path, method) => {
      if (method === "POST")
        throw new TypeError("synthetic first response lost");
      if (path === "/alert-episodes/1")
        return delayed ? late : jsonResponse(episodeFixture());
      return jsonResponse({
        ...eventPageFixture(),
        items: path.includes("origin_node_id") ? [] : eventPageFixture().items,
      });
    };
    mount();
    await acknowledgeEpisode();
    await screen.findAllByText(messages["alertEvents.unknown"]);
    delayed = true;
    fireEvent.click(
      screen.getAllByRole("button", {
        name: messages["alertEvents.readOriginal"],
      })[0],
    );
    const original = await waitFor(() => {
      const reads = requests.filter((row) => row.path === "/alert-episodes/1");
      expect(reads).toHaveLength(2);
      return reads[1];
    });
    fireEvent.click(screen.getByRole("button", { name: "test.origin" }));
    await screen.findByText(messages["alertEvents.empty"]);
    expect(original.signal?.aborted).toBe(true);
    await act(async () =>
      resolve(
        jsonResponse({ error: { code: "alert_history_not_queryable" } }, 404),
      ),
    );
    expect(
      screen.queryByText(messages["alertEvents.missingReview"]),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: messages["alertEvents.finish"] }),
    ).toBeNull();
    expect(screen.getByText(messages["alertEvents.unknown"])).toBeTruthy();
    expect(posts()).toHaveLength(1);
  });
  it("fences an origin/session change and never turns a missing record into an empty successful history", async () => {
    const { promise: late, resolve } = Promise.withResolvers<Response>();
    reply = (path) =>
      path.includes("origin_node_id")
        ? Promise.resolve(jsonResponse({ ...eventPageFixture(), items: [] }))
        : late;
    mount();
    await waitFor(() =>
      expect(requests.some((row) => row.path.startsWith("/alert-events"))).toBe(
        true,
      ),
    );
    const original = requests.find((row) =>
      row.path.startsWith("/alert-events"),
    )!;
    fireEvent.click(screen.getByRole("button", { name: "test.origin" }));
    await screen.findByText(messages["alertEvents.empty"]);
    expect(original.signal?.aborted).toBe(true);
    await act(async () => resolve(jsonResponse(eventPageFixture())));
    expect(
      screen.queryByText(messages["alerts.code.policy_not_applied"]),
    ).toBeNull();
    reply = async () =>
      jsonResponse({ error: { code: "alert_history_not_queryable" } }, 404);
    fireEvent.change(screen.getByLabelText(messages["alertEvents.eventId"]), {
      target: { value: "1" },
    });
    click("alertEvents.lookup");
    await screen.findByText(messages["alertEvents.missing"]);
    await act(async () => check());
    expect(posts()).toHaveLength(0);
  });
  it("clears the badge after an exact acknowledgement without removing the bell or claiming recovery", async () => {
    let acknowledged = false;
    reply = async (path, method) => {
      if (path === "/alert-episodes/1/acknowledge" && method === "POST") {
        acknowledged = true;
        return jsonResponse(episodeFixture(true));
      }
      if (path === "/alert-episodes/1")
        return jsonResponse(episodeFixture(acknowledged));
      if (path === "/alert-summary")
        return jsonResponse({
          ...summaryFixture(),
          unacknowledged_count: acknowledged ? 0 : 1,
        });
      return jsonResponse(eventPageFixture());
    };
    mount("with-history");
    await screen.findByRole("button", {
      name: messages["alertEvents.badge"].replace("{count}", "1"),
    });
    await acknowledgeEpisode();
    await screen.findByText(messages["alertEvents.acknowledged"]);
    const bell = await screen.findByRole("button", {
      name: messages["alertEvents.badge"].replace("{count}", "0"),
    });
    expect(bell.querySelector(".ant-badge-count")).toBeNull();
    expect(bell.querySelector("svg")).not.toBeNull();
    expect(posts()).toHaveLength(1);
    expect(posts()[0]).toMatchObject({
      path: "/alert-episodes/1/acknowledge",
      body: { expected_node_id: EVENT_NODE, expected_transition_sequence: "1" },
    });
    expect(screen.getByText(messages["alerts.status.active"])).toBeTruthy();
    expect(screen.queryByText(messages["alerts.status.recovered"])).toBeNull();
    expect(requests.some((row) => row.path.startsWith("/targets/"))).toBe(
      false,
    );
    expect(screen.getByText(messages["alertEvents.warning"])).toBeTruthy();
  });
  it("polls only the visible local summary at thirty seconds and reports failures as unknown", async () => {
    vi.useFakeTimers();
    let summaries = 0;
    reply = async () =>
      ++summaries === 1
        ? jsonResponse(summaryFixture())
        : jsonResponse({ error: { code: "policy_busy" } }, 503);
    mount(true);
    await act(async () => vi.advanceTimersByTimeAsync(0));
    const bell = screen.getByRole("button", {
      name: messages["alertEvents.badge"].replace("{count}", "1"),
    });
    expect(bell.getAttribute("aria-label")).toBe(
      messages["alertEvents.badge"].replace("{count}", "1"),
    );
    expect(bell.getAttribute("aria-haspopup")).toBe("dialog");
    expect(bell.getAttribute("aria-expanded")).toBe("false");
    await act(async () => {
      visibility = "hidden";
      document.dispatchEvent(new Event("visibilitychange"));
      await vi.advanceTimersByTimeAsync(ALERT_SUMMARY_POLL_MS);
    });
    expect(summaries).toBe(1);
    await act(async () => {
      visibility = "visible";
      document.dispatchEvent(new Event("visibilitychange"));
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(
      screen.getByRole("button", {
        name: messages["alertEvents.badgeUnknown"],
      }),
    ).toBeTruthy();
    expect(summaries).toBe(2);
    expect(posts()).toHaveLength(0);
  });
  it("opens unread records directly and marks the original multi-page set once without consuming new notifications", async () => {
    const marked = new Set<string>();
    let arrived = false;
    const row = (id: number, acknowledged = false) => ({
      ...episodeFixture(acknowledged),
      id: String(id),
      latest_transition_sequence: String(id),
      acknowledged_transition_sequence: acknowledged ? String(id) : null,
      acknowledgement_event_sequence: acknowledged ? String(id + 100) : null,
    });
    reply = async (path, method) => {
      if (path === "/alert-summary")
        return jsonResponse({
          ...summaryFixture(),
          retained_episode_count: 34,
          unacknowledged_count: 33 - marked.size + Number(arrived),
        });
      if (path === "/alert-episodes/acknowledge" && method === "POST") {
        const input = posts().at(-1)!.body as {
          expected_node_id: string;
          items: { episode_id: string }[];
        };
        input.items.forEach((item) => marked.add(item.episode_id));
        arrived = true;
        return jsonResponse({
          node_id: EVENT_NODE,
          items: input.items.map((item) => row(Number(item.episode_id), true)),
        });
      }
      if (path.startsWith("/alert-episodes")) {
        const query = new URL(path, "https://manager.example").searchParams;
        const through = query.get("through") ?? (arrived ? "34" : "33");
        const values = Array.from({ length: arrived ? 34 : 33 }, (_, i) =>
          row(i + 1),
        )
          .filter(
            (item) =>
              !marked.has(item.id) &&
              BigInt(item.id) <= BigInt(through) &&
              (!query.has("before") ||
                BigInt(item.id) < BigInt(query.get("before")!)),
          )
          .reverse();
        return jsonResponse({
          node_id: EVENT_NODE,
          items: values.slice(0, 32),
          through_sequence: through,
          next_cursor: values.length > 32 ? values[31].id : null,
        });
      }
      throw new Error("Unexpected fixture request");
    };
    mount(true);
    fireEvent.click(
      await screen.findByRole("button", {
        name: messages["alertEvents.badge"].replace("{count}", "33"),
      }),
    );
    const inbox = await screen.findByRole("dialog", {
      name: messages["inbox.title"],
    });
    await within(inbox).findAllByRole("button", {
      name: messages["alertEvents.ack"],
    });
    expect(posts()).toHaveLength(0);
    fireEvent.click(
      within(inbox).getByRole("button", { name: messages["inbox.markAll"] }),
    );
    await within(inbox).findByText(
      messages["inbox.progress"].replace("{count}", "33"),
    );
    await waitFor(() =>
      expect(
        within(inbox).getAllByRole("button", {
          name: messages["alertEvents.ack"],
        }),
      ).toHaveLength(1),
    );
    expect(
      posts().map((item) => (item.body as { items: unknown[] }).items.length),
    ).toEqual([32, 1]);
    expect(marked.has("34")).toBe(false);
    expect(
      within(inbox).getByText(messages["alerts.status.active"]),
    ).toBeTruthy();
    expect(
      requests.some(
        (request) => request.path === "/alert-episodes?before=2&through=33",
      ),
    ).toBe(true);
  });
  it("retains unknown batch results on close and never resubmits when the inbox is reopened", async () => {
    const { promise, resolve: finish } = Promise.withResolvers<Response>();
    reply = async (path, method) => {
      if (path === "/alert-summary") return jsonResponse(summaryFixture());
      if (path === "/alert-episodes/acknowledge" && method === "POST") {
        return promise;
      }
      return jsonResponse({
        node_id: EVENT_NODE,
        items: [episodeFixture()],
        next_cursor: null,
        through_sequence: "1",
      });
    };
    mount(true);
    const label = messages["alertEvents.badge"].replace("{count}", "1");
    fireEvent.click(await screen.findByRole("button", { name: label }));
    let inbox = await screen.findByRole("dialog", {
      name: messages["inbox.title"],
    });
    await within(inbox).findByRole("button", {
      name: messages["alertEvents.ack"],
    });
    fireEvent.click(
      within(inbox).getByRole("button", { name: messages["inbox.markAll"] }),
    );
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0].path).toBe("/alert-episodes/acknowledge");
    fireEvent.click(within(inbox).getByRole("button", { name: "Close" }));
    await act(async () =>
      finish(
        jsonResponse({ node_id: EVENT_NODE, items: [episodeFixture(true)] }),
      ),
    );
    fireEvent.click(await screen.findByRole("button", { name: label }));
    inbox = await screen.findByRole("dialog", {
      name: messages["inbox.title"],
    });
    await within(inbox).findByText(messages["alertEvents.unknown"]);
    expect(
      within(inbox)
        .getByRole("button", { name: messages["inbox.markAll"] })
        .hasAttribute("disabled"),
    ).toBe(true);
    expect(posts()).toHaveLength(1);
    expect(posts()[0].signal?.aborted).toBe(true);
  });
});
