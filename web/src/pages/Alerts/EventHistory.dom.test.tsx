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
  eventFixture,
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
  csrf: string | null;
  signal: AbortSignal | null;
}[];
let reply: (path: string, method: string) => Promise<Response>;
let check: () => Promise<void>;
let visibility: DocumentVisibilityState;
beforeEach(() => {
  requests = [];
  visibility = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(
    () => visibility,
  );
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).replace(/^\/api\/v1/, ""),
        method = init?.method ?? "GET";
      requests.push({
        path,
        method,
        body: init?.body ? JSON.parse(String(init.body)) : null,
        csrf: new Headers(init?.headers).get("X-CSRF-Token"),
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
async function openInbox(count: string) {
  fireEvent.click(
    await screen.findByRole("button", {
      name: messages["alertEvents.badge"].replace("{count}", count),
    }),
  );
  return within(
    await screen.findByRole("dialog", { name: messages["inbox.title"] }),
  );
}
async function acknowledgeEpisode() {
  await screen.findByText(messages["alerts.code.policy_not_applied"]);
  click("alertEvents.openEpisode");
  await screen.findByText(messages["alertEvents.episodeHint"]);
  click("alertEvents.ack");
  const modal = await screen.findByRole("dialog", {
    name: messages["alertEvents.confirm"],
  });
  expect(posts()).toHaveLength(0);
  fireEvent.click(
    within(modal).getByRole("button", { name: messages["alertEvents.ack"] }),
  );
}
describe("durable event history and original acknowledgement outcomes", () => {
  it("keeps history local across origin changes and separates missing events from an empty history", async () => {
    const late = Promise.withResolvers<Response>();
    const foreign = {
      ...eventFixture(),
      origin_node_id: EVENT_OTHER,
      kind: "node_tls",
      code: "node_tls_identity_expired",
    };
    reply = async (path) =>
      path.includes(`origin_node_id=${EVENT_OTHER}`)
        ? jsonResponse({ ...eventPageFixture(), items: [foreign] })
        : late.promise;
    mount();
    const original = await waitFor(() => {
      const list = requests.find(({ path }) =>
        path.startsWith("/alert-events"),
      );
      expect(list).toBeDefined();
      return list!;
    });
    fireEvent.click(screen.getByRole("button", { name: "test.origin" }));
    await screen.findByText(messages["alerts.foreignObservation"]);
    expect(original.signal?.aborted).toBe(true);
    await act(async () => late.resolve(jsonResponse(eventPageFixture())));
    expect(
      screen.queryByText(messages["alerts.code.policy_not_applied"]),
    ).toBeNull();
    expect(
      screen.getByText(messages["alerts.code.node_tls_identity_expired"]),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: messages["alerts.sourceNode"] })
        .getAttribute("href"),
    ).toBe(`/alerts?target=${EVENT_OTHER}`);

    reply = async () =>
      jsonResponse({ error: { code: "alert_history_not_queryable" } }, 404);
    fireEvent.change(screen.getByLabelText(messages["alertEvents.eventId"]), {
      target: { value: "1" },
    });
    click("alertEvents.lookup");
    await screen.findByText(messages["alertEvents.missing"]);
    expect(screen.queryByText(messages["alertEvents.empty"])).toBeNull();
    reply = async () => jsonResponse({ ...eventPageFixture(), items: [] });
    await act(async () => check());
    await screen.findByText(messages["alertEvents.empty"]);
    expect(screen.queryByText(messages["alertEvents.missing"])).toBeNull();
    expect(posts()).toHaveLength(0);
    expect(requests.some(({ path }) => path.startsWith("/targets/"))).toBe(
      false,
    );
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
    expect(
      requests
        .filter(
          ({ path, method }) =>
            method === "GET" && path.startsWith("/alert-episodes/"),
        )
        .map(({ path }) => path),
    ).toEqual(["/alert-episodes/1", "/alert-episodes/1"]);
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
  it("requires a current, typed 404 for the original episode before ending a missing review", async () => {
    const late = Promise.withResolvers<Response>();
    const missing = () =>
      jsonResponse({ error: { code: "alert_history_not_queryable" } }, 404);
    let episode = Promise.resolve(jsonResponse(episodeFixture()));
    reply = async (path, method) => {
      if (method === "POST")
        throw new TypeError("synthetic first response lost");
      if (path === "/alert-episodes/1") return episode;
      const page = eventPageFixture();
      if (path.includes("origin_node_id")) page.items = [];
      return jsonResponse(page);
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
      episode = Promise.resolve(response);
      readOriginal();
      await screen.findByText(messages[error]);
      expect(
        screen.queryByText(messages["alertEvents.missingReview"]),
      ).toBeNull();
      expect(
        screen.getByRole("button", { name: messages["alertEvents.finish"] }),
      ).toHaveProperty("disabled", true);
    }
    episode = late.promise;
    readOriginal();
    const original = await waitFor(() => {
      const reads = requests.filter((row) => row.path === "/alert-episodes/1");
      expect(reads).toHaveLength(4);
      return reads.at(-1)!;
    });
    fireEvent.click(screen.getByRole("button", { name: "test.origin" }));
    await screen.findByText(messages["alertEvents.empty"]);
    expect(original.signal?.aborted).toBe(true);
    await act(async () => late.resolve(missing()));
    expect(
      screen.queryByText(messages["alertEvents.missingReview"]),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: messages["alertEvents.finish"] }),
    ).toBeNull();
    expect(screen.getByText(messages["alertEvents.unknown"])).toBeTruthy();

    episode = Promise.resolve(missing());
    click("alertEvents.readOriginal");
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
    expect(posts()[0].path).toBe("/alert-episodes/1/acknowledge");
    expect(posts()[0].csrf).toBe(sessionFixture().csrf_token);
    expect(posts()[0].body).toEqual({
      expected_node_id: EVENT_NODE,
      expected_transition_sequence: "1",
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
    // Episode 1 changed at sequence 34 before the inbox opened.
    const first = Array.from({ length: 32 }, (_, index) => String(33 - index));
    const last = { ...episodeFixture(), latest_transition_sequence: "34" };
    const arrived = {
      ...episodeFixture(),
      id: "35",
      latest_transition_sequence: "35",
    };
    const page = {
      node_id: EVENT_NODE,
      items: first.map((id) => ({
        ...episodeFixture(),
        id,
        latest_transition_sequence: id,
      })),
      through_sequence: "34",
      next_cursor: "2",
    };
    reply = async (path, method) => {
      if (path === "/alert-summary")
        return jsonResponse({
          ...summaryFixture(),
          retained_episode_count: 33,
          unacknowledged_count: 33,
        });
      if (method === "POST" && path === "/alert-episodes/acknowledge") {
        const batch = posts().length === 1 ? page.items : [last];
        return jsonResponse({
          node_id: EVENT_NODE,
          items: batch.map(({ id, latest_transition_sequence }) => ({
            ...episodeFixture(true),
            id,
            latest_transition_sequence,
            acknowledged_transition_sequence: latest_transition_sequence,
            acknowledgement_event_sequence: String(Number(id) + 100),
          })),
        });
      }
      if (path === "/alert-episodes?before=2&through=34")
        return jsonResponse({ ...page, items: [last], next_cursor: null });
      if (path === "/alert-episodes?through=34") return jsonResponse(page);
      if (path === "/alert-episodes")
        return jsonResponse(
          posts().length
            ? {
                ...page,
                items: [arrived],
                through_sequence: "35",
                next_cursor: null,
              }
            : page,
        );
      throw new Error("Unexpected fixture request");
    };
    mount(true);
    const inbox = await openInbox("33");
    await inbox.findAllByRole("button", { name: messages["alertEvents.ack"] });
    expect(posts()).toHaveLength(0);
    click("inbox.markAll");
    await inbox.findByText(messages["inbox.progress"].replace("{count}", "33"));
    const details = await inbox.findByRole("link", {
      name: messages["inbox.details"],
    });
    expect(details.getAttribute("href")).toBe("/alerts?view=history&event=35");
    expect(inbox.getByText(messages["alerts.status.active"])).toBeTruthy();
    expect(posts().map(({ body }) => body)).toEqual([
      {
        expected_node_id: EVENT_NODE,
        items: first.map((id) => ({
          episode_id: id,
          expected_transition_sequence: id,
        })),
      },
      {
        expected_node_id: EVENT_NODE,
        items: [{ episode_id: "1", expected_transition_sequence: "34" }],
      },
    ]);
    expect(
      requests.some(({ path }) => path === "/alert-episodes?through=34"),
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
    const inbox = await openInbox("1");
    await inbox.findByRole("button", { name: messages["alertEvents.ack"] });
    click("inbox.markAll");
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0].path).toBe("/alert-episodes/acknowledge");
    fireEvent.click(inbox.getByRole("button", { name: "Close" }));
    await act(async () =>
      finish(
        jsonResponse({ node_id: EVENT_NODE, items: [episodeFixture(true)] }),
      ),
    );
    const reopened = await openInbox("1");
    await reopened.findByText(messages["alertEvents.unknown"]);
    expect(
      reopened.getByRole("button", { name: messages["inbox.markAll"] }),
    ).toHaveProperty("disabled", true);
    expect(posts()).toHaveLength(1);
    expect(posts()[0].signal?.aborted).toBe(true);
  });
});
