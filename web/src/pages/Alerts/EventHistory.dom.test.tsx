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
import { MemoryRouter, useLocation } from "react-router-dom";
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
import { alertLocation } from "../../routing/scope";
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
  const { eventId } = alertLocation(useLocation().search);
  check = () => controller.check();
  return (
    <ManagementGate>
      <button onClick={() => setOrigin(EVENT_OTHER)}>test.origin</button>
      {badge && <AlertInbox />}
      {badge !== true && (
        <EventHistory key={eventId} origin={origin} initialEvent={eventId} />
      )}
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
async function loseAcknowledgement() {
  const episode = vi
    .fn<() => Promise<Response>>()
    .mockResolvedValueOnce(jsonResponse(episodeFixture()));
  reply = async (path, method) => {
    if (method === "POST") throw new TypeError("Lost response");
    if (path === "/alert-episodes/1") return episode();
    const page = eventPageFixture();
    if (path.includes("origin_node_id")) page.items = [];
    return jsonResponse(page);
  };
  const first = mount();
  await acknowledgeEpisode();
  await screen.findAllByText(messages["alertEvents.unknown"]);
  expect(posts()).toHaveLength(1);
  return { first, episode };
}
async function finishReview(hint: keyof typeof messages) {
  click("alertEvents.finish");
  const name = messages["alertEvents.finish"];
  const modal = await screen.findByRole("dialog", { name });
  expect(within(modal).getByText(messages[hint])).toBeTruthy();
  fireEvent.click(within(modal).getByRole("button", { name }));
  await waitFor(() =>
    expect(screen.queryByText(messages["alertEvents.unknown"])).toBeNull(),
  );
  expect(posts()).toHaveLength(1);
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
    await act(async () => check());
    await screen.findByText(messages["alertEvents.missing"]);
    reply = async () => jsonResponse({ ...eventPageFixture(), items: [] });
    click("alertEvents.back");
    await screen.findByText(messages["alertEvents.empty"]);
    expect(
      screen.getByLabelText(messages["alertEvents.eventId"]),
    ).toHaveProperty("value", "");
    expect(screen.queryByText(messages["alertEvents.missing"])).toBeNull();
    expect(posts()).toHaveLength(0);
    expect(requests.some(({ path }) => path.startsWith("/targets/"))).toBe(
      false,
    );
  });
  it("clears the lost reply warning after reviewing the original episode in place", async () => {
    const { episode } = await loseAcknowledgement();
    episode.mockResolvedValueOnce(jsonResponse(episodeFixture(true)));
    click("alertEvents.readOriginal");
    await screen.findByText(messages["alertEvents.covered"]);
    await finishReview("alertEvents.finishHint");
    expect(screen.getByText(messages["alertEvents.acknowledged"])).toBeTruthy();
    expect(screen.queryByText(messages["api.network"])).toBeNull();
  });
  it("restores an unknown POST after remount, reads only the original episode and ends review explicitly without replay", async () => {
    const { first, episode } = await loseAcknowledgement();
    first.unmount();
    episode.mockResolvedValueOnce(
      jsonResponse({ ...episodeFixture(true), acknowledged_by: EVENT_OTHER }),
    );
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
    await finishReview("alertEvents.finishHint");
    expect(screen.queryByText(messages["alertEvents.covered"])).toBeNull();
  });
  it("requires a current, typed 404 for the original episode before ending a missing review", async () => {
    const late = Promise.withResolvers<Response>();
    const missing = () =>
      jsonResponse({ error: { code: "alert_history_not_queryable" } }, 404);
    const { episode } = await loseAcknowledgement();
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
      episode.mockResolvedValueOnce(response);
      readOriginal();
      await screen.findByText(messages[error]);
      expect(
        screen.queryByText(messages["alertEvents.missingReview"]),
      ).toBeNull();
      expect(
        screen.getByRole("button", { name: messages["alertEvents.finish"] }),
      ).toHaveProperty("disabled", true);
    }
    episode.mockReturnValueOnce(late.promise);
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

    episode.mockResolvedValueOnce(missing());
    click("alertEvents.readOriginal");
    await screen.findByText(messages["alertEvents.missingReview"]);
    await finishReview("alertEvents.missingReview");
  });
  it("clears the badge after an exact acknowledgement without removing the bell or claiming recovery", async () => {
    reply = async (path, method) => {
      if (method === "POST") return jsonResponse(episodeFixture(true));
      if (path === "/alert-episodes/1") return jsonResponse(episodeFixture());
      if (path === "/alert-summary")
        return jsonResponse({
          ...summaryFixture(),
          unacknowledged_count: posts().length ? 0 : 1,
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
    const risk = {
      ...episodeFixture(),
      kind: "traffic_continuity",
      code: "traffic_history_gap",
      origin_node_id: EVENT_OTHER,
    };
    const last = {
      ...risk,
      latest_transition_sequence: "34",
      status: "unmonitored",
      end_reason: "monitor_restarted",
      ended_at_unix_ms: "1780000600000",
    };
    const arrived = { ...risk, id: "35", latest_transition_sequence: "35" };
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
          items: batch.map((row) => ({
            ...row,
            is_acknowledged: true,
            acknowledged_by: sessionFixture().administrator.id,
            acknowledged_at_unix_ms: "1780000601000",
            acknowledged_transition_sequence: row.latest_transition_sequence,
            acknowledgement_event_sequence: String(Number(row.id) + 100),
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
    fireEvent.click(
      await inbox.findByRole("button", { name: messages["inbox.older"] }),
    );
    await inbox.findByText(messages["alertEvents.end.monitor_restarted"]);
    expect(
      inbox.getByText(
        new Date(Number(last.ended_at_unix_ms)).toLocaleString("en-US"),
      ),
    ).toBeTruthy();
    expect(inbox.queryByText(messages["alerts.status.recovered"])).toBeNull();
    expect(posts()).toHaveLength(0);
    click("inbox.markAll");
    await inbox.findByText(messages["inbox.progress"].replace("{count}", "33"));
    const details = await inbox.findByRole("link", {
      name: messages["inbox.details"].replace("{id}", "35"),
    });
    expect(details.getAttribute("href")).toBe("/alerts?view=history&event=35");
    expect(inbox.getByText(messages["alerts.historyRisk"])).toBeTruthy();
    expect(
      inbox
        .getByRole("link", { name: messages["alerts.openTraffic"] })
        .getAttribute("href"),
    ).toBe(`/traffic?scope=node&target=${EVENT_OTHER}`);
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
