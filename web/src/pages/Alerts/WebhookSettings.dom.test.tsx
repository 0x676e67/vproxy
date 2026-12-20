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
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  nodeFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import type { WebhookChange, WebhookView } from "../../api/notifications";
import {
  WEBHOOK_NODE,
  WEBHOOK_OPERATION,
  deliveryFixture,
  webhookChangeFixture,
  webhookFixture,
} from "../../api/notifications.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import { JOURNAL_PREFIX } from "../../auth/review-journal";
import messages from "../../locales/en-US";
import WebhookSettings from "./WebhookSettings";

vi.mock("@umijs/max", () => import("../../test/umi"));

const change = webhookChangeFixture();
let server: WebhookView;
let posts: {
  path: string;
  input: unknown;
  csrf: string | null;
  credentials?: RequestCredentials;
}[];
let currentSession: ReturnType<typeof sessionFixture>;
const saved = (operation_id: string): WebhookView => ({
  ...webhookFixture(),
  revision: "1",
  operation_id,
  enabled: true,
  configured: true,
  has_bearer: true,
});
let saveResponse: (operation: string) => Promise<Response>;
let checkSession: () => Promise<void>;
beforeEach(() => {
  server = webhookFixture();
  posts = [];
  saveResponse = async (operation) => jsonResponse(saved(operation));
  currentSession = sessionFixture();
  vi.stubGlobal("fetch", async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = String(url).replace(/^\/api\/v1/, ""),
      method = init?.method ?? "GET";
    if (path === "/auth/session") return jsonResponse(currentSession);
    if (path === "/node")
      return jsonResponse(nodeFixture(WEBHOOK_NODE, { name: "Fixture" }));
    if (method === "GET" && path === "/notifications/webhook")
      return jsonResponse(server);
    if (
      method === "POST" &&
      (path === "/notifications/webhook" ||
        path === "/notifications/webhook/retry")
    ) {
      const input = JSON.parse(String(init?.body));
      posts.push({
        path,
        input,
        csrf: new Headers(init?.headers).get("X-CSRF-Token"),
        credentials: init?.credentials,
      });
      return saveResponse(input.operation_id);
    }
    throw new Error("Unexpected test resource");
  });
});
function mount() {
  return render(
    <ConfigProvider
      theme={{ token: { motion: false } }}
      wave={{ disabled: true }}
    >
      <ManagementProvider>
        <Probe />
        <WebhookSettings />
      </ManagementProvider>
    </ConfigProvider>,
  );
}
function Probe() {
  const { controller } = useManagement();
  checkSession = () => controller.check();
  return null;
}
const button = (key: keyof typeof messages) =>
  screen.getByText(messages[key], { selector: "button *" }).closest("button")!;
const enabled = () =>
  screen
    .getByLabelText(messages["notifications.enable"])
    .getAttribute("aria-checked");
const notes = () =>
  Object.keys(localStorage).filter((key) =>
    key.startsWith(JOURNAL_PREFIX + "notifications."),
  );
async function ready() {
  await waitFor(() =>
    expect(button("notifications.save")).toHaveProperty("disabled", false),
  );
}
async function confirm(title: keyof typeof messages) {
  const before = posts.length;
  fireEvent.click(button(title));
  const modal = await screen.findByLabelText(messages[title], {
    selector: '[role="dialog"]',
  });
  expect(posts).toHaveLength(before);
  fireEvent.click(
    within(modal).getByRole("button", {
      name: messages["notifications.confirm"],
    }),
  );
}
function fill(url = change.url) {
  fireEvent.click(screen.getByLabelText(messages["notifications.enable"]));
  fireEvent.change(screen.getByLabelText(messages["notifications.url"]), {
    target: { value: url },
  });
  fireEvent.change(screen.getByLabelText(messages["notifications.token"]), {
    target: { value: change.bearer },
  });
}

describe("webhook settings and original unknown results", () => {
  it("lets the operator correct an invalid destination and confirms a single local save", async () => {
    mount();
    await ready();
    expect(enabled()).toBe("false");
    fill("http://hooks.example/");
    await confirm("notifications.save");
    await screen.findByText(messages["notifications.invalid"]);
    await ready();
    expect(posts).toHaveLength(0);
    expect(notes()).toHaveLength(0);

    await act(async () => fireEvent.click(button("notifications.refresh")));
    expect(button("notifications.save").disabled).toBe(false);
    expect(enabled()).toBe("true");
    fireEvent.change(screen.getByLabelText(messages["notifications.url"]), {
      target: { value: change.url },
    });
    await confirm("notifications.save");
    await screen.findByText(messages["notifications.enabled"]);
    expect(posts).toEqual([
      {
        path: "/notifications/webhook",
        csrf: sessionFixture().csrf_token,
        credentials: "same-origin",
        input: { ...change, operation_id: expect.any(String) },
      },
    ]);
    expect(notes()).toHaveLength(0);
    for (const key of ["notifications.url", "notifications.token"] as const)
      expect(screen.getByLabelText(messages[key])).toHaveProperty("value", "");
  });
  it("restores only metadata after a lost answer and never replays the secret write", async () => {
    saveResponse = async (operation) => {
      server = saved(operation);
      throw new TypeError("fixture lost response");
    };
    const view = mount();
    await ready();
    fill();
    await confirm("notifications.save");
    await screen.findByText(messages["notifications.reviewRequired"]);
    for (const key of ["notifications.url", "notifications.token"] as const)
      expect(screen.getByLabelText(messages[key])).toHaveProperty("value", "");
    expect(notes()).toHaveLength(1);
    const [note] = notes();
    const raw = localStorage.getItem(note)!;
    expect(raw).toContain((posts[0].input as WebhookChange).operation_id);
    expect(raw).not.toContain(change.url);
    expect(raw).not.toContain(change.bearer);
    expect(raw).not.toContain("hooks.example");
    view.unmount();
    mount();
    await screen.findByText(messages["notifications.result.saved"]);
    expect(posts).toHaveLength(1);
    expect(button("notifications.save")).toHaveProperty("disabled", true);
    await confirm("notifications.finishReview");
    await ready();
    expect(localStorage.getItem(note)).toBeNull();
    expect(posts).toHaveLength(1);
  });
  it("retains the original actor note and rejects a late answer after session replacement", async () => {
    const pending = Promise.withResolvers<Response>();
    saveResponse = () => pending.promise;
    mount();
    await ready();
    fill();
    await confirm("notifications.save");
    await waitFor(() => expect(posts).toHaveLength(1));
    const original = saved((posts[0].input as WebhookChange).operation_id);
    currentSession = {
      ...sessionFixture("another"),
      administrator: { id: "B".repeat(21) + "Q", username: "another" },
    };
    server = {
      ...webhookFixture(),
      revision: "2",
      operation_id: WEBHOOK_OPERATION,
      configured: true,
    };
    await act(() => checkSession());
    await ready();
    expect(enabled()).toBe("false");
    await act(async () => pending.resolve(jsonResponse(original)));
    expect(enabled()).toBe("false");
    expect(notes()).toHaveLength(1);
    expect(
      JSON.parse(localStorage.getItem(notes()[0])!).value.administratorId,
    ).toBe(sessionFixture().administrator.id);
    expect(
      screen.queryByText(messages["notifications.reviewRequired"]),
    ).toBeNull();
    expect(posts).toHaveLength(1);
  });
  it("keeps pending delivery protected until explicit discard, and retry carries only original assertions", async () => {
    server = { ...saved(WEBHOOK_OPERATION), pending: deliveryFixture() };
    saveResponse = async () =>
      jsonResponse({
        ...server,
        pending: { ...deliveryFixture(), outcome: "ready" },
      });
    mount();
    await screen.findByText(deliveryFixture().id);
    expect(button("notifications.save")).toHaveProperty("disabled", true);
    fireEvent.click(
      screen.getByLabelText(messages["notifications.discardHint"]),
    );
    await ready();
    await confirm("notifications.retry");
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].path).toBe("/notifications/webhook/retry");
    expect(posts[0].input).toEqual({
      expected_node_id: WEBHOOK_NODE,
      expected_revision: "1",
      delivery_id: deliveryFixture().id,
      expected_attempts: 1,
    });
    await screen.findByText(messages["notifications.outcome.ready"]);
  });
});
