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
  webhookFixture,
} from "../../api/notifications.fixtures";
import { ManagementProvider, useManagement } from "../../auth/context";
import { JOURNAL_PREFIX } from "../../auth/review-journal";
import messages from "../../locales/en-US";
import WebhookSettings from "./WebhookSettings";

vi.mock("@umijs/max", () => import("../../test/umi"));

let server: WebhookView;
let posts: { path: string; input: unknown; csrf: unknown }[];
let loseAnswer: boolean;
let currentSession: ReturnType<typeof sessionFixture>;
let pausePost: Promise<void> | null;
let checkSession: () => Promise<void>;
beforeEach(() => {
  server = webhookFixture();
  posts = [];
  loseAnswer = false;
  currentSession = sessionFixture();
  pausePost = null;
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
        csrf: (init?.headers as Record<string, string>)["X-CSRF-Token"],
      });
      if (path === "/notifications/webhook/retry") {
        server = {
          ...server,
          pending: { ...deliveryFixture(), outcome: "ready" },
        };
        return jsonResponse(server);
      }
      server = {
        ...webhookFixture(),
        revision: "1",
        operation_id: input.operation_id,
        enabled: true,
        configured: true,
        has_bearer: true,
      };
      const response = jsonResponse(server);
      if (pausePost) await pausePost;
      if (loseAnswer) throw new TypeError("fixture lost response");
      return response;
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
const save = () =>
  screen.getByRole("button", { name: messages["notifications.save"] });
const enabled = () =>
  screen
    .getByRole("switch", { name: messages["notifications.enable"] })
    .getAttribute("aria-checked");
const notes = () =>
  Object.keys(localStorage).filter((key) =>
    key.startsWith(JOURNAL_PREFIX + "notifications."),
  );
async function ready() {
  await waitFor(() => expect(save()).toHaveProperty("disabled", false));
}
async function confirm(title: keyof typeof messages) {
  const before = posts.length;
  fireEvent.click(screen.getByRole("button", { name: messages[title] }));
  const modal = await screen.findByRole("dialog", { name: messages[title] });
  expect(posts).toHaveLength(before);
  fireEvent.click(
    within(modal).getByRole("button", {
      name: messages["notifications.confirm"],
    }),
  );
}
function fill() {
  fireEvent.click(
    screen.getByRole("switch", {
      name: messages["notifications.enable"],
    }),
  );
  fireEvent.change(screen.getByLabelText(messages["notifications.url"]), {
    target: { value: "https://hooks.example/test-secret?token=fixture" },
  });
  fireEvent.change(screen.getByLabelText(messages["notifications.token"]), {
    target: { value: "fixture-bearer" },
  });
}

describe("webhook settings and original unknown results", () => {
  it("starts disabled and sends one confirmed local write without storing capabilities", async () => {
    mount();
    await ready();
    expect(posts).toHaveLength(0);
    expect(enabled()).toBe("false");
    fill();
    await confirm("notifications.save");
    await waitFor(() => expect(posts).toHaveLength(1));
    await ready();
    expect(posts[0].path).toBe("/notifications/webhook");
    expect(posts[0].csrf).toBe(sessionFixture().csrf_token);
    expect(posts[0].input).toMatchObject({
      expected_node_id: WEBHOOK_NODE,
      expected_revision: "0",
      enabled: true,
      url: "https://hooks.example/test-secret?token=fixture",
      bearer: "fixture-bearer",
    });
    expect(screen.getByLabelText(messages["notifications.url"])).toHaveProperty(
      "value",
      "",
    );
    expect(
      screen.getByLabelText(messages["notifications.token"]),
    ).toHaveProperty("value", "");
    expect(notes()).toHaveLength(0);
  });
  it("keeps a local input error editable without creating a review note or request", async () => {
    mount();
    await ready();
    fill();
    fireEvent.change(screen.getByLabelText(messages["notifications.url"]), {
      target: { value: "http://hooks.example/" },
    });
    await confirm("notifications.save");
    await screen.findByText(messages["notifications.invalid"]);
    await ready();
    expect(posts).toHaveLength(0);
    expect(notes()).toHaveLength(0);
  });
  it("restores only metadata after a lost answer and never replays the secret write", async () => {
    loseAnswer = true;
    const view = mount();
    await ready();
    fill();
    await confirm("notifications.save");
    await screen.findByText(messages["notifications.reviewRequired"]);
    expect(notes()).toHaveLength(1);
    const [note] = notes();
    const raw = localStorage.getItem(note)!;
    expect(raw).toContain((posts[0].input as WebhookChange).operation_id);
    for (const secret of ["hooks.example", "test-secret", "fixture-bearer"])
      expect(raw).not.toContain(secret);
    view.unmount();
    loseAnswer = false;
    mount();
    await screen.findByText(messages["notifications.result.saved"]);
    expect(posts).toHaveLength(1);
    expect(save()).toHaveProperty("disabled", true);
    await confirm("notifications.finishReview");
    await ready();
    expect(localStorage.getItem(note)).toBeNull();
    expect(posts).toHaveLength(1);
  });
  it("retains the original actor note and rejects a late answer after session replacement", async () => {
    const { promise, resolve: release } = Promise.withResolvers<void>();
    pausePost = promise;
    try {
      mount();
      await ready();
      fill();
      await confirm("notifications.save");
      await waitFor(() => expect(posts).toHaveLength(1));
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
      await act(async () => {
        release();
        await Promise.resolve();
      });
      expect(enabled()).toBe("false");
      expect(notes()).toHaveLength(1);
      expect(
        JSON.parse(localStorage.getItem(notes()[0])!).value.administratorId,
      ).toBe(sessionFixture().administrator.id);
      expect(
        screen.queryByText(messages["notifications.reviewRequired"]),
      ).toBeNull();
      expect(posts).toHaveLength(1);
    } finally {
      release();
    }
  });
  it("keeps pending delivery protected until explicit discard, and retry carries only original assertions", async () => {
    server = {
      ...webhookFixture(),
      enabled: true,
      configured: true,
      revision: "1",
      operation_id: WEBHOOK_OPERATION,
      pending: deliveryFixture(),
    };
    mount();
    await screen.findByText(deliveryFixture().id);
    expect(save()).toHaveProperty("disabled", true);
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
