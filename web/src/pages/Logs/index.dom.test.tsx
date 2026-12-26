// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import {
  credential,
  jsonResponse,
  sessionFixture,
  user,
} from "../../api/client.fixtures";
import type { ReadResult } from "../../api/contract";
import { ManagementProvider } from "../../auth/context";
import messages from "../../locales/en-US";
import LogsPage from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

function renderLogs() {
  render(
    <MemoryRouter initialEntries={["/logs"]}>
      <ConfigProvider
        theme={{ token: { motion: false } }}
        wave={{ disabled: true }}
      >
        <ManagementProvider>
          <LogsPage />
        </ManagementProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}

it("traces only the verified row, returns to the filtered snapshot and keeps read failures distinct from empty logs", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  const access: ReadResult<"/logs/access"> = {
    truncated: true,
    items: [
      {
        observed_at_unix_ms: String(Date.now()),
        protocol: "https",
        source_ip: "2001:db8::1",
        listener_port: 18443,
        target_port: 443,
        status: 502,
        outcome: "upstream_failed",
        user_id: user.id,
        credential_id: credential.id,
      },
    ],
  };
  const rejected = {
    ...access.items[0],
    user_id: null,
    credential_id: null,
    status: 407,
    outcome: "invalid_credentials" as const,
  };
  access.items.push(rejected);
  const audit: ReadResult<"/logs/audit"> = {
    truncated: false,
    items: [
      {
        action: "create_credential",
        source: "administrator",
        actor_id: sessionFixture().administrator.id,
        actor_revision: null,
        resource_id: credential.id,
        target_node_id: null,
        source_ip: null,
        source_administrator_id: null,
        revision: "7",
        sequence: "7",
        observed_at_unix_ms: null,
        service_outcome: null,
      },
    ],
  };
  let reads = 0;
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    if (url === "/api/v1/logs/audit")
      return jsonResponse({ items: [], truncated: false });
    if (
      url === `/api/v1/logs/audit?resource_id=${credential.id}` ||
      url === "/api/v1/logs/audit?policy_revision=7"
    )
      return jsonResponse(audit);
    if (url === "/api/v1/logs/access")
      return jsonResponse({
        items: [{ ...rejected, source_ip: "192.0.2.2" }],
        truncated: false,
      });
    if (url !== "/api/v1/logs/access?source_ip=2001%3Adb8%3A%3A1")
      throw new Error(url);
    reads++;
    if (reads === 2) throw new Error("offline");
    return jsonResponse(reads === 1 ? access : { items: [], truncated: false });
  });
  renderLogs();
  await screen.findByText("192.0.2.2");
  const source = screen.getByLabelText(messages["logs.source"]);
  fireEvent.change(source, { target: { value: "2001:db8::1" } });
  expect(screen.getByText(messages["logs.pending"])).toBeTruthy();
  expect(screen.getByRole("checkbox").hasAttribute("disabled")).toBe(true);
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.search"] }),
  );
  await screen.findByText(messages["logs.accessGap"]);
  expect(screen.queryByText("192.0.2.2")).toBeNull();
  const [, failed, rejection] = screen.getAllByRole("row");
  expect(failed.textContent).toContain("502");
  expect(rejection.textContent).toContain("407");
  expect(rejection.textContent).not.toContain(user.id);
  expect(within(rejection).queryByRole("button")).toBeNull();
  const trace = within(failed).getByRole("button");
  fireEvent.click(trace);
  await screen.findByText(messages["logs.action.create_credential"]);
  expect(screen.getByText(messages["logs.noTime"])).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: messages["logs.back"] }));
  expect(document.activeElement).toBe(trace);
  expect(screen.getByDisplayValue("2001:db8::1")).toBe(source);
  expect(screen.queryByText("192.0.2.2")).toBeNull();
  fireEvent.click(screen.getByRole("checkbox"));
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(reads).toBe(1);
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.refresh"] }),
  );
  await screen.findByText(messages["api.network"]);
  expect(screen.getByText(messages["logs.previous"])).toBeTruthy();
  expect(screen.queryByText(messages["logs.noAccess"])).toBeNull();
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.refresh"] }),
  );
  await screen.findByText(messages["logs.noAccess"]);
  const [activityTab, auditTab] = screen.getAllByRole("tab");
  fireEvent.focus(activityTab);
  fireEvent.keyDown(activityTab, { code: "ArrowRight" });
  fireEvent.keyDown(auditTab, { code: "Enter" });
  await screen.findByText(messages["logs.noAudit"]);
  const revision = screen.getByLabelText(messages["logs.policyRevision"]);
  fireEvent.change(revision, { target: { value: "7" } });
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.search"] }),
  );
  await screen.findByText(messages["logs.action.create_credential"]);
  fireEvent.click(screen.getByRole("button", { name: messages["logs.reset"] }));
  await screen.findByText(messages["logs.noAudit"]);
  expect(screen.queryByDisplayValue("7")).toBeNull();
});

it("queries journal time and outcome, polling a rolling window only while it is usable", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    urls.push(url);
    if (url === "/api/v1/logs/access")
      return jsonResponse({ error: { code: "access_log_unavailable" } }, 503);
    if (url === "/api/v1/logs/access?source_ip=invalid")
      return jsonResponse({ error: { code: "invalid_query" } }, 400);
    return jsonResponse({
      items: [],
      truncated: url.includes("until_unix_ms"),
    });
  });
  renderLogs();
  await screen.findByText(messages["logs.unavailable"]);
  expect(screen.queryByText(messages["logs.noAccess"])).toBeNull();
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(urls).toHaveLength(1);
  const submit = screen.getByRole("button", { name: messages["logs.search"] });
  fireEvent.change(screen.getByLabelText(messages["logs.source"]), {
    target: { value: "invalid" },
  });
  fireEvent.click(submit);
  await screen.findByText(messages["logs.invalidQuery"]);
  fireEvent.change(screen.getByLabelText(messages["logs.source"]), {
    target: { value: "192.0.2.9" },
  });
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.period"]));
  fireEvent.click(await screen.findByText(messages["logs.custom"]));
  fireEvent.change(screen.getByLabelText(messages["logs.since"]), {
    target: { value: "2026-01-01T00:00:00.123" },
  });
  fireEvent.change(screen.getByLabelText(messages["logs.until"]), {
    target: { value: "2026-01-01T00:05" },
  });
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.result"]));
  fireEvent.click(await screen.findByText(messages["logs.result.denied"]));
  fireEvent.click(submit);
  await screen.findByText(messages["logs.accessGap"]);
  expect(screen.queryByText(messages["logs.noAccess"])).toBeNull();
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(urls).toHaveLength(3);
  expect(
    Object.fromEntries(new URL(urls[2], location.href).searchParams),
  ).toEqual({
    source_ip: "192.0.2.9",
    outcome: "denied",
    since_unix_ms: "1767225600123",
    until_unix_ms: "1767225900000",
  });
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.period"]));
  fireEvent.click(
    await screen.findByText(messages["logs.minutes"].replace("{minutes}", "5")),
  );
  fireEvent.click(submit);
  await screen.findByText(messages["logs.noAccess"]);
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(urls).toHaveLength(5);
  expect(
    new URL(urls[4], location.href).searchParams.get("since_unix_ms"),
  ).toBe(String(Date.now() - 300_000));
  fireEvent.click(screen.getByRole("button", { name: messages["logs.reset"] }));
  await screen.findByText(messages["logs.unavailable"]);
  fireEvent.click(screen.getByRole("tab", { name: messages["logs.audit"] }));
  await screen.findByText(messages["logs.noAudit"]);
});
