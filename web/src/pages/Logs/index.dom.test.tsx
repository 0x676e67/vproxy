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
import * as LogTools from "./LogTools";

vi.mock("@umijs/max", () => import("../../test/umi"));

const exportButton = () =>
  screen.getByRole("button", { name: messages["logs.export"] });

async function exportedJson() {
  const download = vi
    .spyOn(LogTools, "downloadLog")
    .mockImplementation(() => {});
  fireEvent.click(exportButton());
  const dialog = within(await screen.findByRole("dialog"));
  expect(dialog.getByText(messages["logs.privacy"])).toBeTruthy();
  fireEvent.click(
    dialog.getByRole("button", { name: messages["logs.export"] }),
  );
  expect(download).toHaveBeenCalledOnce();
  const [log, contents] = download.mock.calls[0];
  const data = JSON.parse(contents);
  expect(log).toBe(data.log);
  return data;
}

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
        tls_failure: null,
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
  const tls = {
    ...rejected,
    outcome: "tls_failed" as const,
    status: null,
    target_port: null,
  };
  access.items.push(rejected, { ...tls, tls_failure: "early_close" });
  let reads = 0;
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    if (url === `/api/v1/logs/audit?resource_id=${credential.id}`)
      return jsonResponse(audit);
    if (url === "/api/v1/logs/access")
      return jsonResponse({
        items: [{ ...tls, source_ip: "192.0.2.2" }],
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
  expect(screen.getByText(messages["logs.result.tls_failed"])).toBeTruthy();
  const source = screen.getByLabelText(messages["logs.source"]);
  fireEvent.change(source, { target: { value: "2001:db8::1" } });
  expect(screen.getByText(messages["logs.pending"])).toBeTruthy();
  const exportJson = exportButton();
  const automatic = screen.getByRole("checkbox");
  expect(exportJson.hasAttribute("disabled")).toBe(true);
  expect(automatic.hasAttribute("disabled")).toBe(true);
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.search"] }),
  );
  await screen.findByText(messages["logs.accessGap"]);
  expect(screen.queryByText("192.0.2.2")).toBeNull();
  const [, failed, rejection, closed] = screen.getAllByRole("row");
  expect(closed.textContent).toContain(messages["logs.tls.early_close"]);
  expect(failed.textContent).toContain("502");
  expect(rejection.textContent).toContain("407");
  expect(rejection.textContent).not.toContain(user.id);
  expect(within(rejection).queryByRole("button")).toBeNull();
  expect(await exportedJson()).toMatchObject({
    log: "access",
    query: { source_ip: "2001:db8::1" },
    ...access,
  });
  const trace = within(failed).getByRole("button");
  fireEvent.click(trace);
  await screen.findByText(messages["logs.action.create_credential"]);
  expect(screen.getByText(messages["logs.noTime"])).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: messages["logs.back"] }));
  expect(document.activeElement).toBe(trace);
  expect(screen.getByDisplayValue("2001:db8::1")).toBe(source);
  expect(screen.queryByText("192.0.2.2")).toBeNull();
  fireEvent.click(automatic);
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(reads).toBe(1);
  const refresh = screen.getByRole("button", {
    name: messages["logs.refresh"],
  });
  fireEvent.click(refresh);
  await screen.findByText(messages["api.network"]);
  expect(screen.getByText(messages["logs.previous"])).toBeTruthy();
  expect(exportJson.hasAttribute("disabled")).toBe(true);
  expect(screen.queryByText(messages["logs.noAccess"])).toBeNull();
  fireEvent.click(refresh);
  await screen.findByText(messages["logs.noAccess"]);
});

it("exports just the selected audit source and invalidates the download while editing", async () => {
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    if (url === "/api/v1/logs/audit?policy_revision=7")
      return jsonResponse({
        ...audit,
        items: [
          ...audit.items,
          { ...audit.items[0], actor_id: null, source: "local_operator" },
        ],
      });
    return jsonResponse({ items: [], truncated: false });
  });
  renderLogs();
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
  await screen.findByText(messages["logs.source.local_operator"]);
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.origin"]));
  fireEvent.click(
    await screen.findByText(messages["logs.source.administrator"], {
      selector: ".ant-select-item-option-content",
    }),
  );
  expect(await exportedJson()).toMatchObject({
    log: "audit",
    query: { policy_revision: "7" },
    source_filter: "administrator",
    items: [audit.items[0]],
  });
  fireEvent.change(revision, { target: { value: "8" } });
  expect(exportButton().hasAttribute("disabled")).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: messages["logs.reset"] }));
  await screen.findByText(messages["logs.noAudit"]);
  expect(screen.queryByDisplayValue("8")).toBeNull();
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

it("filters loaded IPs, exports their full counts and opens details in the same frozen window", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  const ip = "2001:db8::1";
  const last = String(Date.now() - 1000);
  const summary: ReadResult<"/logs/access/summary"> = {
    truncated: true,
    items: [
      {
        source_ip: ip,
        count: "137",
        first_at_unix_ms: String(Date.now() - 8000),
        last_at_unix_ms: last,
        verified_count: "1",
        last_verified_at_unix_ms: last,
        outcomes: [
          { outcome: "denied", count: "132" },
          { outcome: "tls_failed", count: "2" },
          { outcome: "authentication_required", count: "2" },
          { outcome: "upstream_failed", count: "1" },
        ],
        tls_failures: [{ tls_failure: "protocol", count: "2" }],
      },
      {
        source_ip: "192.0.2.1",
        count: "2",
        first_at_unix_ms: last,
        last_at_unix_ms: last,
        verified_count: "0",
        last_verified_at_unix_ms: null,
        outcomes: [
          { outcome: "denied", count: "1" },
          { outcome: "invalid_credentials", count: "1" },
        ],
        tls_failures: [],
      },
    ],
  };
  const urls: URL[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    const request = new URL(url, location.href);
    urls.push(request);
    return jsonResponse(
      request.pathname === "/api/v1/logs/access/summary"
        ? summary
        : { items: [], truncated: false },
    );
  });
  renderLogs();
  await screen.findByText(messages["logs.noAccess"]);
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.period"]));
  fireEvent.click(
    await screen.findByText(messages["logs.minutes"].replace("{minutes}", "5")),
  );
  fireEvent.mouseDown(screen.getByLabelText(messages["logs.result"]));
  fireEvent.click(await screen.findByText(messages["logs.result.denied"]));
  const bounds = {
    since_unix_ms: String(Date.now() - 300_000),
    until_unix_ms: String(Date.now()),
  };
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.summarize"] }),
  );
  fireEvent.click(
    await screen.findByLabelText(
      messages["logs.quick.invalid_credentials_gte_2"],
    ),
  );
  expect(screen.getByText(messages["logs.noMatch"])).toBeTruthy();
  expect(exportButton().hasAttribute("disabled")).toBe(true);
  const mixed = screen.getByLabelText(
    messages["logs.quick.tls_failed_and_authentication_required"],
  );
  fireEvent.click(mixed);
  const origin = screen.getByRole("button", { name: ip });
  const query = { ...bounds, has_outcome: "denied" };
  expect(Object.fromEntries(urls[1].searchParams)).toEqual(query);
  expect(screen.getByText(messages["logs.summaryGap"])).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(await exportedJson()).toMatchObject({
    log: "access_summary",
    quick_filter: "tls_failed_and_authentication_required",
    query,
    truncated: true,
    items: [summary.items[0]],
  });
  fireEvent.click(origin);
  await screen.findByText(messages["logs.noAccess"]);
  expect(Object.fromEntries(urls[2].searchParams)).toEqual({
    ...bounds,
    source_ip: ip,
  });
  expect(screen.getByDisplayValue(ip)).toBeTruthy();
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.backToSummary"] }),
  );
  expect(document.activeElement).toBe(origin);
  expect(mixed.matches(":checked")).toBe(true);
  expect(urls).toHaveLength(3);
});

it("exports the loaded runtime window without rereading it and checks storage only on demand", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  const runtime: ReadResult<"/logs/runtime"> = {
    items: [
      {
        observed_at_unix_ms: String(Date.now()),
        component: "traffic",
        level: "warn",
        message: "traffic clock unavailable or discontinuous",
      },
    ],
    truncated: true,
  };
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    urls.push(url);
    if (url === "/api/v1/logs/storage")
      return jsonResponse({
        used_bytes: null,
        oldest_at_unix_ms: "1767225600123",
        newest_at_unix_ms: null,
      });
    if (url.includes("level=warn")) return jsonResponse(runtime);
    return jsonResponse({ items: [], truncated: false });
  });
  renderLogs();
  await screen.findByText(messages["logs.noAccess"]);
  fireEvent.click(screen.getByRole("tab", { name: messages["logs.runtime"] }));
  await screen.findByText(messages["logs.noRuntime"]);
  const panel = within(screen.getByRole("tabpanel"));
  fireEvent.mouseDown(
    panel.getByLabelText(messages["logs.level"], { selector: "input" }),
  );
  fireEvent.click(await screen.findByText(messages["logs.level.warn"]));
  fireEvent.mouseDown(panel.getByLabelText(messages["logs.period"]));
  fireEvent.click(
    await screen.findByText(messages["logs.minutes"].replace("{minutes}", "5")),
  );
  const since = String(Date.now() - 300_000);
  fireEvent.click(panel.getByRole("button", { name: messages["logs.search"] }));
  await screen.findByText(runtime.items[0].message);
  await act(() => vi.advanceTimersByTimeAsync(2_000));
  expect(await exportedJson()).toMatchObject({
    log: "runtime",
    scope: "loaded_results",
    query: { level: "warn", since_unix_ms: since },
    ...runtime,
  });
  expect(urls).toHaveLength(3);
  fireEvent.click(
    screen.getByRole("button", { name: messages["logs.storage"] }),
  );
  await screen.findByText(messages["logs.sharedStorage"]);
  expect(screen.getByText("2026-01-01 00:00:00.123")).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(urls.slice(3)).toEqual(["/api/v1/logs/storage"]);
});
