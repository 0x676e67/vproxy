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
  access.items.push(rejected, { ...rejected, source_ip: "192.0.2.2" });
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
    if (url !== "/api/v1/logs/access") throw new Error(url);
    reads++;
    if (reads === 2) throw new Error("offline");
    return jsonResponse(reads === 1 ? access : { items: [], truncated: false });
  });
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
  await screen.findByText(messages["logs.accessGap"]);
  const source = screen.getByRole("combobox", {
    name: messages["logs.source"],
  });
  fireEvent.mouseDown(source);
  fireEvent.click(await screen.findByText("2001:db8::1 · 2"));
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
  fireEvent.click(screen.getByRole("checkbox"));
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.getByText(messages["logs.noAccess"])).toBeTruthy();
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
