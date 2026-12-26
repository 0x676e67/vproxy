// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { jsonResponse, sessionFixture } from "../../api/client.fixtures";
import {
  NODE,
  SUBJECT,
  history,
  remote,
  totals,
} from "../../api/traffic.fixtures";
import { ManagementProvider } from "../../auth/context";
import messages from "../../locales/en-US";
import TrafficPage, { Completeness } from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

it("distinguishes unavailable, empty and missing remote history from zero bytes", async () => {
  const unavailable = () =>
    jsonResponse({ error: { code: "remote_traffic_unavailable" } }, 503);
  let cumulative = unavailable;
  let buckets: Response;
  vi.stubGlobal("fetch", async (input: string) => {
    const path = input.split("?")[0];
    if (path === "/api/v1/auth/session") return jsonResponse(sessionFixture());
    if (path === "/api/v1/targets")
      return jsonResponse({
        items: [],
        next_cursor: null,
        controller_available: true,
      });
    if (path === `/api/v1/targets/${NODE}/proxy/traffic`) return cumulative();
    if (path === `/api/v1/targets/${NODE}/proxy/traffic/buckets`)
      return buckets;
    throw new Error("Unexpected traffic request");
  });
  render(
    <MemoryRouter
      initialEntries={[`/traffic?target=${NODE}&resolution=minute`]}
    >
      <ConfigProvider
        theme={{ token: { motion: false } }}
        wave={{ disabled: true }}
      >
        <ManagementProvider>
          <TrafficPage />
        </ManagementProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
  await screen.findByText(messages["traffic.remoteUnavailable"]);
  expect(screen.queryByText(messages["traffic.noData"])).toBeNull();
  expect(screen.queryByText(messages["traffic.noHistory"])).toBeNull();
  const button = screen.getByRole("button", {
    name: messages["traffic.refresh"],
  });
  const refresh = async (response: Response) => {
    buckets = response;
    await act(async () => {
      fireEvent.click(button);
    });
  };
  const snapshot = totals();
  snapshot.history_gap = false;
  snapshot.items[0].durable_upload_bytes = "71";
  cumulative = () => jsonResponse(remote(snapshot));
  for (const { response, notice } of [
    { response: unavailable(), notice: messages["traffic.remoteUnavailable"] },
    {
      response: jsonResponse(remote({ ...history(), meter_epoch: SUBJECT })),
      notice: messages["traffic.changed"],
    },
    {
      response: jsonResponse(remote(null, "pending")),
      notice: messages["traffic.source.pending"],
    },
  ]) {
    await refresh(response);
    expect(screen.getByText(notice)).toBeTruthy();
    expect(screen.getByText("71 B")).toBeTruthy();
    expect(screen.queryByText(messages["traffic.noHistory"])).toBeNull();
  }
  expect(screen.getByText(messages["traffic.remoteDurableOnly"])).toBeTruthy();
  expect(screen.queryByText(messages["traffic.apiOnly"])).toBeNull();
  const samples = history();
  await refresh(
    jsonResponse(remote({ ...samples, items: [], history_gap: false })),
  );
  expect(screen.getByText(messages["traffic.noHistory"])).toBeTruthy();

  await refresh(
    jsonResponse(remote({ ...samples, items: [samples.items[0]] })),
  );
  expect(screen.queryByText(messages["traffic.noHistory"])).toBeNull();
  expect(screen.getByText(messages["traffic.gap"])).toBeTruthy();
  const table = within(
    screen.getByRole("region", { name: messages["traffic.history"] }),
  );
  const [header, bucket] = table.getAllByRole("row");
  expect(within(header).getByText("HTTP")).toBeTruthy();
  expect(within(header).getByText("HTTPS")).toBeTruthy();
  const [, http, https] = within(bucket).getAllByRole("cell");
  expect(within(http).getByText("0 B")).toBeTruthy();
  expect(
    within(https).getByTitle(messages["traffic.unknown"]).textContent,
  ).toBe("—");

  cumulative = unavailable;
  await refresh(unavailable());
  expect(screen.getByText(messages["traffic.previous"])).toBeTruthy();
  expect(screen.getByText("71 B")).toBeTruthy();
});

it("clears checkpoint failures on recovery and keeps them off remote snapshots", () => {
  const value = { ...totals(), loss_possible: false, history_gap: false };
  const failed = {
    ...value,
    checkpoint_error: true,
    checkpoint_failure_stage: "store" as const,
  };
  const { rerender } = render(<Completeness value={failed} />);
  expect(screen.getByRole("listitem").textContent).toBe(
    `${messages["traffic.checkpointError"]} ${messages["traffic.checkpointStage.store"]}`,
  );
  rerender(
    <Completeness value={{ ...failed, checkpoint_failure_stage: null }} />,
  );
  expect(screen.getByRole("listitem").textContent).toBe(
    messages["traffic.checkpointError"],
  );
  rerender(<Completeness value={value} />);
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText(messages["traffic.noWarnings"])).toBeTruthy();
  rerender(<Completeness value={failed} remote />);
  expect(screen.getByRole("listitem").textContent).toBe(
    messages["traffic.remoteOpenRun"],
  );
});
