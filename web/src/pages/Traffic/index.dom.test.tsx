// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import { act, fireEvent, render, screen } from "@testing-library/react";
import { ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { jsonResponse, sessionFixture } from "../../api/client.fixtures";
import {
  NODE,
  SUBJECT,
  history,
  metadata,
  remote,
  totals,
} from "../../api/traffic.fixtures";
import { ManagementProvider } from "../../auth/context";
import messages from "../../locales/en-US";
import TrafficPage, { Completeness } from "./index";

vi.mock("@umijs/max", () => import("../../test/umi"));

it("reports an empty history only after reading a valid empty page", async () => {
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
  await refresh(jsonResponse(remote({ ...history(), items: [] })));
  expect(screen.getByText(messages["traffic.noHistory"])).toBeTruthy();
});

const value = {
  ...metadata,
  loss_possible: false,
  history_gap: false,
};

describe("checkpoint warnings", () => {
  it("shows the local failure with or without a stage and clears on recovery", () => {
    const view = (failed: boolean, stage?: "store") => (
      <ConfigProvider theme={{ token: { motion: false } }}>
        <Completeness
          value={value}
          checkpointError={failed}
          checkpointStage={stage}
        />
      </ConfigProvider>
    );
    const { rerender } = render(view(true, "store"));
    expect(
      screen.getByText(
        `${messages["traffic.checkpointError"]} ${messages["traffic.checkpointStage.store"]}`,
      ),
    ).toBeTruthy();
    rerender(view(true));
    expect(screen.getByText(messages["traffic.checkpointError"])).toBeTruthy();
    expect(screen.queryByText(/Failed during storage/)).toBeNull();
    rerender(view(false, "store"));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("does not label a remote durable snapshot with local process health", () => {
    render(
      <ConfigProvider theme={{ token: { motion: false } }}>
        <Completeness
          value={value}
          checkpointError
          checkpointStage="store"
          remote
        />
      </ConfigProvider>,
    );
    expect(screen.getByText(messages["traffic.remoteOpenRun"])).toBeTruthy();
    expect(screen.queryByText(/Failed during storage/)).toBeNull();
    expect(screen.queryByText(messages["traffic.checkpointError"])).toBeNull();
  });
});
