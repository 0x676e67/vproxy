// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://manager.example/"}
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { ConfigProvider } from "antd";
import { StrictMode, useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CertificateStatus as Status } from "../../api/certificates";
import {
  jsonResponse,
  sessionFixture,
  LOCAL,
  PEER,
  JOB as ENDPOINT,
} from "../../api/client.fixtures";
import type { SessionController } from "../../auth/session";
import { ManagementProvider, useManagement } from "../../auth/context";
import ManagementGate from "../../components/ManagementGate";
import messages from "../../locales/en-US";
import CertificateStatus from "./CertificateStatus";

vi.mock("@umijs/max", () => import("../../test/umi"));

const OLD_SHA = "ab".repeat(32);
const NEW_SHA = "ef".repeat(32);
function status(nodeId = LOCAL, automatic = false, sha256 = OLD_SHA): Status {
  const leaf = {
    sha256,
    not_before_unix_s: "100",
    not_after_unix_s: "1000000",
  };
  return {
    node_id: nodeId,
    observed_at_unix_s: "150",
    entries: [
      {
        role: "management",
        source: automatic ? "acme" : "manual",
        id: null,
        protocol: null,
        state: "loaded",
        certificate: leaf,
        valid_now: true,
      },
      {
        role: "node",
        source: "manual",
        id: null,
        protocol: null,
        state: "disabled",
        certificate: null,
        valid_now: null,
      },
      {
        role: "proxy",
        source: "manual",
        id: ENDPOINT,
        protocol: "https",
        state: "loaded",
        certificate: { ...leaf, sha256: "cd".repeat(32) },
        valid_now: true,
      },
    ],
  };
}
const staging = {
  mode: "acme",
  environment: "staging",
  challenge: "tls-alpn-01",
  certificate: {
    not_before_unix_s: "100",
    not_after_unix_s: "200",
    available: true,
  },
  activity: "waiting",
  next_attempt_at_unix_s: "175",
  last_failure: "review_required",
  observed_at_unix_s: "150",
};
let readStatus: () => Promise<Response>;
let readAcme: () => Promise<Response>;
let controller: SessionController;
let requests: { path: string; method: string; signal: AbortSignal | null }[];
beforeEach(() => {
  requests = [];
  readStatus = async () => jsonResponse(status());
  readAcme = async () => jsonResponse(staging);
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input),
        method = init?.method ?? "GET";
      requests.push({ path, method, signal: init?.signal ?? null });
      if (path === "/api/v1/auth/session")
        return jsonResponse(sessionFixture());
      if (path === "/api/v1/tls/status" && method === "GET")
        return readStatus();
      if (path === "/api/v1/tls/acme" && method === "GET") return readAcme();
      if (path === "/api/v1/auth/logout" && method === "POST")
        return new Response(null, { status: 204 });
      throw new Error("Unexpected fixture API request");
    },
  );
});

function Host() {
  controller = useManagement().controller;
  const [nodeId, setNodeId] = useState(LOCAL);
  const [rendered, setRendered] = useState(0);
  return (
    <>
      <button onClick={() => setNodeId(PEER)}>test.node</button>
      <button onClick={() => setRendered((value) => value + 1)}>
        test.render
      </button>
      <output data-testid="render-count">{rendered}</output>
      <ManagementGate>
        <p>Local node remains visible</p>
        <CertificateStatus disabled={false} nodeId={nodeId} />
      </ManagementGate>
    </>
  );
}
async function mount() {
  render(
    <StrictMode>
      <ConfigProvider theme={{ token: { motion: false } }}>
        <ManagementProvider>
          <Host />
        </ManagementProvider>
      </ConfigProvider>
    </StrictMode>,
  );
  await screen.findByRole("button", { name: messages["certificates.title"] });
}
const reads = () =>
  requests.filter((request) => request.path === "/api/v1/tls/status");
const acmeReads = () =>
  requests.filter((request) => request.path === "/api/v1/tls/acme");
const toggle = () =>
  fireEvent.click(
    screen.getByRole("button", { name: messages["certificates.title"] }),
  );

const toggleAcme = () =>
  fireEvent.click(screen.getByRole("button", { name: messages["acme.title"] }));
const refreshAcme = () =>
  fireEvent.click(
    screen.getByRole("button", { name: messages["acme.refresh"] }),
  );

describe("local loaded certificate panel", () => {
  it("reads only on expansion or explicit refresh and labels loaded validity without claiming trust", async () => {
    await mount();
    expect(reads()).toHaveLength(0);
    toggle();
    await screen.findByText(OLD_SHA);
    expect(
      screen.getByText(messages["certificates.validityOnly"]),
    ).toBeTruthy();
    expect(screen.getByText(messages["certificates.role.proxy"])).toBeTruthy();
    expect(
      screen
        .getByText(`${ENDPOINT.slice(0, 8)}…`)
        .closest("[title]")
        ?.getAttribute("title"),
    ).toBe(ENDPOINT);
    expect(
      screen.getAllByText(messages["certificates.condition.within_validity"]),
    ).toHaveLength(2);
    expect(
      screen.queryByRole("button", { name: messages["acme.title"] }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "test.render" }));
    expect(screen.getByTestId("render-count").textContent).toBe("1");
    expect(reads()).toHaveLength(1);
    readStatus = async () => {
      const value = status();
      value.entries[0] = {
        ...value.entries[0],
        certificate: {
          sha256: NEW_SHA,
          not_before_unix_s: "100",
          not_after_unix_s: "120",
        },
        valid_now: false,
      };
      return jsonResponse(value);
    };
    fireEvent.click(
      screen.getByRole("button", { name: messages["certificates.refresh"] }),
    );
    await screen.findByText(NEW_SHA);
    expect(
      screen.getByText(messages["certificates.condition.expired"]),
    ).toBeTruthy();
    expect(reads()).toHaveLength(2);
    expect(requests.every((request) => request.method === "GET")).toBe(true);
  });

  it("recovers from a local 404 and shows an ACME failure alongside a usable certificate only on demand", async () => {
    readStatus = async () =>
      jsonResponse(
        { error: { code: "not_found", message: "private-certificate-marker" } },
        404,
      );
    await mount();
    toggle();
    await screen.findByText(messages["certificates.unsupported"]);
    expect(screen.getByText("Local node remains visible")).toBeTruthy();
    expect(screen.queryByText("private-certificate-marker")).toBeNull();
    expect(acmeReads()).toHaveLength(0);
    readStatus = async () => jsonResponse(status(LOCAL, true));
    fireEvent.click(
      screen.getByRole("button", { name: messages["certificates.refresh"] }),
    );
    await screen.findByRole("button", { name: messages["acme.title"] });
    expect(acmeReads()).toHaveLength(0);
    toggleAcme();
    await screen.findByText(messages["acme.stagingWarning"]);
    expect(screen.getByText(messages["acme.available"])).toBeTruthy();
    expect(
      screen.getByText(messages["acme.failure.review_required"]),
    ).toBeTruthy();
    expect(acmeReads()).toHaveLength(1);
    readAcme = async () =>
      jsonResponse({
        ...staging,
        next_attempt_at_unix_s: undefined,
        activity: "working",
        environment: "production",
        challenge: "http-01",
      });
    refreshAcme();
    await screen.findByText(messages["acme.activity.working"]);
    expect(screen.queryByText(messages["acme.stagingWarning"])).toBeNull();
    expect(screen.getByText(messages["acme.available"])).toBeTruthy();
    expect(screen.getByText(messages["acme.lastFailure"])).toBeTruthy();
    toggleAcme();
    expect(acmeReads()).toHaveLength(2);
    expect(reads()).toHaveLength(2);
    expect(requests.every((request) => request.method === "GET")).toBe(true);
  });

  it.each(["close", "session revalidation", "local node identity changes"])(
    "requires a new expansion after %s and discards the old certificate",
    async (boundary) => {
      const late = Promise.withResolvers<Response>();
      readStatus = () => late.promise;
      await mount();
      toggle();
      await waitFor(() => expect(reads()).toHaveLength(1));
      const signal = reads()[0].signal;
      if (boundary === "close") toggle();
      else if (boundary === "session revalidation")
        await act(() => controller.check());
      else fireEvent.click(screen.getByRole("button", { name: "test.node" }));
      await waitFor(() => expect(signal?.aborted).toBe(true));
      expect(
        screen.getByRole("button", {
          name: messages["certificates.title"],
          expanded: false,
        }),
      ).toBeTruthy();
      expect(reads()).toHaveLength(1);
      const node = boundary === "local node identity changes" ? PEER : LOCAL;
      readStatus = async () => jsonResponse(status(node, false, NEW_SHA));
      toggle();
      await screen.findByText(NEW_SHA);
      await act(async () => late.resolve(jsonResponse(status())));
      expect(screen.queryByText(OLD_SHA)).toBeNull();
      expect(screen.getByText(NEW_SHA)).toBeTruthy();
      expect(reads()).toHaveLength(2);
    },
  );
});

describe("ACME on the local management certificate", () => {
  async function openAcme() {
    toggle();
    await screen.findByRole("button", { name: messages["acme.title"] });
    toggleAcme();
  }
  beforeEach(async () => {
    readStatus = async () => jsonResponse(status(LOCAL, true));
    await mount();
  });

  it("keeps a legacy 404 local and allows an explicit refresh to manual mode", async () => {
    readAcme = async () =>
      jsonResponse(
        { error: { code: "not_found", message: "private-status-marker" } },
        404,
      );
    await openAcme();
    await screen.findByText(messages["acme.unsupported"]);
    expect(screen.getByText(OLD_SHA)).toBeTruthy();
    expect(screen.queryByText("private-status-marker")).toBeNull();
    expect(acmeReads()).toHaveLength(1);
    readAcme = async () => jsonResponse({ mode: "manual" });
    refreshAcme();
    await screen.findByText(messages["acme.manual"]);
    expect(screen.queryByText(messages["acme.unsupported"])).toBeNull();
    expect(acmeReads()).toHaveLength(2);
    expect(reads()).toHaveLength(1);
  });

  it("requires explicit expansion again after a batched session check", async () => {
    await openAcme();
    await screen.findByText(messages["acme.stagingWarning"]);
    await act(() => controller.check());
    expect(controller.snapshot().phase).toBe("authenticated");
    expect(screen.queryByText(messages["acme.stagingWarning"])).toBeNull();
    expect(
      screen.getByRole("button", {
        name: messages["certificates.title"],
        expanded: false,
      }),
    ).toBeTruthy();
    toggle();
    await screen.findByRole("button", {
      name: messages["acme.title"],
      expanded: false,
    });
    expect(acmeReads()).toHaveLength(1);
    readAcme = async () => jsonResponse({ mode: "manual" });
    toggleAcme();
    await screen.findByText(messages["acme.manual"]);
    expect(acmeReads()).toHaveLength(2);
  });

  it.each(["close", "logout"])(
    "ignores a late ACME reply after %s and reopening",
    async (boundary) => {
      const late = Promise.withResolvers<Response>();
      readAcme = () => late.promise;
      await openAcme();
      await waitFor(() => expect(acmeReads()).toHaveLength(1));
      const signal = acmeReads()[0].signal;
      if (boundary === "close") toggleAcme();
      else {
        await act(() => controller.logout());
        expect(controller.snapshot().phase).toBe("anonymous");
      }
      expect(signal?.aborted).toBe(true);
      readAcme = async () => jsonResponse({ mode: "manual" });
      if (boundary === "close") toggleAcme();
      else {
        await act(() => controller.check());
        await openAcme();
      }
      await screen.findByText(messages["acme.manual"]);
      await act(async () => late.resolve(jsonResponse(staging)));
      expect(screen.queryByText(messages["acme.stagingWarning"])).toBeNull();
      expect(screen.queryByText(messages["acme.available"])).toBeNull();
      expect(screen.getByText(messages["acme.manual"])).toBeTruthy();
      expect(acmeReads()).toHaveLength(2);
      expect(
        requests
          .filter((request) => request.method !== "GET")
          .map((request) => request.path),
      ).toEqual(boundary === "logout" ? ["/api/v1/auth/logout"] : []);
    },
  );
});
