// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://localhost/"}
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ManagementProvider, useManagement } from "../../auth/context";
import {
  policyFixture,
  nodeFixture,
  targetFixture,
  jsonResponse,
  sessionFixture,
} from "../../api/client.fixtures";
import { settingsFixture } from "../../api/endpointSettings.fixtures";
import {
  capabilityFixture,
  userPresetFixture,
  NODE,
  POOL,
  USER,
} from "../../api/presets.fixtures";
import type { ProxyCredential, ProxyUser } from "../../api/proxy";
import type { RoutePermission } from "../../api/routing";
import { writeConnectionDraft } from "./connectionDraft";
import ConnectionModal, { DIAGNOSTIC_PREVIEW_MS } from "./ConnectionModal";

vi.mock("@umijs/max", () => import("react-router-dom"));
vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: string) => key, intl: { locale: "en-US" } }),
}));

const secret = "A".repeat(43);
const outside = "Q".repeat(22);
const user: ProxyUser = {
  id: USER,
  name: "Connection fixture",
  active: true,
  deleted: false,
  protocols: ["http", "socks5", "masque"],
  concurrent_limit: 8,
  revision: "7",
};
const credential: ProxyCredential = {
  id: POOL,
  user_id: USER,
  login: `vp2_${"ab".repeat(16)}`,
  syntax_version: 2,
  active: true,
  revoked: false,
  verifier_revision: "7",
};
const passwordField = () =>
  screen.getByLabelText("users.secret") as HTMLInputElement;
const savedPassword = () =>
  jsonResponse({
    credential_id: credential.id,
    user_id: USER,
    verifier_revision: credential.verifier_revision,
    secret,
  });
let permission: RoutePermission;
let revision: string;
let reads: string[];
let endpointDelay: Promise<Response> | null;
let endpointSignal: AbortSignal | null;
let passwordReply: () => Response | Promise<Response>;
let passwordSignal: AbortSignal | null;
let remoteOwner: string | null;
let proxyRunning: boolean;
let publicAddress: string;
const settingsReads = () =>
  reads.filter((path) => path === "/proxy/endpoint-settings").length;
function endpointSettings(node = NODE, running = proxyRunning) {
  const settings = settingsFixture(node);
  settings.proxy_running = running;
  const listener = settings.listeners[0];
  listener.configured_public_address = publicAddress;
  listener.public_address = publicAddress;
  return settings;
}
let unexpectedWrites: string[];
let passwordReads: string[];
let clipboard: ReturnType<typeof vi.fn<(value: string) => Promise<void>>>;
let createObjectUrl: ReturnType<typeof vi.fn<(value: Blob) => string>>;
let revokeObjectUrl: ReturnType<typeof vi.fn<(value: string) => void>>;
let startDownload: ReturnType<typeof vi.fn<() => void>>;

beforeEach(() => {
  revision = "7";
  permission = {
    user_id: USER,
    legacy_allowed: true,
    exits: [NODE, outside],
    pools: [],
  };
  reads = [];
  endpointDelay = null;
  endpointSignal = null;
  passwordReply = () =>
    jsonResponse({ error: { code: "credential_secret_not_saved" } }, 409);
  passwordSignal = null;
  remoteOwner = NODE;
  proxyRunning = false;
  publicAddress = "proxy.example:8080";
  unexpectedWrites = [];
  passwordReads = [];
  clipboard = vi.fn(async () => {});
  let sequence = 0;
  createObjectUrl = vi.fn(() => `blob:https://localhost/export-${++sequence}`);
  revokeObjectUrl = vi.fn();
  startDownload = vi.fn();
  vi.stubGlobal(
    "URL",
    class extends URL {
      static createObjectURL = createObjectUrl;
      static revokeObjectURL = revokeObjectUrl;
    },
  );
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(
    startDownload,
  );
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      let path = String(input).replace(/^\/api\/v1/, "");
      reads.push(path);
      const remote = path.startsWith(`/targets/${outside}`);
      if (init?.method !== "GET") {
        if (
          init?.method === "POST" &&
          [
            `/proxy/credentials/${POOL}/secret`,
            `/targets/${outside}/proxy/credentials/${POOL}/secret`,
          ].includes(path)
        ) {
          passwordReads.push(path);
          passwordSignal = init.signal ?? null;
          return passwordReply();
        }
        unexpectedWrites.push(path);
        throw new Error("unexpected mutation");
      }
      if (remote) {
        path = path.slice(`/targets/${outside}`.length);
        if (path === "")
          return jsonResponse(
            targetFixture({
              node_id: outside,
              revision: "3",
              observed: { epoch: "2", policy_revision: revision },
            }),
          );
      }
      const node = remote ? outside : NODE;
      if (path === "/auth/session") return jsonResponse(sessionFixture());
      if (path === "/node") return jsonResponse(nodeFixture(NODE));
      if (path === "/proxy/policy")
        return jsonResponse(
          policyFixture(node, {
            controller_node_id: remote ? remoteOwner : null,
            controller_epoch: remote ? "2" : "1",
            saved_revision: revision,
            applied_revision: proxyRunning ? revision : null,
            durable_applied_revision: revision,
            proxy_running: proxyRunning,
            user_count: 1,
            credential_count: 1,
          }),
        );
      if (path === "/proxy/presets")
        return jsonResponse({
          ...capabilityFixture(),
          node_id: node,
        });
      if (path === `/proxy/users/${USER}/presets`)
        return jsonResponse({
          revision,
          item: { ...userPresetFixture(), default_preset: null },
        });
      if (path === `/proxy/users/${USER}/routing`)
        return jsonResponse({ revision, item: permission });
      if (path === "/proxy/endpoint-settings") {
        endpointSignal = init?.signal ?? null;
        return endpointDelay ?? jsonResponse(endpointSettings(node));
      }
      if (path === "/proxy/addresses?limit=50")
        return jsonResponse({
          revision,
          items: [
            {
              id: NODE,
              name: "Named exit",
              ip: "192.0.2.1",
              prefix_id: null,
              state: "draining",
              revision,
            },
          ],
          next_cursor: NODE,
        });
      throw new Error(`unhandled fixture path: ${path}`);
    },
  );
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: clipboard },
  });
});
function mount(initialSecret?: string, initialPeer: string | null = null) {
  const close = vi.fn();
  const onBusy = vi.fn();
  let props: {
    user?: ProxyUser;
    credential?: ProxyCredential;
    readBlocked?: boolean;
    peer?: string | null;
  } = {};
  let recheck = async () => {};
  function ObserveSession() {
    const { controller } = useManagement();
    recheck = () => controller.check();
    return null;
  }
  const content = () => (
    <MemoryRouter>
      <ManagementProvider>
        <ObserveSession />
        <ConnectionModal
          inline={initialSecret === undefined}
          user={props.user ?? user}
          credential={props.credential ?? credential}
          peer={props.peer === undefined ? initialPeer : props.peer}
          initialSecret={initialSecret}
          close={close}
          onBusy={onBusy}
          readBlocked={props.readBlocked}
        />
      </ManagementProvider>
    </MemoryRouter>
  );
  const rendered = render(content());
  return {
    ...rendered,
    close,
    onBusy,
    recheck: () => recheck(),
    update: (changed: typeof props) => {
      props = { ...props, ...changed };
      rendered.rerender(content());
    },
  };
}
describe("saved password connection workspace", () => {
  it("reads the selected node once and withdraws its password if ownership changes", async () => {
    passwordReply = savedPassword;
    mount(undefined, outside);
    await ready();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(
      screen
        .getByRole("region", { name: "connections.preview" })
        .closest(".connection-workspace"),
    );
    expect(passwordField().value).toBe(secret);
    expect(passwordField().readOnly).toBe(true);
    expect(passwordField().type).toBe("text");
    expect(
      screen.queryByRole("link", { name: "connections.openService" }),
    ).toBeNull();
    expect(reads.filter((path) => path.endsWith("/proxy/policy"))).toHaveLength(
      1,
    );
    remoteOwner = null;
    fireEvent.click(namedButton("users.readPassword"));
    await screen.findByText("control.denied");
    expect(passwordReads).toEqual([
      `/targets/${outside}/proxy/credentials/${POOL}/secret`,
    ]);
    expect(passwordField().value).toBe("");
    expect(clipboard).not.toHaveBeenCalled();
  });

  it.each([
    { reason: "node", peer: outside, change: { peer: null } },
    {
      reason: "credential generation",
      peer: null,
      change: { credential: { ...credential, verifier_revision: "8" } },
    },
  ])(
    "cancels a late password when the $reason changes",
    async ({ peer, change }) => {
      const reply = Promise.withResolvers<Response>();
      passwordReply = () => reply.promise;
      const mounted = mount(undefined, peer);
      await waitFor(() => expect(passwordSignal).not.toBeNull());
      mounted.update({ ...change, readBlocked: true });
      expect(passwordSignal!.aborted).toBe(true);
      await act(async () => reply.resolve(savedPassword()));
      await ready();
      expect(passwordField().value).toBe("");
      expect(passwordReads).toHaveLength(1);
      expect(clipboard).not.toHaveBeenCalled();
      expect(mounted.onBusy).toHaveBeenLastCalledWith(false);
    },
  );
  it("withdraws the password when the user changes before credential metadata catches up", async () => {
    const mounted = mount(secret);
    await ready();
    mounted.update({ user: { ...user, id: NODE } });
    expect(passwordField().value).toBe("");
    const read = namedButton("users.readPassword");
    expect(read).toHaveProperty("disabled", true);
    fireEvent.click(read);
    expect(passwordReads).toHaveLength(0);
  });
});
// Keep the role, accessible-name and visibility checks while limiting their
// CSS work to the caption's parent rather than every button in the real form.
function namedButton(name: string | RegExp) {
  const caption = screen.getByText(name);
  const control = caption.closest('button, [role="button"]')!;
  return within(control.parentElement!).getByRole("button", { name });
}
async function ready() {
  await screen.findByText("connections.notTested");
  await waitFor(() =>
    expect(namedButton(/presets\.generate$/).hasAttribute("disabled")).toBe(
      false,
    ),
  );
}
afterEach(() => {
  expect(unexpectedWrites).toEqual([]);
  expect(reads.every((path) => !path.includes(secret))).toBe(true);
  expect(location.href).not.toContain(secret);
  expect(document.cookie).not.toContain(secret);
  expect(sessionStorage.length).toBe(0);
  expect(localStorage.length).toBeLessThanOrEqual(1);
  for (let index = 0; index < localStorage.length; index++) {
    const key = localStorage.key(index)!;
    expect(key).toMatch(/^vproxy\.connection\.v1\./);
    const raw = localStorage.getItem(key)!;
    expect(Object.keys(JSON.parse(raw)).sort()).toEqual([
      "endpoint",
      "host",
      "port",
      "protocol",
    ]);
    expect(raw).not.toContain(secret);
    expect(raw).not.toContain(credential.login);
    expect(raw).not.toContain(sessionFixture().csrf_token);
  }
});
async function select(label: string, option: string) {
  const input = await screen.findByLabelText((name) => name.startsWith(label), {
    selector: '[role="combobox"]',
  });
  fireEvent.mouseDown(input);
  // AntD keeps closed menus mounted. Use the list owned by this field.
  const choice = await waitFor(() => {
    expect(input.getAttribute("aria-expanded")).toBe("true");
    const list = document.getElementById(input.getAttribute("aria-controls")!);
    const dropdown = list!.closest<HTMLElement>(".ant-select-dropdown")!;
    return within(dropdown).getByText(option, {
      selector: ".ant-select-item-option-content",
    });
  });
  fireEvent.click(choice);
  await waitFor(() => {
    if (input.isConnected)
      expect(input.getAttribute("aria-expanded")).toBe("false");
  });
}
async function expectBlocked(field: "endpoint" | "protocol") {
  const before = settingsReads();
  fireEvent.click(namedButton(/presets\.generate$/));
  await waitFor(() => {
    const item = document.getElementById(field)?.closest(".ant-form-item");
    expect(item?.classList.contains("ant-form-item-has-error")).toBe(true);
  });
  expect(settingsReads()).toBe(before);
}
// Several full AntD interactions take >5s in jsdom's style/role traversal.
// This suite's budget does not change request timeouts or other tests.
describe(
  "connection form production component lifecycle",
  { timeout: 15_000 },
  () => {
    it("offers service setup only once the local proxy stops and leaves without sending the password", async () => {
      proxyRunning = true;
      passwordReply = savedPassword;
      const mounted = mount();
      await ready();
      expect(screen.getByText("users.running")).toBeTruthy();
      expect(
        screen.queryByRole("link", { name: "connections.openService" }),
      ).toBeNull();
      proxyRunning = false;
      fireEvent.click(namedButton("users.refresh"));
      await ready();
      expect(screen.getByText("users.proxyNotStarted")).toBeTruthy();
      expect(passwordField().value).toBe(secret);
      expect(passwordReads).toEqual([`/proxy/credentials/${POOL}/secret`]);
      const action = screen.getByRole("link", {
        name: "connections.openService",
      });
      expect(action.getAttribute("href")).toBe("/service");
      fireEvent.click(action);
      expect(mounted.close).toHaveBeenCalledTimes(1);
      expect(passwordField().value).toBe("");
      expect(clipboard).not.toHaveBeenCalled();
      expect(startDownload).not.toHaveBeenCalled();
    });

    it("submits the body form from the fixed footer and keeps close/credential guards", async () => {
      const mounted = mount(secret);
      await ready();
      expect(
        screen.queryByRole("link", { name: "connections.openService" }),
      ).toBeNull();
      expect(screen.getByText("users.secretWarning")).toBeTruthy();
      expect(screen.queryByText("presets.catalogRevision")).toBeNull();
      expect(screen.queryByLabelText("presets.host")).toBeNull();
      expect(
        namedButton(/connections.advancedDevice/).getAttribute("aria-expanded"),
      ).toBe("false");
      const generate = namedButton(/presets\.generate$/) as HTMLButtonElement;
      const body = document.querySelector(".connection-modal-body")!;
      const footer = document.querySelector<HTMLElement>(".ant-modal-footer")!;
      expect(generate.form).not.toBeNull();
      expect(body.contains(generate.form)).toBe(true);
      expect(body.contains(generate)).toBe(false);
      expect(footer.contains(generate)).toBe(true);
      expect(generate.form!.id).toBe(generate.getAttribute("form"));
      expect(settingsReads()).toBe(1);
      fireEvent.click(generate);
      await waitFor(() => expect(settingsReads()).toBe(2));
      await ready();
      expect(clipboard).not.toHaveBeenCalled();
      fireEvent.click(namedButton("connections.copyAuthenticatedUrl"));
      expect(clipboard).toHaveBeenCalledExactlyOnceWith(
        `http://${credential.login}:${secret}@proxy.example:8080`,
      );
      fireEvent.click(
        within(footer).getByRole("button", { name: "users.secretClose" }),
      );
      expect(mounted.close).toHaveBeenCalledTimes(1);
      expect(passwordField().value).toBe("");
      expect(localStorage.length).toBe(1);
      mounted.update({ credential: { ...credential, revoked: true } });
      expect(generate.disabled).toBe(true);
      expect(clipboard).toHaveBeenCalledTimes(1);
    });

    it("downloads only public diagnostic fields even from a password-bearing preview", async () => {
      mount(secret);
      await ready();
      expect(passwordField().value).toBe(secret);
      fireEvent.click(namedButton(/connections.diagnostic$/));
      const download = await waitFor(() =>
        namedButton("connections.downloadDiagnostic"),
      );
      expect(screen.getByText("connections.diagnosticMetadata")).toBeTruthy();
      const command = screen.getByLabelText(
        "connections.diagnosticCommand",
      ).textContent;
      expect(command).toContain("--allow-plaintext");
      expect(command).not.toContain(secret);
      expect(createObjectUrl).not.toHaveBeenCalled();
      const before = reads.slice();
      fireEvent.click(download);
      expect(createObjectUrl).toHaveBeenCalledTimes(1);
      const file = createObjectUrl.mock.calls[0][0];
      expect(file.type).toBe("application/json;charset=utf-8");
      const reader = new FileReader();
      reader.readAsText(file);
      await waitFor(() => expect(reader.readyState).toBe(FileReader.DONE));
      expect(JSON.parse(String(reader.result))).toEqual({
        format_version: 1,
        protocol: "http",
        host: "proxy.example",
        port: 8080,
        username: credential.login,
        operation: "connect",
      });
      expect(startDownload).toHaveBeenCalledTimes(1);
      expect(document.querySelector("a[download]")).toBeNull();
      expect(reads).toEqual(before);
      expect(clipboard).not.toHaveBeenCalled();
    });

    it("expires only the diagnostic preview using a monotonic deadline without reading again", async () => {
      mount(secret);
      await ready();
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
      let monotonic = 1000;
      vi.spyOn(performance, "now").mockImplementation(() => monotonic);
      await act(async () => {
        fireEvent.click(namedButton(/presets\.generate$/));
        await vi.advanceTimersByTimeAsync(0);
      });
      await act(async () => {
        fireEvent.click(namedButton(/connections.diagnostic$/));
        await vi.advanceTimersByTimeAsync(0);
      });
      const button = namedButton("connections.downloadDiagnostic");
      expect(button.hasAttribute("disabled")).toBe(false);
      const before = reads.slice();
      monotonic += DIAGNOSTIC_PREVIEW_MS + 1;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(DIAGNOSTIC_PREVIEW_MS + 1);
      });
      expect(button.hasAttribute("disabled")).toBe(true);
      expect(screen.getByText("connections.diagnosticExpired")).toBeTruthy();
      fireEvent.click(button);
      expect(createObjectUrl).not.toHaveBeenCalled();
      expect(reads).toEqual(before);
      expect(
        namedButton("connections.downloadAuthenticatedUrl"),
      ).toHaveProperty("disabled", false);
    });

    it("removes the old diagnostic preview when the credential changes", async () => {
      const mounted = mount(secret);
      await ready();
      fireEvent.click(namedButton(/connections.diagnostic$/));
      const old = await waitFor(() =>
        namedButton("connections.downloadDiagnostic"),
      );
      mounted.update({ credential: { ...credential, id: outside } });
      expect(old.isConnected).toBe(false);
      expect(
        screen.queryByRole("button", {
          name: "connections.downloadDiagnostic",
        }),
      ).toBeNull();
      expect(passwordField().value).toBe("");
      fireEvent.click(old);
      expect(createObjectUrl).not.toHaveBeenCalled();
    });

    it("blocks exports for invalid credentials, parent reads and a session change before React renders", async () => {
      const mounted = mount(secret);
      await ready();
      fireEvent.click(namedButton(/connections.diagnostic$/));
      const diagnostic = await waitFor(() =>
        namedButton("connections.downloadDiagnostic"),
      );
      const copy = namedButton("connections.copyAuthenticatedUrl");
      const download = namedButton("connections.downloadAuthenticatedUrl");
      const before = reads.slice();
      for (const changed of [
        { user: { ...user, active: false }, credential },
        { user, credential: { ...credential, revoked: true } },
        { user, credential: { ...credential, user_id: outside } },
        { user, credential, readBlocked: true },
      ]) {
        mounted.update(changed);
        for (const button of [copy, download, diagnostic]) {
          expect(button.isConnected).toBe(true);
          expect(button).toHaveProperty("disabled", true);
          fireEvent.click(button);
        }
      }
      expect(createObjectUrl).not.toHaveBeenCalled();
      expect(clipboard).not.toHaveBeenCalled();
      expect(reads).toEqual(before);
      mounted.update({ readBlocked: false });
      await ready();
      fireEvent.click(namedButton(/connections.diagnostic$/));
      const actions = [
        await waitFor(() => namedButton("connections.downloadDiagnostic")),
        namedButton("connections.copyAuthenticatedUrl"),
        namedButton("connections.downloadAuthenticatedUrl"),
        namedButton("connections.copyExample"),
        screen.getByLabelText("connections.copyPassword", {
          selector: "button",
        }),
      ];
      for (const action of actions)
        expect(action).toHaveProperty("disabled", false);
      // The old enabled controls must check the controller's new generation.
      await act(async () => {
        const checked = mounted.recheck();
        for (const action of actions) fireEvent.click(action);
        await checked;
      });
      expect(createObjectUrl).not.toHaveBeenCalled();
      expect(clipboard).not.toHaveBeenCalled();
    });

    it("releases credential URLs on handoff failure, after download or on unmount without reissuing secrets", async () => {
      const mounted = mount(secret);
      await ready();
      const download = namedButton("connections.downloadAuthenticatedUrl");
      expect(screen.getByText("connections.downloadWarning")).toBeTruthy();
      expect(passwordField().value).toBe(secret);
      expect(createObjectUrl).not.toHaveBeenCalled();
      const before = reads.slice();
      createObjectUrl.mockImplementationOnce(() => {
        throw new Error("fixture browser cannot create a download");
      });
      fireEvent.click(download);
      expect(screen.getByText("connections.downloadFailed")).toBeTruthy();
      expect(screen.queryByText("connections.downloadRequested")).toBeNull();
      expect(startDownload).not.toHaveBeenCalled();
      startDownload.mockImplementationOnce(() => {
        throw new Error("fixture browser rejects the download handoff");
      });
      fireEvent.click(download);
      expect(screen.getByText("connections.downloadFailed")).toBeTruthy();
      expect(revokeObjectUrl).toHaveBeenCalledWith(
        "blob:https://localhost/export-1",
      );
      expect(document.querySelector("a[download]")).toBeNull();
      fireEvent.click(download);
      expect(screen.getByText("connections.downloadRequested")).toBeTruthy();
      expect(startDownload).toHaveBeenCalledTimes(2);
      expect(screen.queryByText("connections.copied")).toBeNull();
      expect(createObjectUrl.mock.lastCall![0].type).toBe(
        "text/plain;charset=utf-8",
      );
      expect(document.querySelector("a[download]")).toBeNull();
      expect(revokeObjectUrl).not.toHaveBeenCalledWith(
        "blob:https://localhost/export-2",
      );
      await waitFor(
        () =>
          expect(revokeObjectUrl).toHaveBeenCalledWith(
            "blob:https://localhost/export-2",
          ),
        { timeout: 1_500 },
      );
      fireEvent.click(download);
      expect(revokeObjectUrl).not.toHaveBeenCalledWith(
        "blob:https://localhost/export-3",
      );
      mounted.unmount();
      expect(revokeObjectUrl).toHaveBeenCalledWith(
        "blob:https://localhost/export-3",
      );
      expect(reads).toEqual(before);
      expect(clipboard).not.toHaveBeenCalled();
    });

    it("opens advanced routing without selecting a rule and clears derived values when returning to basic routing", async () => {
      mount();
      await ready();
      await select("presets.route", "connections.advancedRouting");
      const derived = await screen.findByRole("combobox", {
        name: "connections.derivedRoute",
      });
      expect(
        derived
          .closest(".ant-select")!
          .querySelector(".ant-select-content-has-value"),
      ).toBeNull();
      await select("connections.derivedRoute", "presets.route.session");
      fireEvent.change(
        await screen.findByLabelText("connections.derivedValue"),
        {
          target: { value: "my_session" },
        },
      );
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText(`${credential.login}-session-my_session`);
      await select("presets.route", "presets.route.default");
      expect(screen.queryByLabelText("connections.derivedValue")).toBeNull();
      expect(screen.queryByText("presets.endpoint")).toBeNull();
      await select("presets.route", "connections.advancedRouting");
      await select("connections.derivedRoute", "presets.route.session");
      expect(
        (screen.getByLabelText("connections.derivedValue") as HTMLInputElement)
          .value,
      ).toBe("");
    });

    it("preserves compatible operations and explicit presets, requiring a deliberate choice for incompatible changes", async () => {
      mount();
      await ready();
      await select("presets.operation", "presets.http_forward");
      await select("connections.selectEndpoint", "https://proxy.example:8080");
      const operation = () =>
        screen.getByLabelText("presets.operation").closest(".ant-select")!
          .textContent;
      expect(operation()).toContain("presets.http_forward");
      fireEvent.click(namedButton(/connections.advancedDevice/));
      await select("presets.device", "windows");
      await select("connections.selectEndpoint", "socks5://proxy.example:8080");
      expect(operation()).toContain("presets.socks5_connect");
      expect(namedButton(/connections.advancedDevice/).textContent).toContain(
        "windows",
      );
      await select("presets.operation", "presets.socks5_udp");
      expect(
        screen.getByText("connections.deviceOperationConflict"),
      ).toBeTruthy();
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText("presets.unknownPolicy");
      expect(screen.queryByText("presets.endpoint")).toBeNull();
      fireEvent.click(namedButton("connections.reviewDevice"));
      await select("presets.device", "presets.automatic");
      expect(
        screen.queryByText("connections.deviceOperationConflict"),
      ).toBeNull();
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText("presets.endpoint");
      expect(
        screen.queryByText(`${credential.login}-device-windows`),
      ).toBeNull();
      fireEvent.click(namedButton(/connections.diagnostic$/));
      await screen.findByText("connections.diagnosticUnsupported");
      expect(
        screen.queryByRole("button", {
          name: "connections.downloadDiagnostic",
        }),
      ).toBeNull();
      expect(createObjectUrl).not.toHaveBeenCalled();
    });

    it("retains an address after refresh but invalidates a reused endpoint key until explicit selection", async () => {
      mount();
      await ready();
      await select("presets.operation", "presets.http_forward");
      fireEvent.click(namedButton(/connections.advancedDevice/));
      await select("presets.device", "windows");
      publicAddress = "changed.example:9090";
      fireEvent.click(namedButton("users.refresh"));
      await screen.findByText("connections.endpointChanged");
      expect((document.getElementById("host") as HTMLInputElement).value).toBe(
        "proxy.example",
      );
      expect((document.getElementById("port") as HTMLInputElement).value).toBe(
        "8080",
      );
      expect(
        screen
          .getByRole("combobox", { name: /^connections\.selectEndpoint/ })
          .closest(".ant-select")!
          .querySelector(".ant-select-content-has-value"),
      ).toBeNull();
      expect(
        screen
          .getByRole("combobox", { name: "presets.operation" })
          .closest(".ant-select")!.textContent,
      ).toContain("presets.http_forward");
      expect(namedButton(/connections.advancedDevice/).textContent).toContain(
        "windows",
      );
      await expectBlocked("endpoint");
      await select("connections.selectEndpoint", "http://changed.example:9090");
      expect(screen.queryByText("connections.endpointChanged")).toBeNull();
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText("http://changed.example:9090", {
        selector: "code",
      });
      expect(
        screen.getByText(`${credential.login}-device-windows`, {
          selector: "code",
        }),
      ).toBeTruthy();
    });

    it.each(["endpoint", "protocol"] as const)(
      "requires a new choice when the saved %s is no longer valid on reopen",
      async (field) => {
        const scope = {
          administrator: sessionFixture().administrator.id,
          node: NODE,
          user: USER,
          credential: credential.id,
        };
        writeConnectionDraft(scope, {
          endpoint: "0:socks5",
          host: "proxy.example",
          port: "8080",
          protocol: "socks5",
        });
        if (field === "endpoint") publicAddress = "changed.example:9090";
        const mounted = mount();
        if (field === "protocol")
          mounted.update({ user: { ...user, protocols: ["http"] } });
        await screen.findByText("connections.endpointChanged");
        await ready();
        expect(screen.getByLabelText("presets.host")).toHaveProperty(
          "value",
          "proxy.example",
        );
        expect(screen.getByLabelText("presets.port")).toHaveProperty(
          "value",
          "8080",
        );
        await expectBlocked(field);
        expect(screen.queryByText("presets.endpoint")).toBeNull();
      },
    );

    it("does not report an atomic running state when policy and endpoint observations disagree", async () => {
      endpointDelay = Promise.resolve(
        jsonResponse(endpointSettings(NODE, true)),
      );
      mount();
      await ready();
      expect(screen.getByText("connections.stateChanged")).toBeTruthy();
      expect(screen.queryByText("users.proxyNotStarted")).toBeNull();
      expect(screen.queryByText("users.running")).toBeNull();
      expect(
        screen.queryByRole("link", { name: "connections.openService" }),
      ).toBeNull();
    });

    it("warns when browser storage rejects a preference but still generates a checked connection", async () => {
      vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
        throw new DOMException("Full", "QuotaExceededError");
      });
      mount();
      await ready();
      await screen.findByText("users.passwordNotSaved");
      expect(passwordField().value).toBe("");
      await select("connections.selectEndpoint", "https://proxy.example:8080");
      await screen.findByText("connections.rememberFailed");
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText("https://proxy.example:8080", {
        selector: "code",
      });
      expect(localStorage.length).toBe(0);
      expect(passwordReads).toEqual([`/proxy/credentials/${POOL}/secret`]);
      expect(
        namedButton("connections.downloadAuthenticatedUrl"),
      ).toHaveProperty("disabled", true);
    });

    it("keeps every grant available when optional names are bounded, then clears revoked routing on refresh", async () => {
      permission.legacy_allowed = false;
      mount();
      await ready();
      expect(
        screen
          .getByRole("combobox", { name: "presets.route" })
          .closest(".ant-select")!
          .querySelector(".ant-select-content-has-value"),
      ).toBeNull();
      await select("presets.route", "presets.route.exit");
      await select(
        "connections.exitValue",
        `${outside} · connections.nameNotRead`,
      );
      fireEvent.click(namedButton("connections.readNames"));
      await waitFor(() =>
        expect(
          namedButton("connections.readNames").hasAttribute("disabled"),
        ).toBe(false),
      );
      // Loading a page neither drops the outside-page ID nor changes selection.
      expect(
        screen
          .getByRole("combobox", { name: "connections.exitValue" })
          .closest(".ant-select")!.textContent,
      ).toContain(outside);
      await select(
        "connections.exitValue",
        `Named exit · 192.0.2.1 · resources.draining · ${NODE}`,
      );
      permission = { ...permission, exits: [], pools: [] };
      revision = "8";
      fireEvent.click(namedButton(/presets\.generate$/));
      await screen.findByText("presets.unknownPolicy");
      expect(screen.queryByText("presets.endpoint")).toBeNull();
      fireEvent.click(namedButton("users.refresh"));
      await screen.findByText("presets.noRoutes");
      expect(screen.queryByLabelText("connections.exitValue")).toBeNull();
      expect(namedButton(/presets\.generate$/).hasAttribute("disabled")).toBe(
        true,
      );
      expect(clipboard).not.toHaveBeenCalled();
    });

    it("aborts pending observations and releases parent busy state on unmount, even when the transport responds late", async () => {
      const { promise, resolve: release } = Promise.withResolvers<Response>();
      endpointDelay = promise;
      const rendered = mount(secret);
      await waitFor(() => expect(endpointSignal).not.toBeNull());
      rendered.unmount();
      expect(endpointSignal!.aborted).toBe(true);
      release(jsonResponse({ ...settingsFixture(NODE), listeners: [] }));
      await Promise.resolve();
      expect(rendered.onBusy).toHaveBeenLastCalledWith(false);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(clipboard).not.toHaveBeenCalled();
    });
  },
);
