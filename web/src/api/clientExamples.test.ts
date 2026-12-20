import { describe, expect, it } from "vitest";
import { connectionUsername } from "./connection";
import { clientExamples, type ClientExamples } from "./clientExamples";
import { diagnosticProfile } from "./diagnosticProfile";
import type { ConnectionExport } from "./endpoints";
import { ApiError } from "./error";
import { POOL } from "./presets.fixtures";

const login = `vp2_${"ab".repeat(16)}`;
const input: ConnectionExport = {
  protocol: "http",
  host: "proxy.example",
  port: 8080,
  username: login,
  operation: "http_connect",
};
const supported = (result: ClientExamples) => {
  expect(result.supported).toBe(true);
  if (!result.supported) throw new Error("expected a supported example");
  return result;
};

describe("client examples and diagnostic profiles", () => {
  it.each(["http", "https", "socks5"] as const)(
    "exports %s CONNECT with an optional password only in the selected recipe",
    (protocol) => {
      const selected: ConnectionExport = {
        ...input,
        protocol,
        operation: protocol === "socks5" ? "socks5_connect" : "http_connect",
      };
      const scheme = protocol === "socks5" ? "socks5h" : protocol;
      const recipe = supported(clientExamples(selected));
      expect(recipe.curl).toContain(`--proxy "${scheme}://proxy.example:8080"`);
      expect(recipe.curl).toContain(`--proxy-user "${login}"`);
      expect(recipe.curl).toContain(
        protocol === "socks5" ? "--socks5-basic" : "--proxy-basic",
      );
      expect(recipe.curl.endsWith('"https://example.com/"')).toBe(true);
      expect(recipe.python).toContain(`"${scheme}://"`);
      expect(recipe.pythonDependency).toBe(
        protocol === "socks5" ? "requests[socks]" : "requests",
      );
      expect(recipe.httpsProxy).toBe(protocol === "https");
      const password = "A".repeat(43);
      const ready = supported(clientExamples(selected, password));
      expect(ready.containsPassword).toBe(true);
      expect(ready.curl).toContain(`--proxy-user "${login}:${password}"`);
      expect(ready.curl).toContain(`--proxy "${scheme}://`);
      expect(ready.curl).not.toMatch(/--insecure|--proxy-insecure/);
      expect(ready.python).toContain(`password = "${password}"`);
      expect(ready.python).not.toContain('getpass("Proxy password: ")');
      expect(ready.python).toContain("verify=True");
      expect(diagnosticProfile(selected)).toStrictEqual({
        format_version: 1,
        protocol,
        host: input.host,
        port: input.port,
        username: login,
        operation: "connect",
      });
    },
  );

  it("preserves bracketed IPv6 and generated extension usernames without shell fragments", () => {
    const username = connectionUsername(
      login,
      { kind: "pool", id: POOL },
      "ios",
    );
    const ipv6 = { ...input, host: "[2001:db8::7]", port: 443, username };
    const result = supported(clientExamples(ipv6));
    expect(diagnosticProfile(ipv6)).toMatchObject({
      host: "2001:db8::7",
      username,
    });
    expect(result.curl).toContain('--proxy "http://[2001:db8::7]:443"');
    expect(result.curl).toContain(`--proxy-user "${username}"`);
    expect(result.python).toContain('"@[2001:db8::7]:443"');
    expect(result.python).toContain(`quote("${username}", safe="")`);
    expect(result.python).toContain('quote(password, safe="")');
  });

  it("exports canonical hosts accepted by the diagnostic CLI", () => {
    for (const [host, canonical] of [
      ["PROXY.EXAMPLE", "proxy.example"],
      ["2001:0DB8:0:0:0:0:0:7", "2001:db8::7"],
      ["::ffff:c000:207", "::ffff:192.0.2.7"],
      ["::ffff:192.0.2.7", "::ffff:192.0.2.7"],
      ["::192.0.2.7", "::c000:207"],
    ])
      expect(diagnosticProfile({ ...input, host })?.host).toBe(canonical);
  });

  it("does not let config files or NO_PROXY silently bypass the selected curl proxy", () => {
    const { curl } = supported(clientExamples(input));
    expect(curl.startsWith("curl --disable ")).toBe(true);
    expect(curl).toContain('--noproxy ""');
    expect(curl).toContain("--connect-timeout 10 --max-time 30");
    expect(curl).not.toMatch(
      /--insecure|--proxy-insecure|--verbose|--trace|\$\{|%[A-Z_]+%/,
    );
    expect(curl).not.toContain(`${login}:`);
    expect(curl).not.toContain("@");
  });

  it("prompts privately in Python, bounds requests and prints only status", () => {
    const { python } = supported(clientExamples(input));
    expect(python).toContain('warnings.simplefilter("error", GetPassWarning)');
    expect(python).toContain('password = getpass("Proxy password: ")');
    expect(python).toContain("session.trust_env = False");
    expect(python).toContain('proxies={"https": proxy}');
    expect(python).toContain("timeout=(10, 20)");
    expect(python).toContain("allow_redirects=False");
    expect(python).toContain("stream=True");
    expect(python).toContain("verify=True");
    expect(python.match(/print\([^\n]+/g)).toEqual([
      "print(response.status_code)",
    ]);
    expect(python).toContain(
      "except (requests.RequestException, GetPassWarning, EOFError):",
    );
    expect(python).toContain("from None");
    expect(python).not.toMatch(
      /verify=False|environ|getenv|input\(|repr\(|str\(error|print\(proxy|print\(password/,
    );
    expect(python.endsWith('finally:\n    password = ""\n    proxy = ""')).toBe(
      true,
    );
  });

  it("explicitly declines BIND, UDP, MASQUE, forward-only and mismatched operations", () => {
    for (const [protocol, operation] of [
      ["http", "http_forward"],
      ["https", "http_forward"],
      ["socks5", "socks5_bind"],
      ["socks5", "socks5_udp"],
      ["masque", "masque_udp"],
      ["http", "socks5_connect"],
      ["socks5", "http_connect"],
    ] as const) {
      const selected = { ...input, protocol, operation };
      expect(diagnosticProfile(selected)).toBeNull();
      expect(clientExamples(selected)).toEqual({
        supported: false,
        reason: "operation_unsupported",
      });
    }
  });

  it("rejects secret-bearing or unknown metadata and unsafe command text", () => {
    for (const extra of [
      { password: "not-an-input" },
      { target: "https://outside.invalid/" },
    ]) {
      const data = { ...input, ...extra };
      expect(() => diagnosticProfile(data)).toThrow(ApiError);
      expect(() => clientExamples(data)).toThrow(ApiError);
    }
    for (const invalid of [
      { username: `${login}";run-command` },
      { username: `${login}-session-$(run-command)` },
      { host: "user:secret@proxy.example" },
      { host: 'proxy.example";run-command' },
      { host: "$(run-command)" },
    ])
      expect(() => clientExamples({ ...input, ...invalid })).toThrow(ApiError);
    expect(() => clientExamples(input, "$(command)")).toThrow(ApiError);
  });
});
