import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { StaticRouter } from "react-router-dom/server";
import { describe, expect, it, vi } from "vitest";
import { useLocation, useNavigate } from "@umijs/max";
import { ScopeMenuLink, useScopeNavigation } from "./ScopeNavigation";

vi.mock("@umijs/max", async () => {
  const umi = await import("../test/umi");
  return { ...umi, useLocation: vi.fn(umi.useLocation), useNavigate: vi.fn() };
});

const target = "A".repeat(22);

describe("scope-aware ProLayout navigation adapter", () => {
  it("carries the peer across scoped links and leaves only Nodes available for invalid input", () => {
    const render = (location: string, path: string) =>
      renderToString(
        createElement(
          StaticRouter,
          { location },
          createElement(ScopeMenuLink, { path, children: "destination" }),
        ),
      );
    expect(render(`/users?target=${target}`, "/resources")).toContain(
      `href="/resources?target=${target}"`,
    );
    expect(
      render(`/alerts?view=history&target=${target}`, "/service"),
    ).toContain('href="/service"');
    expect(render(`/users?target=${target}`, "/logs")).toContain(
      'href="/logs"',
    );
    expect(render("/users?target=", "/users")).toContain(
      'aria-disabled="true"',
    );
    expect(render("/users?target=", "/resources")).not.toContain("href=");
    expect(render("/users?target=", "/service")).not.toContain("href=");
    expect(render("/users?target=", "/nodes")).toContain('href="/nodes"');
  });

  it("pushes only changed, valid locations and propagates a failed handoff", async () => {
    const failure = new Error("navigation rejected");
    const navigate = vi.fn(() => Promise.reject(failure));
    vi.mocked(useNavigate).mockReturnValueOnce(navigate);
    vi.mocked(useLocation).mockReturnValueOnce({
      pathname: "/users",
      search: `?target=${target}`,
      hash: "",
      state: null,
      key: "fixture",
    });
    const select = useScopeNavigation();
    select(`/users?target=${target}`);
    expect(() => select("/users?target=")).toThrow();
    expect(() => select("https://outside.invalid")).toThrow();
    await expect(select("/users")).rejects.toBe(failure);
    expect(navigate).toHaveBeenCalledExactlyOnceWith("/users");
  });
});
