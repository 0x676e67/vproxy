import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { StaticRouter } from "react-router-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import UsersPage from "../pages/Users";
import ResourcesPage from "../pages/Resources";
import TrafficPage from "../pages/Traffic";
import AlertsPage from "../pages/Alerts";
import LogsPage from "../pages/Logs";

const management = vi.hoisted(() =>
  vi.fn(() => {
    throw new Error("management workspace mounted");
  }),
);
vi.mock("../auth/context", () => ({ useManagement: management }));
vi.mock("../hooks/useMessages", () => ({
  useMessages: () => ({ t: (id: string) => id }),
}));
vi.mock("@umijs/max", () => import("../test/umi"));
afterEach(() => management.mockClear());

describe("invalid URL scope workspace boundary", () => {
  it("does not mount management work for rejected queries", () => {
    for (const [pathname, Page] of [
      ["/users", UsersPage],
      ["/resources", ResourcesPage],
      ["/traffic", TrafficPage],
      ["/alerts", AlertsPage],
      ["/logs", LogsPage],
    ] as const) {
      const render = (search: string) =>
        renderToString(
          createElement(
            StaticRouter,
            { location: pathname + search },
            createElement(Page),
          ),
        );
      const html = render("?target=");
      expect(html).toContain("control.invalidScope");
      expect(html).toContain('href="/nodes"');
      expect(management).not.toHaveBeenCalled();
      // The guard is real: a valid location proceeds to the protected workspace.
      expect(() => render("")).toThrow("management workspace mounted");
      expect(management).toHaveBeenCalled();
      management.mockClear();
    }
  });
});
