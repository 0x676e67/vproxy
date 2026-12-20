// @vitest-environment jsdom
import { lazy } from "react";
import { renderClient } from "@umijs/renderer-react";
import { createHashHistory } from "history";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, useLocation, useNavigate } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { PageScrollReset, ScopeMenuLink } from "./ScopeNavigation";

vi.mock("@umijs/max", async () => {
  const router = await import("react-router-dom");
  return {
    Link: router.Link,
    useLocation: router.useLocation,
    useNavigate: router.useNavigate,
    useNavigationType: router.useNavigationType,
    useIntl: () => ({
      formatMessage: ({ defaultMessage }: { defaultMessage?: string }) =>
        defaultMessage,
    }),
  };
});
it("closes mobile navigation for an ordinary page visit, not a modified new-tab click", () => {
  const close = vi.fn();
  render(
    <MemoryRouter>
      <ScopeMenuLink
        path="/users"
        label="Proxy users"
        messageId="menu.users"
        onNavigate={close}
      >
        <span aria-hidden>team</span>
      </ScopeMenuLink>
    </MemoryRouter>,
  );
  const link = screen.getByRole("link", { name: "Proxy users" });
  fireEvent.click(link, { ctrlKey: true });
  expect(close).not.toHaveBeenCalled();
  fireEvent.click(link);
  expect(close).toHaveBeenCalledTimes(1);
});
it("starts a new page at the top without overriding query changes or Back navigation", () => {
  const scroll = vi.spyOn(window, "scrollTo").mockImplementation(() => {});
  function Host() {
    const navigate = useNavigate();
    return (
      <PageScrollReset>
        <button onClick={() => navigate("/users")}>Users</button>
        <button onClick={() => navigate("/users?target=one")}>Scope</button>
        <button onClick={() => navigate("/traffic")}>Traffic</button>
        <button onClick={() => navigate(-1)}>Back</button>
      </PageScrollReset>
    );
  }
  render(
    <MemoryRouter initialEntries={["/nodes"]}>
      <Host />
    </MemoryRouter>,
  );
  expect(scroll).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Users"));
  expect(scroll).toHaveBeenCalledTimes(1);
  expect(scroll).toHaveBeenLastCalledWith({
    top: 0,
    left: 0,
    behavior: "instant",
  });
  fireEvent.click(screen.getByText("Scope"));
  expect(scroll).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText("Traffic"));
  expect(scroll).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByText("Back"));
  expect(scroll).toHaveBeenCalledTimes(2);
});

it("loads actual Umi routes and keeps the selected node across hash links and browser history", async () => {
  function LocationProbe() {
    const { pathname, search } = useLocation();
    return (
      <section>
        {pathname + search}
        <ScopeMenuLink path="/resources">Resources</ScopeMenuLink>
      </section>
    );
  }
  const target = "-" + "A".repeat(21);
  const users = "/users?target=" + target;
  const resources = "/resources?target=" + target;
  window.history.replaceState(null, "", "#" + users);
  const history = createHashHistory({ window });
  const Browser = renderClient({
    routes: {
      users: { id: "users", path: "/users" },
      resources: { id: "resources", path: "/resources" },
    },
    routeComponents: {
      users: lazy(async () => ({ default: LocationProbe })),
      resources: LocationProbe,
    },
    history,
    rootElement: {} as HTMLElement,
    components: true,
    pluginManager: {
      applyPlugins: ({ initialValue }: { initialValue?: unknown }) =>
        initialValue,
    },
    __INTERNAL_DO_NOT_USE_OR_YOU_WILL_BE_FIRED: { pureApp: true },
  });
  if (!Browser) throw new Error("Umi did not return its browser component");
  render(<Browser />);
  await screen.findByText(users);
  const link = screen.getByRole("link", { name: "Resources" });
  expect(link.getAttribute("href")).toBe("#" + resources);
  fireEvent.click(link);
  await screen.findByText(resources);
  expect(window.location.hash).toBe("#" + resources);
  const changed = "/resources?target=" + "A".repeat(22);
  act(() => history.replace(changed));
  await screen.findByText(changed);

  for (const [navigate, expected] of [
    [history.back, users],
    [history.forward, changed],
  ] as const) {
    await act(async () => {
      const popped = new Promise<void>((resolve) =>
        window.addEventListener("popstate", () => resolve(), { once: true }),
      );
      navigate();
      await popped;
    });
    expect(screen.getByText(expected)).toBeTruthy();
    expect(window.location.hash).toBe("#" + expected);
  }
});
