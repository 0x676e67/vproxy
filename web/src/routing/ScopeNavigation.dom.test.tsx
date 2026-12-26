// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { history } from "@umijs/max";
import { MemoryRouter, Router } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { PageScrollReset, ScopeMenuLink } from "./ScopeNavigation";

vi.mock("@umijs/max", async () => {
  const router = await import("react-router-dom");
  return {
    Link: router.Link,
    useLocation: router.useLocation,
    useNavigate: router.useNavigate,
    history: (await import("history")).createMemoryHistory({
      initialEntries: ["/nodes"],
    }),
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
  expect(link.getAttribute("aria-current")).toBe("page");
});
it("starts a new page at the top without overriding query changes or Back navigation", () => {
  const scroll = vi.spyOn(window, "scrollTo").mockImplementation(() => {});
  // Like Umi's renderer, pass location and navigator without navigationType.
  const page = () => (
    <Router location={history.location} navigator={history}>
      <PageScrollReset>{history.location.pathname}</PageScrollReset>
    </Router>
  );
  const { rerender } = render(page());
  expect(scroll).not.toHaveBeenCalled();
  history.push("/users");
  rerender(page());
  expect(scroll).toHaveBeenCalledTimes(1);
  expect(scroll).toHaveBeenLastCalledWith({
    top: 0,
    left: 0,
    behavior: "instant",
  });
  history.push("/users?target=one");
  rerender(page());
  expect(scroll).toHaveBeenCalledTimes(1);
  history.push("/traffic");
  rerender(page());
  expect(scroll).toHaveBeenCalledTimes(2);
  history.back();
  rerender(page());
  history.forward();
  rerender(page());
  expect(scroll).toHaveBeenCalledTimes(2);
});
