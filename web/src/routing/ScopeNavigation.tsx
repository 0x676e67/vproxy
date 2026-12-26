import { history, Link, useIntl, useLocation, useNavigate } from "@umijs/max";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import { checkedScopeHref, menuScopeHref } from "./scope";

/** New pages start at their heading; query changes and browser Back/Forward
 * retain their own position instead of being treated as a new menu visit. */
export function PageScrollReset({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const previous = useRef(pathname);
  useLayoutEffect(() => {
    // Umi passes no navigationType to Router, whose hook always reports POP.
    if (previous.current !== pathname && history.action !== "POP")
      window.scrollTo({ top: 0, left: 0, behavior: "instant" });
    previous.current = pathname;
  }, [pathname]);
  return children;
}

/** Use the Router already owned by ProLayout; never create a second context. */
export function ScopeMenuLink({
  path,
  children,
  onNavigate,
  label,
  messageId,
  // ProLayout's collapsed menu attaches tooltip events and a ref to its child.
  ...tooltipProps
}: {
  path: string | undefined;
  children: ReactNode;
  onNavigate?: () => void;
  label?: string;
  messageId?: string;
}) {
  const intl = useIntl();
  const location = useLocation();
  const href = menuScopeHref(path, location);
  return href === null ? (
    <span {...tooltipProps} aria-disabled="true">
      {children}
    </span>
  ) : (
    <Link
      {...tooltipProps}
      to={href}
      aria-current={path === location.pathname ? "page" : undefined}
      aria-label={
        messageId
          ? intl.formatMessage({ id: messageId, defaultMessage: label })
          : label
      }
      onClick={(event) => {
        if (
          event.button === 0 &&
          !event.metaKey &&
          !event.ctrlKey &&
          !event.shiftKey &&
          !event.altKey
        )
          onNavigate?.();
      }}
    >
      {children}
    </Link>
  );
}

/** Pickers commit to history; back/forward and copied links use the same parser.
 * Only reviewed fixed routes and allowlisted queries can reach navigate.
 */
export function useScopeNavigation() {
  const navigate = useNavigate();
  const location = useLocation();
  return (href: string) => {
    const checked = checkedScopeHref(href);
    if (checked !== location.pathname + location.search)
      return navigate(checked);
  };
}
