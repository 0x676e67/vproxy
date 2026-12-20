import { Button, Space, Typography } from "antd";
import { useCallback, useState, type ReactNode } from "react";
import { useMessages } from "../hooks/useMessages";

/** The first page has no cursor. Each subsequent page keeps the server's opaque token. */
export function useCursorPages() {
  const [cursors, setCursors] = useState<string[]>([]);
  const reset = useCallback(() => setCursors([]), []);
  return {
    cursor: cursors.at(-1),
    page: cursors.length + 1,
    reset,
    back: () => setCursors((stack) => stack.slice(0, -1)),
    advance: (cursor: string) => setCursors((stack) => [...stack, cursor]),
  };
}

export default function CursorPager({
  pages,
  next,
  disabled,
  beforeChange,
  showPage = true,
  leading,
  children,
}: {
  pages: ReturnType<typeof useCursorPages>;
  next: string | null | undefined;
  disabled: boolean;
  beforeChange?: () => boolean | void;
  showPage?: boolean;
  leading?: ReactNode;
  children?: ReactNode;
}) {
  const { t } = useMessages();
  return (
    <Space wrap>
      {leading}
      <Button
        disabled={disabled || pages.page === 1}
        onClick={() => {
          if (beforeChange?.() !== false) pages.back();
        }}
      >
        {t("users.previous")}
      </Button>
      {showPage && (
        <Typography.Text>
          {t("users.page", { page: pages.page })}
        </Typography.Text>
      )}
      <Button
        disabled={disabled || !next}
        onClick={() => {
          if (next && beforeChange?.() !== false) pages.advance(next);
        }}
      >
        {t("users.next")}
      </Button>
      {children}
    </Space>
  );
}
