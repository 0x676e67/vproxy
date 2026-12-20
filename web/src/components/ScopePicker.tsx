import { Alert, Button, Select, Space, Typography } from "antd";
import { useCallback } from "react";
import CursorPager, { useCursorPages } from "./CursorPager";
import { errorMessage } from "../api/messages";
import { TARGET_PAGE_SIZE, type Target } from "../api/targets";
import { useMessages } from "../hooks/useMessages";
import { useSessionRead } from "../hooks/useSessionRead";

/** Fetch one local registry page, never every remote node or a per-card poll. */
export default function ScopePicker({
  value,
  onChange,
  disabled,
  selected,
}: {
  value: string | null;
  onChange: (id: string | null) => void;
  disabled: boolean;
  selected: Target | null;
}) {
  const { t } = useMessages();
  const pages = useCursorPages();
  const { cursor } = pages;
  const {
    value: page,
    loading,
    error,
    refresh,
  } = useSessionRead(
    useCallback(
      (client, signal) =>
        client.targets({ after: cursor, limit: TARGET_PAGE_SIZE }, signal),
      [cursor],
    ),
    { retain: "loading" },
  );
  const targets = page?.items ?? [];
  const options = [
    { value: "local", label: t("control.localScope") },
    ...targets.map((target) => ({
      value: target.node_id,
      label: `${target.name} · ${target.node_id}`,
    })),
  ];
  if (value && !targets.some((item) => item.node_id === value))
    options.push({
      value,
      label: selected?.name ? `${selected.name} · ${value}` : value,
    });
  return (
    <Space orientation="vertical" className="full-width">
      <div className="management-scope-bar">
        <Typography.Text strong>{t("control.scope")}</Typography.Text>
        <Select
          className="managed-scope"
          aria-label={t("control.scope")}
          value={value ?? "local"}
          options={options}
          loading={loading}
          disabled={disabled}
          onChange={(id) => onChange(id === "local" ? null : id)}
        />
        {(pages.page > 1 || page?.next_cursor) && (
          <CursorPager
            pages={pages}
            next={page?.next_cursor}
            disabled={loading || disabled}
            showPage={false}
          />
        )}
      </div>
      {error && (
        <Alert
          type="warning"
          title={t(
            error.kind === "network" ? "nodes.loadFailed" : errorMessage(error),
          )}
          action={<Button onClick={refresh}>{t("api.retry")}</Button>}
        />
      )}
    </Space>
  );
}
