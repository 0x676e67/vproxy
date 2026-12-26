import { Alert, Button, Flex, Radio, Typography } from "antd";
import { useEffect, useRef } from "react";
import type { Query, ReadResult, Schema } from "../../api/contract";
import DataTable from "../../components/DataTable";
import { useMessages } from "../../hooks/useMessages";
import { LogTime } from "./LogTools";
import SourceNetwork from "./SourceNetwork";

const quickFilters = [
  "all",
  "tls_failed_gte_2",
  "invalid_credentials_gte_2",
  "verified_count_0",
  "tls_failed_and_authentication_required",
] as const;

export type QuickFilter = (typeof quickFilters)[number];

export function filterSources(
  items: Schema<"AccessSummary">[],
  filter: QuickFilter,
) {
  if (filter === "all") return items;
  return items.filter(({ outcomes, verified_count }) => {
    const has = (result: Schema<"AccessOutcome">, minimum = 1) =>
      outcomes.some(
        ({ outcome, count }) => outcome === result && Number(count) >= minimum,
      );
    switch (filter) {
      case "tls_failed_gte_2":
        return has("tls_failed", 2);
      case "invalid_credentials_gte_2":
        return has("invalid_credentials", 2);
      case "verified_count_0":
        return verified_count === "0";
      case "tls_failed_and_authentication_required":
        return has("tls_failed") && has("authentication_required");
    }
  });
}

export default function AccessSummary({
  page,
  filter,
  setFilter,
  hidden,
  disabled,
  inspect,
}: {
  page: ReadResult<"/logs/access/summary"> & {
    query: Query<"/logs/access/summary">;
  };
  filter: QuickFilter;
  setFilter: (filter: QuickFilter) => void;
  hidden: boolean;
  disabled: boolean;
  inspect: (ip: string) => void;
}) {
  const { t } = useMessages();
  const { has_outcome } = page.query;
  const origin = useRef<HTMLElement | null>(null);
  // Keep the table mounted so returning restores the local page and IP button.
  useEffect(() => {
    if (!hidden && origin.current) {
      origin.current.focus();
      origin.current = null;
    }
  }, [hidden]);
  const gap = page.truncated && (
    <Alert showIcon type="warning" title={t("logs.summaryGap")} />
  );
  if (!page.items.length && gap && filter === "all") return gap;

  return (
    <div hidden={hidden}>
      <Flex vertical gap={12}>
        {(page.items.length > 0 || filter !== "all") && (
          <Radio.Group
            aria-label={t("logs.quickFilters")}
            disabled={disabled}
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            options={quickFilters.map((value) => ({
              value,
              label: t(`logs.quick.${value}`),
            }))}
          />
        )}
        {page.items.length > 0 && (
          <Typography.Text type="secondary" role="status">
            {t("logs.summaryScope", { count: page.items.length })}{" "}
            {has_outcome &&
              t("logs.summaryResult", {
                result: t(`logs.result.${has_outcome}`),
              })}{" "}
            {t("logs.sharedIp")}
          </Typography.Text>
        )}
        {gap}
        <DataTable
          key={filter}
          className="log-summary"
          size="small"
          tableLayout="fixed"
          rowKey="source_ip"
          dataSource={page.items}
          pagination={{
            defaultPageSize: 20,
            pageSizeOptions: [20, 50, 100],
            showSizeChanger: true,
            simple: true,
            hideOnSinglePage: true,
          }}
          locale={{
            emptyText: t(filter === "all" ? "logs.noSources" : "logs.noMatch"),
          }}
          columns={[
            {
              title: t("logs.source"),
              render: (_, item) => (
                <div>
                  <Button
                    type="link"
                    className="log-ip"
                    disabled={disabled}
                    onClick={(event) => {
                      origin.current = event.currentTarget;
                      inspect(item.source_ip);
                    }}
                  >
                    {item.source_ip}
                  </Button>
                  <div>{t("logs.decisions", { count: item.count })}</div>
                  <SourceNetwork ip={item.source_ip} disabled={disabled} />
                </div>
              ),
            },
            {
              title: t("logs.breakdown"),
              width: "28%",
              render: (_, item) => (
                <div>
                  {item.outcomes.map(({ outcome, count }) => (
                    <div key={outcome}>
                      {t(`logs.result.${outcome}`)} <strong>{count}</strong>
                      {outcome === "tls_failed" &&
                        item.tls_failures.map(({ tls_failure, count }) => (
                          <div
                            key={tls_failure ?? "unknown"}
                            className="log-secondary log-tls"
                          >
                            {tls_failure
                              ? t(`logs.tls.${tls_failure}`)
                              : t("logs.tlsUnknown")}{" "}
                            {count}
                          </div>
                        ))}
                    </div>
                  ))}
                </div>
              ),
            },
            {
              title: t("logs.time"),
              render: (_, item) => (
                <div>
                  <div className="log-secondary">{t("logs.first")}</div>
                  <LogTime value={item.first_at_unix_ms} />
                  <div className="log-secondary">{t("logs.last")}</div>
                  <LogTime value={item.last_at_unix_ms} />
                </div>
              ),
            },
            {
              title: t("logs.authentication"),
              render: (_, item) => (
                <div>
                  {t("logs.verifiedCount", { count: item.verified_count })}
                  {item.last_verified_at_unix_ms !== null && (
                    <>
                      <div className="log-secondary">
                        {t("logs.lastVerified")}
                      </div>
                      <LogTime value={item.last_verified_at_unix_ms} />
                    </>
                  )}
                </div>
              ),
            },
          ]}
        />
      </Flex>
    </div>
  );
}
