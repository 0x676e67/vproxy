import { scopeHref, trafficHref, trafficLocation } from "../../routing/scope";
import { PageContainer, ProCard } from "@ant-design/pro-components";
import { Link, useLocation } from "@umijs/max";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  type DescriptionsProps,
  Empty,
  Input,
  Select,
  Space,
  Tooltip,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import {
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type RefObject,
} from "react";
import { enums, queries } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import {
  formatBytes,
  readTrafficView,
  sameScope,
  supportsHistory,
  trafficProtocols,
  trafficSummary,
  type TrafficHistory,
  type Resolution,
  type TrafficView,
  type TrafficTotals,
  type TrafficSource,
  type TrafficProtocol,
} from "../../api/traffic";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import ScopePicker from "../../components/ScopePicker";
import ScopeError from "../../components/ScopeError";
import { useScopeNavigation } from "../../routing/ScopeNavigation";
import "./traffic.css";

function useTrafficTime() {
  const { intl } = useMessages();
  return (value: number | null) => {
    if (value === null) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? `${value} ms`
      : date.toLocaleString(intl.locale);
  };
}

function BytesView({
  value,
  lowerBound = false,
  focusable = false,
}: {
  value: string;
  lowerBound?: boolean;
  focusable?: boolean;
}) {
  const { intl } = useMessages();
  const { exact, compact } = formatBytes(value, intl.locale, lowerBound);
  return (
    <Tooltip title={exact} trigger={["hover", "focus", "click"]}>
      <span className="traffic-bytes" tabIndex={focusable ? 0 : undefined}>
        {compact}
      </span>
    </Tooltip>
  );
}

function SourceNotice({ source }: { source: TrafficSource }) {
  const { t, intl } = useMessages();
  const time = useTrafficTime();
  const status = t(`traffic.source.${source.state}`);
  return (
    <Space orientation="vertical" size={4} className="full-width">
      {source.state !== "ready" && (
        <Alert
          type={source.state === "pending" ? "info" : "warning"}
          showIcon
          title={status}
        />
      )}
      <Space wrap size={[12, 4]}>
        <Typography.Text strong>
          {t(source.cached ? "traffic.cacheHint" : "traffic.onDemandHint")}
        </Typography.Text>
        {source.state === "ready" &&
          source.last_success_at_unix_ms === null && <span>{status}</span>}
        <span>
          {t("traffic.sourceSuccess")} {time(source.last_success_at_unix_ms)}
        </span>
        <span>
          {t("traffic.sourceAge")}{" "}
          {source.age_millis === null
            ? "—"
            : `${intl.formatNumber(source.age_millis)} ms`}
        </span>
        <Typography.Text type="secondary">
          {t("traffic.targetRevision")} {source.target_revision}
        </Typography.Text>
      </Space>
      {!source.collector_available && (
        <Typography.Text type="warning">
          {t("traffic.collectorUnavailable")}
        </Typography.Text>
      )}
    </Space>
  );
}

function Provenance({ value }: { value: TrafficTotals | TrafficHistory }) {
  const { t, intl } = useMessages();
  const time = useTrafficTime();
  const items: DescriptionsProps["items"] = [
    {
      key: "node",
      label: t("traffic.origin"),
      children: (
        <Typography.Text copyable className="managed-identifier">
          {value.origin_node_id}
        </Typography.Text>
      ),
    },
    {
      key: "epoch",
      label: t("traffic.epoch"),
      children: (
        <Typography.Text copyable className="managed-identifier">
          {value.meter_epoch}
        </Typography.Text>
      ),
    },
    {
      key: "checkpoint",
      label: t("traffic.checkpoint"),
      children: value.checkpoint_cursor,
    },
    {
      key: "clean",
      label: t("traffic.clean"),
      children: t(
        value.last_run_clean ? "traffic.cleanYes" : "traffic.cleanNo",
      ),
    },
  ];
  if ("active_run_id" in value) {
    if (value.active_run_id)
      items.push({
        key: "run",
        label: t("traffic.run"),
        children: value.active_run_id,
      });
    if (
      value.last_completed_cycle_at_unix_ms !== null ||
      value.last_completed_cycle_age_millis !== null
    ) {
      items.push(
        {
          key: "cycle",
          label: t("traffic.completedAt"),
          children: time(value.last_completed_cycle_at_unix_ms),
        },
        {
          key: "age",
          label: t("traffic.cycleAge"),
          children:
            value.last_completed_cycle_age_millis === null
              ? "—"
              : `${intl.formatNumber(value.last_completed_cycle_age_millis)} ms`,
        },
      );
    }
  } else {
    items.push(
      {
        key: "started",
        label: t("traffic.started"),
        children: time(value.meter_started_at_unix_ms),
      },
      {
        key: "checkpointAt",
        label: t("traffic.checkpointAt"),
        children: time(value.last_checkpoint_at_unix_ms),
      },
    );
  }
  if (!("active_run_id" in value) || !value.active_run_id)
    items.push({
      key: "observed",
      label: t("traffic.observedAt"),
      children: time(value.observed_at_unix_ms),
    });
  return (
    <Collapse
      items={[
        {
          key: "source",
          label: t("traffic.metadata"),
          children: <Descriptions column={{ xs: 1, md: 2 }} items={items} />,
        },
      ]}
    />
  );
}

export function Completeness({
  value,
  remote = false,
  reported,
}: {
  value: TrafficTotals | TrafficHistory;
  remote?: boolean;
  reported?: TrafficTotals | null;
}) {
  const { t } = useMessages();
  // Both responses can carry the same flags, even across different checkpoints.
  const warnings: string[] = [];
  if (remote && !value.last_run_clean && reported?.last_run_clean !== false)
    warnings.push(t("traffic.remoteOpenRun"));
  if (value.loss_possible && !reported?.loss_possible)
    warnings.push(t("traffic.loss"));
  if (value.history_gap && !reported?.history_gap)
    warnings.push(t("traffic.gap"));
  if (value.time_uncertain && !reported?.time_uncertain)
    warnings.push(t("traffic.clock"));
  if ("checkpoint_error" in value) {
    if (!remote && value.checkpoint_error) {
      const stage = value.checkpoint_failure_stage;
      warnings.push(
        t("traffic.checkpointError") +
          (stage ? ` ${t(`traffic.checkpointStage.${stage}`)}` : ""),
      );
    }
    if (value.items.some((row) => row.live_saturated || row.durable_saturated))
      warnings.push(t("traffic.saturated"));
    if (!warnings.length)
      return (
        <Typography.Text type="secondary">
          {t("traffic.noWarnings")}
        </Typography.Text>
      );
  }
  return warnings.length ? (
    <Alert
      type="warning"
      showIcon
      title={t("traffic.warning")}
      description={
        <ul>
          {warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      }
    />
  ) : null;
}

function TotalsCard({
  result,
  loading,
}: {
  result?: TrafficView["totals"];
  loading: boolean;
}) {
  const { t } = useMessages();
  const time = useTrafficTime();
  const { data: totals, source } = result ?? {};
  if (!totals) {
    return (
      <ProCard title={t("traffic.totals")} variant="outlined" loading={loading}>
        {source && <SourceNotice source={source} />}
        {totals === null && source?.state !== "pending" && (
          <Empty description={t("traffic.noData")} />
        )}
      </ProCard>
    );
  }
  const summary = trafficSummary(totals.items);
  const live = totals.active_run_id !== null;
  const columns: ColumnsType<(typeof summary.rows)[number]> = [
    {
      title: t("traffic.protocol"),
      dataIndex: "protocol",
      render: (value: TrafficProtocol) => value.toUpperCase(),
    },
    {
      title: t("traffic.upload"),
      render: (_, row) => (
        <BytesView value={row.upload} lowerBound={row.saturated} />
      ),
    },
    {
      title: t("traffic.download"),
      render: (_, row) => (
        <BytesView value={row.download} lowerBound={row.saturated} />
      ),
    },
  ];
  if (live) {
    columns.push(
      {
        title: t("traffic.durableUpload"),
        render: (_, row) => (
          <BytesView
            value={row.durable_upload_bytes}
            lowerBound={row.durable_saturated}
          />
        ),
      },
      {
        title: t("traffic.durableDownload"),
        render: (_, row) => (
          <BytesView
            value={row.durable_download_bytes}
            lowerBound={row.durable_saturated}
          />
        ),
      },
    );
  }

  return (
    <ProCard
      title={
        <Space wrap size={[12, 4]}>
          {t(`traffic.${totals.scope.kind}`)}
          <Typography.Text copyable className="managed-identifier">
            {totals.scope.kind === "node"
              ? totals.origin_node_id
              : totals.scope.id}
          </Typography.Text>
          {totals.items.length === 1 && totals.items[0].protocol.toUpperCase()}
        </Space>
      }
      variant="outlined"
    >
      <Space orientation="vertical" size={12} className="full-width">
        {source && <SourceNotice source={source} />}
        <dl className="traffic-summary">
          {(["total", "upload", "download"] as const).map((key) => (
            <div key={key}>
              <dt>
                {key === "total"
                  ? t(live ? "traffic.liveTotal" : "traffic.durableTotal")
                  : t(`traffic.${key}`)}
              </dt>
              <dd>
                <BytesView
                  focusable
                  value={summary[key]}
                  lowerBound={summary.saturated || totals.loss_possible}
                />
              </dd>
            </div>
          ))}
        </dl>
        <Space wrap size={[16, 4]}>
          <span>
            {t("traffic.started")} {time(totals.meter_started_at_unix_ms)}
          </span>
          {live && (
            <span>
              {t("traffic.observedAt")} {time(totals.observed_at_unix_ms)}
            </span>
          )}
          <span>
            {t("traffic.checkpointAt")}{" "}
            {time(totals.last_checkpoint_at_unix_ms)}
          </span>
        </Space>
        <Typography.Text type="secondary">
          {t(
            source
              ? "traffic.remoteDurableOnly"
              : live
                ? "traffic.cumulativeHint"
                : "traffic.apiOnly",
          )}
        </Typography.Text>
        <Completeness value={totals} remote={!!source} />
        {(totals.items.length > 1 || live) && (
          <Table
            rowKey="protocol"
            columns={columns}
            dataSource={summary.rows}
            pagination={false}
            size="small"
          />
        )}
        <Provenance value={totals} />
      </Space>
    </ProCard>
  );
}

const pageSize = queries["/proxy/traffic/buckets"].limit;

function HistoryCard({
  result,
  totals,
  loading,
  protocol,
  resolution,
  onResolutionChange,
  pages,
  limit,
  onLimitChange,
  onNavigate,
}: {
  result?: TrafficView["history"];
  totals?: TrafficTotals | null;
  loading: boolean;
  protocol?: TrafficProtocol;
  resolution: Resolution;
  onResolutionChange: (value: Resolution) => void;
  pages: ReturnType<typeof useCursorPages>;
  limit: number;
  onLimitChange: (limit: number) => void;
  onNavigate: () => void;
}) {
  const { t } = useMessages();
  const time = useTrafficTime();
  const history = result?.data;
  const columns: ColumnsType<TrafficHistory["items"][number]> = [
    {
      title: t("traffic.window"),
      dataIndex: "window_id",
      render: (value: string) => time(Number(value)),
    },
  ];
  for (const name of protocol ? [protocol] : trafficProtocols) {
    columns.push({
      title: name.toUpperCase(),
      render: (_, bucket) => {
        const sample = bucket.items.find((item) => item.protocol === name);
        if (!sample)
          return (
            <Typography.Text type="secondary" title={t("traffic.unknown")}>
              —
            </Typography.Text>
          );
        return (
          <Space wrap size={[12, 0]}>
            <span>
              <span role="img" aria-label={t("traffic.upload")}>
                ↑
              </span>{" "}
              <BytesView
                value={sample.upload_bytes}
                lowerBound={sample.saturated}
              />
            </span>
            <span>
              <span role="img" aria-label={t("traffic.download")}>
                ↓
              </span>{" "}
              <BytesView
                value={sample.download_bytes}
                lowerBound={sample.saturated}
              />
            </span>
          </Space>
        );
      },
    });
  }

  return (
    <ProCard title={t("traffic.history")} variant="outlined">
      <Space orientation="vertical" size={12} className="full-width">
        <Space wrap size={[16, 8]}>
          <Space wrap>
            <Typography.Text>{t("traffic.resolution")}</Typography.Text>
            <Select<Resolution>
              aria-label={t("traffic.resolution")}
              value={resolution}
              disabled={loading}
              options={enums.TrafficResolution.map((value) => ({
                value,
                label: t(`traffic.${value}`),
              }))}
              onChange={(value) => {
                onNavigate();
                onResolutionChange(value);
              }}
            />
          </Space>
          <CursorPager
            pages={pages}
            beforeChange={onNavigate}
            next={history?.next_cursor}
            disabled={loading}
          >
            <Space>
              <Typography.Text>{t("traffic.pageSize")}</Typography.Text>
              <Select
                aria-label={t("traffic.pageSize")}
                value={limit}
                disabled={loading}
                options={[10, pageSize.default, pageSize.maximum].map(
                  (value) => ({
                    value,
                    label: String(value),
                  }),
                )}
                onChange={(value) => {
                  onNavigate();
                  pages.reset();
                  onLimitChange(value);
                }}
              />
            </Space>
          </CursorPager>
        </Space>
        {result?.source && <SourceNotice source={result.source} />}
        {result && "error" in result && (
          <Alert type="error" showIcon title={t(errorMessage(result.error))} />
        )}
        {history && (
          <>
            <Completeness
              value={history}
              remote={!!result?.source}
              reported={totals}
            />
            {history.retention_gap && (
              <Alert
                type="warning"
                showIcon
                title={t("traffic.retentionGap")}
              />
            )}
            <Space wrap size={[16, 4]}>
              {history.items.length > 0 && (
                <span>
                  {t("traffic.pageRange", {
                    first: time(Number(history.items[0].window_id)),
                    last: time(
                      Number(history.items[history.items.length - 1].window_id),
                    ),
                  })}
                </span>
              )}
              <Typography.Text type="secondary">
                {t("traffic.retentionFloor", {
                  time:
                    history.retention_floor === null
                      ? "—"
                      : time(Number(history.retention_floor)),
                })}
              </Typography.Text>
            </Space>
            {history.items.length > 0 ? (
              <>
                <Typography.Text type="secondary">
                  {t("traffic.historyHint")}
                </Typography.Text>
                <Table
                  rowKey="window_id"
                  columns={columns}
                  dataSource={history.items}
                  pagination={false}
                  size="small"
                  className="traffic-history"
                />
              </>
            ) : (
              <Empty description={t("traffic.noHistory")} />
            )}
            <Provenance value={history} />
          </>
        )}
      </Space>
    </ProCard>
  );
}

function Workspace({
  peer,
  scope,
  protocol,
  resolution,
  returnToHistory,
}: ReturnType<typeof trafficLocation> & {
  returnToHistory: RefObject<boolean>;
}) {
  const { t } = useMessages();
  const selectScope = useScopeNavigation();
  const pages = useCursorPages();
  const { cursor } = pages;
  const [limit, setLimit] = useState<number>(pageSize.default);
  const view = useSessionRead(
    useCallback(
      (client, signal) =>
        readTrafficView(
          client,
          peer,
          scope,
          { protocol, resolution, after: cursor, limit },
          signal,
        ),
      [peer, scope, protocol, resolution, cursor, limit],
    ),
    { retain: "failure" },
  );
  const disabled = view.loading || view.blocked;
  // The loading state can temporarily shrink the page above the pager.
  const history = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (!returnToHistory.current || view.loading) return;
    returnToHistory.current = false;
    if (!view.error) {
      history.current?.focus({ preventScroll: true });
      history.current?.scrollIntoView({ block: "start" });
    }
  }, [returnToHistory, view.loading, view.error]);

  const [draft, setDraft] = useState(scope);
  const editing = !sameScope(draft, scope);
  const invalid =
    draft.kind !== "node" && draft.id !== "" && !canonicalId(draft.id);
  const apply = () => {
    if (editing && draft.kind !== "node" && draft.id && !invalid) {
      selectScope(trafficHref(draft, peer, { protocol, resolution }));
    }
  };

  return (
    <PageContainer
      className="management-page traffic-page"
      title={t("traffic.title")}
      extra={
        <Button
          aria-label={t("traffic.refresh")}
          aria-busy={view.loading}
          loading={view.loading}
          disabled={disabled || editing}
          onClick={view.refresh}
        >
          {t("traffic.refresh")}
        </Button>
      }
    >
      <Space orientation="vertical" size={16} className="full-width">
        <ScopePicker
          value={peer}
          selected={null}
          disabled={disabled}
          onChange={(peer) => {
            // Entity IDs belong to one node. Never carry them to another one.
            selectScope(
              trafficHref({ kind: "node" }, peer, { protocol, resolution }),
            );
          }}
        />
        <div className="management-filter-bar">
          <div className="management-filter-field">
            <Typography.Text id="traffic-dimension-label">
              {t("traffic.dimension")}
            </Typography.Text>
            <Select
              aria-labelledby="traffic-dimension-label"
              aria-label={t("traffic.dimension")}
              value={draft.kind}
              disabled={disabled}
              options={queries["/proxy/traffic"].scope.enum.map((value) => ({
                value,
                label: t(`traffic.${value}`),
              }))}
              onChange={(kind) => {
                if (kind === scope.kind) {
                  setDraft(scope);
                } else if (kind === "node") {
                  selectScope(
                    trafficHref({ kind }, peer, { protocol, resolution }),
                  );
                } else {
                  setDraft({ kind, id: "" });
                }
              }}
            />
          </div>
          <div className="management-filter-field">
            <Typography.Text id="traffic-protocol-label">
              {t("traffic.protocol")}
            </Typography.Text>
            <Select<TrafficProtocol | "all">
              aria-labelledby="traffic-protocol-label"
              aria-label={t("traffic.protocol")}
              value={protocol ?? "all"}
              disabled={disabled || editing}
              options={[
                { value: "all", label: t("traffic.allProtocols") },
                ...trafficProtocols.map((value) => ({
                  value,
                  label: value.toUpperCase(),
                })),
              ]}
              onChange={(value) =>
                selectScope(
                  trafficHref(scope, peer, {
                    protocol: value === "all" ? undefined : value,
                    resolution,
                  }),
                )
              }
            />
          </div>
          {draft.kind !== "node" && (
            <div className="management-filter-field management-filter-identifier">
              <Space wrap>
                <Typography.Text id="traffic-id-label">
                  {t("traffic.id")}
                </Typography.Text>
                <Link
                  to={scopeHref(
                    draft.kind === "pool" ? "/resources" : "/users",
                    peer,
                  )}
                >
                  {t(
                    draft.kind === "pool"
                      ? "traffic.selectPool"
                      : "traffic.selectUser",
                  )}
                </Link>
              </Space>
              <Input
                aria-labelledby="traffic-id-label"
                aria-label={t("traffic.id")}
                placeholder={t("traffic.idHint")}
                disabled={disabled}
                value={draft.id}
                status={invalid ? "error" : undefined}
                aria-invalid={invalid}
                aria-describedby={invalid ? "traffic-id-error" : undefined}
                onChange={(event) =>
                  setDraft({ ...draft, id: event.target.value })
                }
                onPressEnter={apply}
              />
              {invalid && (
                <Typography.Text id="traffic-id-error" type="danger">
                  {t("traffic.invalidId")}
                </Typography.Text>
              )}
              {editing && (
                <Space>
                  <Button
                    type="primary"
                    disabled={disabled || invalid || !draft.id}
                    onClick={apply}
                  >
                    {t("traffic.apply")}
                  </Button>
                  <Button onClick={() => setDraft(scope)}>
                    {t("form.cancel")}
                  </Button>
                </Space>
              )}
            </div>
          )}
        </div>
        {view.error && (
          <Alert
            type="error"
            showIcon
            title={t(errorMessage(view.error))}
            description={view.value ? t("traffic.previous") : undefined}
          />
        )}
        {(view.loading || view.value) && (
          <TotalsCard result={view.value?.totals} loading={view.loading} />
        )}
        {supportsHistory(scope) ? (
          <section
            ref={history}
            tabIndex={-1}
            aria-label={t("traffic.history")}
          >
            <HistoryCard
              onNavigate={() => {
                returnToHistory.current = true;
              }}
              result={view.value?.history}
              totals={view.value?.totals.data}
              loading={disabled || editing}
              protocol={protocol}
              resolution={resolution}
              onResolutionChange={(resolution) =>
                selectScope(trafficHref(scope, peer, { protocol, resolution }))
              }
              pages={pages}
              limit={limit}
              onLimitChange={setLimit}
            />
          </section>
        ) : (
          <Alert
            type="info"
            showIcon
            title={t("traffic.noCredentialHistory")}
          />
        )}
        <Collapse
          size="small"
          items={[
            {
              key: "definition",
              label: t("traffic.about"),
              children: (
                <Space orientation="vertical">
                  {t("traffic.description")}
                  {t("traffic.definition")}
                  {t(peer === null ? "traffic.local" : "traffic.remoteHint")}
                </Space>
              ),
            },
          ]}
        />
      </Space>
    </PageContainer>
  );
}

export default function TrafficPage() {
  const { search } = useLocation();
  const returnToHistory = useRef(false);
  const selection = useMemo(() => {
    try {
      return trafficLocation(search);
    } catch {
      return null;
    }
  }, [search]);
  return selection ? (
    <Workspace key={search} {...selection} returnToHistory={returnToHistory} />
  ) : (
    <ScopeError />
  );
}
