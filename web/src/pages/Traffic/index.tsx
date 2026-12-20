import { trafficHref, trafficLocation } from "../../routing/scope";
import { PageContainer, ProCard } from "@ant-design/pro-components";
import { useLocation } from "@umijs/max";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Empty,
  Input,
  Select,
  Space,
  Tag,
  Tooltip,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import { useCallback, useState } from "react";
import { enums, queries, schemas } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import {
  formatBytes,
  readTrafficView,
  supportsHistory,
  trafficProtocols,
  type CheckpointStage,
  type BucketTotal,
  type TrafficMetadata,
  type TrafficView,
  type TrafficTotal,
  type TrafficTotals,
  type TrafficSource,
  type TrafficProtocol,
} from "../../api/traffic";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import ScopePicker from "../../components/ScopePicker";
import ScopeError from "../../components/ScopeError";
import { useScopeNavigation } from "../../routing/ScopeNavigation";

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
  saturated = false,
}: {
  value: string | null;
  saturated?: boolean;
}) {
  const { intl } = useMessages();
  const { exact, compact } = formatBytes(value, intl.locale);
  return (
    <Tooltip title={exact}>
      <Typography.Text
        className="managed-identifier"
        style={{ whiteSpace: "nowrap" }}
      >
        {value !== null && saturated ? "≥ " : ""}
        {compact}
      </Typography.Text>
    </Tooltip>
  );
}
function SourceNotice({ source }: { source: TrafficSource }) {
  const { t, intl } = useMessages();
  const time = useTrafficTime();
  return (
    <Alert
      type={
        source.state === "ready" || source.state === "pending"
          ? "info"
          : "warning"
      }
      showIcon
      title={t(`traffic.source.${source.state}`)}
      description={
        <Space orientation="vertical" className="full-width">
          <Typography.Text>
            {t(source.cached ? "traffic.cacheHint" : "traffic.onDemandHint")}
          </Typography.Text>
          {!source.collector_available && (
            <Typography.Text>
              {t("traffic.collectorUnavailable")}
            </Typography.Text>
          )}
          <Descriptions
            size="small"
            column={{ xs: 1, md: 2 }}
            items={[
              {
                key: "success",
                label: t("traffic.sourceSuccess"),
                children: time(source.last_success_at_unix_ms),
              },
              {
                key: "age",
                label: t("traffic.sourceAge"),
                children:
                  source.age_millis === null
                    ? "—"
                    : `${intl.formatNumber(source.age_millis)} ms`,
              },
              {
                key: "revision",
                label: t("traffic.targetRevision"),
                children: source.target_revision,
              },
            ]}
          />
        </Space>
      }
    />
  );
}

function Provenance({
  value,
  runtime,
}: {
  value: TrafficMetadata;
  runtime?: TrafficTotals;
}) {
  const { t, intl } = useMessages();
  const time = useTrafficTime();
  return (
    <Collapse
      items={[
        {
          key: "source",
          label: t("traffic.metadata"),
          children: (
            <Descriptions
              column={{ xs: 1, md: 2 }}
              items={[
                ...(runtime
                  ? [
                      {
                        key: "run",
                        label: t("traffic.run"),
                        children: runtime.active_run_id ?? "—",
                      },
                      {
                        key: "cycle",
                        label: t("traffic.completedAt"),
                        children: time(runtime.last_completed_cycle_at_unix_ms),
                      },
                      {
                        key: "age",
                        label: t("traffic.cycleAge"),
                        children:
                          runtime.last_completed_cycle_age_millis === null
                            ? "—"
                            : `${intl.formatNumber(runtime.last_completed_cycle_age_millis)} ms`,
                      },
                    ]
                  : []),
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
                  key: "started",
                  label: t("traffic.started"),
                  children: time(value.meter_started_at_unix_ms),
                },
                {
                  key: "checkpoint",
                  label: t("traffic.checkpoint"),
                  children: value.checkpoint_cursor,
                },
                {
                  key: "checkpointAt",
                  label: t("traffic.checkpointAt"),
                  children: time(value.last_checkpoint_at_unix_ms),
                },
                {
                  key: "observed",
                  label: t("traffic.observedAt"),
                  children: time(value.observed_at_unix_ms),
                },
                {
                  key: "clean",
                  label: t("traffic.clean"),
                  children: t(
                    value.last_run_clean
                      ? "traffic.cleanYes"
                      : "traffic.cleanNo",
                  ),
                },
              ]}
            />
          ),
        },
      ]}
    />
  );
}

export function Completeness({
  value,
  checkpointError = false,
  checkpointStage,
  remote = false,
}: {
  value: TrafficMetadata;
  checkpointError?: boolean;
  checkpointStage?: CheckpointStage | null;
  remote?: boolean;
}) {
  const { t } = useMessages();
  const warnings = [
    ...(remote && !value.last_run_clean ? [t("traffic.remoteOpenRun")] : []),
    ...(value.loss_possible ? [t("traffic.loss")] : []),
    ...(value.history_gap ? [t("traffic.gap")] : []),
    ...(value.time_uncertain ? [t("traffic.clock")] : []),
    ...(!remote && checkpointError
      ? [
          t("traffic.checkpointError") +
            (checkpointStage
              ? ` ${t(`traffic.checkpointStage.${checkpointStage}`)}`
              : ""),
        ]
      : []),
  ];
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
  const { data: totals, source } = result ?? {};
  const columns: ColumnsType<TrafficTotal> = [
    {
      title: t("traffic.protocol"),
      dataIndex: "protocol",
      render: (value: TrafficProtocol) => value.toUpperCase(),
    },
    {
      title: t("traffic.durableUpload"),
      render: (_, row) => (
        <BytesView
          value={row.durable_upload_bytes}
          saturated={row.durable_saturated}
        />
      ),
    },
    {
      title: t("traffic.durableDownload"),
      render: (_, row) => (
        <BytesView
          value={row.durable_download_bytes}
          saturated={row.durable_saturated}
        />
      ),
    },
    {
      title: t("traffic.liveUpload"),
      render: (_, row) => (
        <BytesView
          value={row.live_upload_bytes}
          saturated={row.live_saturated ?? false}
        />
      ),
    },
    {
      title: t("traffic.liveDownload"),
      render: (_, row) => (
        <BytesView
          value={row.live_download_bytes}
          saturated={row.live_saturated ?? false}
        />
      ),
    },
    {
      title: t("traffic.state"),
      render: (_, row) => (
        <Tag
          color={
            row.durable_saturated || row.live_saturated ? "warning" : "default"
          }
        >
          {t(
            row.durable_saturated || row.live_saturated
              ? "traffic.saturated"
              : "traffic.normal",
          )}
        </Tag>
      ),
    },
  ];

  return (
    <ProCard
      title={t("traffic.totals")}
      variant="outlined"
      loading={loading && !totals}
    >
      <Space orientation="vertical" size={16} className="full-width">
        <Typography.Paragraph type="secondary">
          {t("traffic.cumulativeHint")}
        </Typography.Paragraph>
        {source && <SourceNotice source={source} />}
        {totals === null && source?.state !== "pending" && (
          <Empty description={t("traffic.noData")} />
        )}
        {totals && (
          <>
            {source ? (
              <Alert
                type="info"
                showIcon
                title={t("traffic.remoteDurableOnly")}
              />
            ) : (
              totals.active_run_id === null && (
                <Alert type="info" showIcon title={t("traffic.apiOnly")} />
              )
            )}
            <Completeness
              value={totals}
              checkpointError={totals.checkpoint_error}
              checkpointStage={totals.checkpoint_failure_stage}
              remote={!!source}
            />
            <Table<TrafficTotal>
              rowKey="protocol"
              columns={columns}
              dataSource={totals.items}
              pagination={false}
              scroll={{ x: 720 }}
            />
            <Provenance value={totals} runtime={totals} />
          </>
        )}
      </Space>
    </ProCard>
  );
}

const pageSize = queries["/proxy/traffic/buckets"].limit;

interface HistoryRow {
  key: string;
  window_id: string;
  protocol: TrafficProtocol;
  sample: BucketTotal | null;
}

function HistoryCard({
  result,
  loading,
  protocol,
  pages,
  limit,
  onLimitChange,
}: {
  result?: TrafficView["history"];
  loading: boolean;
  protocol?: TrafficProtocol;
  pages: ReturnType<typeof useCursorPages>;
  limit: number;
  onLimitChange: (limit: number) => void;
}) {
  const { t } = useMessages();
  const time = useTrafficTime();
  const history = result?.data;
  const rows: HistoryRow[] =
    history?.items.flatMap((bucket) =>
      (protocol ? [protocol] : trafficProtocols).map((protocol) => ({
        key: `${bucket.window_id}:${protocol}`,
        window_id: bucket.window_id,
        protocol,
        sample:
          bucket.items.find((sample) => sample.protocol === protocol) ?? null,
      })),
    ) ?? [];
  const historyColumns: ColumnsType<HistoryRow> = [
    // window_id is a validated safe timestamp, never a byte counter.
    {
      title: t("traffic.window"),
      dataIndex: "window_id",
      render: (value) => time(Number(value)),
    },
    {
      title: t("traffic.protocol"),
      dataIndex: "protocol",
      render: (value: TrafficProtocol) => value.toUpperCase(),
    },
    {
      title: t("traffic.upload"),
      render: (_, row) => (
        <BytesView
          value={row.sample?.upload_bytes ?? null}
          saturated={row.sample?.saturated}
        />
      ),
    },
    {
      title: t("traffic.download"),
      render: (_, row) => (
        <BytesView
          value={row.sample?.download_bytes ?? null}
          saturated={row.sample?.saturated}
        />
      ),
    },
    {
      title: t("traffic.state"),
      render: (_, row) => (
        <Tag color={row.sample?.saturated ? "warning" : "default"}>
          {t(
            !row.sample
              ? "traffic.unknown"
              : row.sample.saturated
                ? "traffic.saturated"
                : "traffic.normal",
          )}
        </Tag>
      ),
    },
  ];

  return (
    <ProCard
      title={t("traffic.history")}
      variant="outlined"
      loading={loading && !history}
    >
      <Space orientation="vertical" size={16} className="full-width">
        <Typography.Paragraph type="secondary">
          {t("traffic.historyHint")}
        </Typography.Paragraph>
        {result?.source && <SourceNotice source={result.source} />}
        {result && "error" in result && (
          <Alert type="error" showIcon title={t(errorMessage(result.error))} />
        )}
        {history && (
          <>
            <Completeness value={history} remote={!!result?.source} />
            {history.retention_gap && (
              <Alert
                type="warning"
                showIcon
                title={t("traffic.retentionGap")}
              />
            )}
            <Typography.Text type="secondary">
              {t("traffic.retentionFloor", {
                time:
                  history.retention_floor === null
                    ? "—"
                    : time(Number(history.retention_floor)),
              })}
            </Typography.Text>
            <Table<HistoryRow>
              rowKey="key"
              columns={historyColumns}
              dataSource={rows}
              pagination={false}
              locale={{
                emptyText: <Empty description={t("traffic.noHistory")} />,
              }}
              scroll={{ x: 720 }}
            />
            <CursorPager
              pages={pages}
              next={history.next_cursor}
              disabled={loading}
              showPage={false}
            >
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
                  pages.reset();
                  onLimitChange(value);
                }}
              />
            </CursorPager>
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
}: ReturnType<typeof trafficLocation>) {
  const { t } = useMessages();
  const time = useTrafficTime();
  const selectScope = useScopeNavigation();
  const pages = useCursorPages();
  const { cursor } = pages;
  const [limit, setLimit] = useState<number>(pageSize.default);
  const view = useSessionRead(
    useCallback(
      async (client, signal) => {
        const result = await readTrafficView(
          client,
          peer,
          scope,
          { protocol, resolution, after: cursor, limit },
          signal,
        );
        return { ...result, at: Date.now() };
      },
      [peer, scope, protocol, resolution, cursor, limit],
    ),
    { retain: "failure" },
  );
  const disabled = view.loading || view.blocked;
  const showHistory = supportsHistory(scope);

  const subject = scope.kind === "node" ? "" : scope.id;
  const [kind, setKind] = useState(scope.kind);
  const [id, setId] = useState(subject);
  const [invalid, setInvalid] = useState(false);
  const apply = () => {
    if (kind !== "node" && !canonicalId(id)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    selectScope(
      trafficHref(kind === "node" ? { kind } : { kind, id }, peer, {
        protocol,
        resolution,
      }),
    );
  };
  return (
    <PageContainer
      className="management-page"
      title={t("traffic.title")}
      content={t("traffic.description")}
    >
      <Space orientation="vertical" size={16} className="full-width">
        <ScopePicker
          value={peer}
          selected={null}
          disabled={disabled}
          onChange={(peer) => {
            // Entity IDs belong to one node. Never carry them to another one.
            selectScope(
              trafficHref({ kind: "node" }, peer, {
                protocol,
                resolution,
              }),
            );
          }}
        />
        <>
          <Typography.Text type="secondary">
            {t(peer === null ? "traffic.local" : "traffic.remoteHint")}
          </Typography.Text>
          <div className="management-filter-bar">
            <div className="management-filter-field">
              <Typography.Text id="traffic-dimension-label">
                {t("traffic.dimension")}
              </Typography.Text>
              <Select
                aria-labelledby="traffic-dimension-label"
                aria-label={t("traffic.dimension")}
                value={kind}
                disabled={disabled}
                options={queries["/proxy/traffic"].scope.enum.map((value) => ({
                  value,
                  label: t(`traffic.${value}`),
                }))}
                onChange={(value) => {
                  setKind(value);
                  setId("");
                  setInvalid(false);
                }}
              />
            </div>
            {kind !== "node" && (
              <div className="management-filter-field management-filter-identifier">
                <Typography.Text id="traffic-id-label">
                  {t("traffic.id")}
                </Typography.Text>
                <Input
                  aria-labelledby="traffic-id-label"
                  aria-label={t("traffic.id")}
                  placeholder={t("traffic.idHint")}
                  disabled={disabled}
                  value={id}
                  maxLength={schemas.Id.maxLength}
                  status={invalid ? "error" : undefined}
                  onChange={(event) => setId(event.target.value)}
                  onPressEnter={apply}
                />
                {invalid && (
                  <Typography.Text type="danger">
                    {t("traffic.invalidId")}
                  </Typography.Text>
                )}
              </div>
            )}
            <Button type="primary" disabled={disabled} onClick={apply}>
              {t("traffic.apply")}
            </Button>
            <div className="management-filter-field">
              <Typography.Text id="traffic-protocol-label">
                {t("traffic.protocol")}
              </Typography.Text>
              <Select<TrafficProtocol | "all">
                aria-labelledby="traffic-protocol-label"
                aria-label={t("traffic.protocol")}
                value={protocol ?? "all"}
                disabled={disabled}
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
            <div className="management-filter-field">
              <Typography.Text id="traffic-resolution-label">
                {t("traffic.resolution")}
              </Typography.Text>
              <Select
                aria-labelledby="traffic-resolution-label"
                aria-label={t("traffic.resolution")}
                value={resolution}
                disabled={disabled || !showHistory}
                options={enums.TrafficResolution.map((value) => ({
                  value,
                  label: t(`traffic.${value}`),
                }))}
                onChange={(resolution) =>
                  selectScope(
                    trafficHref(scope, peer, { protocol, resolution }),
                  )
                }
              />
            </div>
          </div>
          <Space wrap>
            <Tag>{t(`traffic.${scope.kind}`)}</Tag>
            {subject && (
              <Typography.Text copyable className="managed-identifier">
                {subject}
              </Typography.Text>
            )}
          </Space>
          <Space orientation="vertical" size={16} className="full-width">
            <Space wrap>
              <Button
                aria-label={t("traffic.refresh")}
                aria-busy={view.loading}
                loading={view.loading}
                disabled={disabled}
                onClick={view.refresh}
              >
                {t("traffic.refresh")}
              </Button>
              <Typography.Text type="secondary">
                {!view.value
                  ? t("traffic.waiting")
                  : t("traffic.snapshot", { time: time(view.value.at) })}
              </Typography.Text>
            </Space>
            {view.error && (
              <Alert
                type="error"
                showIcon
                title={t(errorMessage(view.error))}
              />
            )}

            <TotalsCard result={view.value?.totals} loading={view.loading} />
            {showHistory ? (
              <HistoryCard
                result={view.value?.history}
                loading={view.loading}
                protocol={protocol}
                pages={pages}
                limit={limit}
                onLimitChange={setLimit}
              />
            ) : (
              <Alert
                type="info"
                showIcon
                title={t("traffic.noCredentialHistory")}
              />
            )}
          </Space>
          <Collapse
            size="small"
            items={[
              {
                key: "definition",
                label: t("traffic.about"),
                children: t("traffic.definition"),
              },
            ]}
          />
        </>
      </Space>
    </PageContainer>
  );
}

export default function TrafficPage() {
  const location = useLocation();
  let initial: ReturnType<typeof trafficLocation>;
  try {
    initial = trafficLocation(location.search);
  } catch {
    return <ScopeError />;
  }
  return <Workspace key={location.search} {...initial} />;
}
