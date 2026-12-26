import { PageContainer, ProCard } from "@ant-design/pro-components";
import { ArrowLeftOutlined, ReloadOutlined } from "@ant-design/icons";
import { useLocation } from "@umijs/max";
import {
  Alert,
  Button,
  Checkbox,
  Flex,
  Input,
  Select,
  Tabs,
  Tag,
  Typography,
} from "antd";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ManagementClient } from "../../api/client";
import {
  enums,
  type Query,
  type ReadResult,
  type Schema,
} from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { canonicalId, canonicalRevision } from "../../api/proxy";
import DataTable from "../../components/DataTable";
import ScopeError from "../../components/ScopeError";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import "./logs.css";

type AccessPage = ReadResult<"/logs/access">;
type AuditPage = ReadResult<"/logs/audit">;
type AuditQuery = Query<"/logs/audit">;

function LogTime({ value }: { value: string | null }) {
  const { t } = useMessages();
  if (value === null) return t("logs.noTime");
  const date = new Date(Number(value));
  if (Number.isNaN(date.getTime())) return `${value} ms`;
  const stamp = date.toISOString();
  return <time dateTime={stamp}>{stamp.slice(0, -1).replace("T", " ")}</time>;
}

const pagination = {
  pageSize: 12,
  showSizeChanger: false,
  simple: { readOnly: true },
  hideOnSinglePage: true,
};

function AccessLog({
  page,
  trace,
}: {
  page: AccessPage;
  trace: (id: string, button: HTMLElement) => void;
}) {
  const { t } = useMessages();
  const [source, setSource] = useState("");
  const [minutes, setMinutes] = useState(0);
  const [result, setResult] = useState<Schema<"AccessOutcome"> | "">("");
  // A paused snapshot keeps the same time window while the filters change.
  const received = useMemo(() => Date.now(), [page]);
  const sources = new Map<string, number>();
  for (const { source_ip } of page.items)
    sources.set(source_ip, (sources.get(source_ip) ?? 0) + 1);
  if (source && !sources.has(source)) sources.set(source, 0);
  const rows = page.items.filter((entry) => {
    if (source && entry.source_ip !== source) return false;
    if (result && entry.outcome !== result) return false;
    if (!minutes) return true;
    if (entry.observed_at_unix_ms === null) return false;
    const age = received - Number(entry.observed_at_unix_ms);
    return age >= 0 && age <= minutes * 60_000;
  });
  return (
    <>
      <div className="management-filter-bar">
        <div className="management-filter-field management-filter-identifier">
          <label htmlFor="log-source">{t("logs.source")}</label>
          <Select
            id="log-source"
            showSearch
            virtual={false}
            classNames={{ popup: { root: "log-source-list" } }}
            value={source}
            onChange={setSource}
            options={[
              { value: "", label: t("logs.allSources") },
              ...Array.from(sources, ([value, count]) => ({
                value,
                label: `${value} · ${count}`,
              })),
            ]}
          />
        </div>
        <div className="management-filter-field">
          <label htmlFor="log-period">{t("logs.period")}</label>
          <Select
            id="log-period"
            value={minutes}
            onChange={setMinutes}
            options={[
              { value: 0, label: t("logs.allTime") },
              ...[5, 15, 60].map((value) => ({
                value,
                label: t("logs.minutes", { minutes: value }),
              })),
            ]}
          />
        </div>
        <div className="management-filter-field">
          <label htmlFor="log-outcome">{t("logs.result")}</label>
          <Select
            id="log-outcome"
            value={result}
            onChange={setResult}
            options={[
              { value: "", label: t("logs.allResults") },
              ...enums.AccessOutcome.map((value) => ({
                value,
                label: t(`logs.result.${value}`),
              })),
            ]}
          />
        </div>
      </div>
      <Typography.Text type="secondary">
        {t("logs.accessScope", { count: rows.length })}
        {source && " " + t("logs.sharedIp")}
        {minutes > 0 &&
          page.items.some((item) => item.observed_at_unix_ms === null) &&
          " " + t("logs.excluded")}
      </Typography.Text>
      {page.truncated && (
        <Alert showIcon type="warning" title={t("logs.accessGap")} />
      )}
      <DataTable
        key={`${source}/${minutes}/${result}`}
        size="small"
        tableLayout="fixed"
        pagination={pagination}
        locale={{
          emptyText: t(page.items.length ? "logs.noMatch" : "logs.noAccess"),
        }}
        dataSource={rows.map((entry, index) => ({
          ...entry,
          key: `${entry.credential_id}/${index}`,
        }))}
        columns={[
          {
            title: t("logs.time"),
            width: "18%",
            render: (_, entry) => <LogTime value={entry.observed_at_unix_ms} />,
          },
          {
            title: t("logs.source"),
            render: (_, entry) => (
              <div>
                <strong>{entry.source_ip}</strong>
                <div>
                  {entry.protocol.toUpperCase()} · {entry.listener_port}
                </div>
              </div>
            ),
          },
          {
            title: t("logs.result"),
            render: (_, { outcome, status, target_port }) => (
              <div>
                <Tag
                  color={
                    outcome === "established"
                      ? "success"
                      : outcome === "authentication_required"
                        ? "default"
                        : "warning"
                  }
                >
                  {status !== null && `${status} · `}
                  {t(`logs.result.${outcome}`)}
                </Tag>
                {target_port !== null && (
                  <div>
                    {t("logs.targetPort", { port: String(target_port) })}
                  </div>
                )}
              </div>
            ),
          },
          {
            title: t("logs.verified"),
            width: "32%",
            render: (_, { user_id, credential_id }) =>
              user_id || credential_id ? (
                <div>
                  {user_id && (
                    <div>
                      {t("logs.user")} {user_id}
                    </div>
                  )}
                  {credential_id && (
                    <>
                      <div>
                        {t("logs.credential")} {credential_id}
                      </div>
                      <Button
                        type="link"
                        className="log-trace"
                        aria-label={t("logs.traceId", { id: credential_id })}
                        onClick={(event) =>
                          trace(credential_id, event.currentTarget)
                        }
                      >
                        {t("logs.trace")}
                      </Button>
                    </>
                  )}
                </div>
              ) : (
                "—"
              ),
          },
        ]}
      />
    </>
  );
}

function AuditLog({ page }: { page: AuditPage }) {
  const { t } = useMessages();
  const [source, setSource] = useState<Schema<"AuditSource"> | "">("");
  const rows = page.items.filter((entry) => !source || entry.source === source);
  return (
    <>
      <Flex gap={12} wrap align="center">
        <label htmlFor="audit-source">{t("logs.origin")}</label>
        <Select
          id="audit-source"
          value={source}
          onChange={setSource}
          className="log-origin"
          options={[
            { value: "", label: t("logs.allActors") },
            ...enums.AuditSource.map((value) => ({
              value,
              label: t(`logs.source.${value}`),
            })),
          ]}
        />
        <Typography.Text type="secondary">
          {t("logs.auditScope")}
        </Typography.Text>
      </Flex>
      {page.truncated && (
        <Alert type="warning" showIcon title={t("logs.auditGap")} />
      )}
      <DataTable
        key={source}
        className="log-audit"
        size="small"
        tableLayout="fixed"
        pagination={pagination}
        locale={{
          emptyText: t(page.items.length ? "logs.noMatch" : "logs.noAudit"),
        }}
        dataSource={rows.map((entry, key) => ({ ...entry, key }))}
        columns={[
          {
            title: t("logs.time"),
            width: "18%",
            render: (_, entry) => <LogTime value={entry.observed_at_unix_ms} />,
          },
          {
            title: t("logs.action"),
            render: (_, entry) => (
              <div>
                <strong>{t(`logs.action.${entry.action}`)}</strong>
                {entry.service_outcome && (
                  <div>{t(`logs.service.${entry.service_outcome}`)}</div>
                )}
                <div className="log-secondary">
                  {t("logs.sequence", { value: entry.sequence })}
                </div>
              </div>
            ),
          },
          {
            title: t("logs.actor"),
            width: "30%",
            render: (_, entry) => (
              <div>
                {t(`logs.source.${entry.source}`)}
                {entry.actor_id && <div>{entry.actor_id}</div>}
                {entry.actor_revision && (
                  <div>
                    {t(
                      entry.source === "controller"
                        ? "logs.epoch"
                        : "logs.generation",
                      { value: entry.actor_revision },
                    )}
                  </div>
                )}
                {entry.source_administrator_id && (
                  <div>
                    {t("logs.admin")} {entry.source_administrator_id}
                  </div>
                )}
                {entry.source_ip && <div>{entry.source_ip}</div>}
              </div>
            ),
          },
          {
            title: t("logs.resource"),
            width: "30%",
            render: (_, entry) => (
              <div>
                {entry.resource_id}
                {entry.target_node_id && (
                  <div>
                    {t("logs.target")} {entry.target_node_id}
                  </div>
                )}
                {entry.revision && (
                  <div>
                    {t(
                      entry.action === "read_credential_secret"
                        ? "logs.generation"
                        : "logs.revision",
                      { value: entry.revision },
                    )}
                  </div>
                )}
                {!entry.resource_id && !entry.revision && "—"}
              </div>
            ),
          },
        ]}
      />
    </>
  );
}

function AuditSearch({ search }: { search: (query: AuditQuery) => void }) {
  const { t } = useMessages();
  const [resource, setResource] = useState("");
  const [revision, setRevision] = useState("");
  const resourceId = resource.trim();
  const policyRevision = revision.trim();
  const invalidResource = !!resourceId && !canonicalId(resourceId);
  const invalidRevision =
    !!policyRevision && !canonicalRevision(policyRevision);
  return (
    <form
      className="management-filter-bar"
      onSubmit={(event) => {
        event.preventDefault();
        if (!invalidResource && !invalidRevision)
          search({
            resource_id: resourceId || undefined,
            policy_revision: policyRevision || undefined,
          });
      }}
      onReset={() => {
        setResource("");
        setRevision("");
        search({});
      }}
    >
      <div className="management-filter-field management-filter-identifier">
        <label htmlFor="audit-resource">{t("logs.resourceId")}</label>
        <Input
          id="audit-resource"
          autoComplete="off"
          value={resource}
          onChange={(event) => setResource(event.target.value)}
          aria-invalid={invalidResource}
          status={invalidResource ? "error" : undefined}
        />
      </div>
      <div className="management-filter-field">
        <label htmlFor="audit-revision">{t("logs.policyRevision")}</label>
        <Input
          id="audit-revision"
          inputMode="numeric"
          autoComplete="off"
          value={revision}
          onChange={(event) => setRevision(event.target.value)}
          aria-invalid={invalidRevision}
          status={invalidRevision ? "error" : undefined}
        />
      </div>
      <Button htmlType="submit" disabled={invalidResource || invalidRevision}>
        {t("logs.search")}
      </Button>
      <Button htmlType="reset">{t("logs.reset")}</Button>
      {(invalidResource || invalidRevision) && (
        <Typography.Text role="status" type="danger">
          {t("logs.invalid")}
        </Typography.Text>
      )}
    </form>
  );
}

const readAccess = (client: ManagementClient, signal: AbortSignal) =>
  client.accessLog(signal);

function Workspace() {
  const { t } = useMessages();
  const [selection, setSelection] = useState<{
    query: AuditQuery;
    tracing?: boolean;
  } | null>(null);
  const query = selection?.query;
  const [automatic, setAutomatic] = useState(true);
  const origin = useRef<HTMLElement | null>(null);
  const access = useSessionRead(readAccess, { retain: "failure" });
  const audit = useSessionRead(
    useCallback(
      (client, signal) => client.auditLog(query ?? {}, signal),
      [query],
    ),
    { enabled: !!query, retain: "failure" },
  );
  const { refresh, blocked, loading, error, value } = query ? audit : access;
  const seconds = query ? 30 : 5;
  useEffect(() => {
    if (!automatic || blocked || loading) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, seconds * 1000);
    return () => clearInterval(timer);
  }, [automatic, blocked, loading, refresh, seconds]);
  const notice = error ? (
    <Alert
      showIcon
      type="error"
      title={t(errorMessage(error))}
      description={value ? t("logs.previous") : undefined}
    />
  ) : (
    loading && !value && <span role="status">{t("logs.loading")}</span>
  );
  return (
    <PageContainer className="management-page logs-page" title={t("menu.logs")}>
      <ProCard variant="outlined">
        <div className="management-list-toolbar">
          <Checkbox
            checked={automatic}
            onChange={(e) => setAutomatic(e.target.checked)}
          >
            {t("logs.auto", { seconds })}
          </Checkbox>
          <Button
            icon={<ReloadOutlined aria-hidden />}
            loading={loading}
            disabled={blocked}
            onClick={() => void refresh()}
          >
            {t("logs.refresh")}
          </Button>
        </div>
        <Tabs
          tabBarGutter={20}
          animated={{
            tabPane: false,
            tabPaneMotion: {
              // The active pane can still be display:none until Tabs reveals it.
              onVisibleChanged(visible) {
                if (visible && !query && origin.current) {
                  origin.current.focus();
                  origin.current = null;
                }
              },
            },
          }}
          activeKey={query ? "audit" : "access"}
          onChange={(key) =>
            setSelection(key === "access" ? null : { query: {} })
          }
          items={[
            {
              key: "access",
              label: t("logs.access"),
              children: (
                <Flex vertical gap={16}>
                  {!query && notice}
                  {access.value && (
                    <AccessLog
                      page={access.value}
                      trace={(id, button) => {
                        origin.current = button;
                        setSelection({
                          query: { resource_id: id },
                          tracing: true,
                        });
                      }}
                    />
                  )}
                </Flex>
              ),
            },
            {
              key: "audit",
              label: t("logs.audit"),
              children: query && (
                <Flex vertical gap={16}>
                  {selection.tracing ? (
                    <Flex align="center" gap={12} wrap>
                      <Button
                        autoFocus
                        icon={<ArrowLeftOutlined aria-hidden />}
                        onClick={() => setSelection(null)}
                      >
                        {t("logs.back")}
                      </Button>
                      <strong>
                        {t("logs.credential")} {query.resource_id}
                      </strong>
                      <Button
                        onClick={() => {
                          origin.current = null;
                          setSelection({ query: {} });
                        }}
                      >
                        {t("logs.showAll")}
                      </Button>
                    </Flex>
                  ) : (
                    <AuditSearch search={(query) => setSelection({ query })} />
                  )}
                  {notice}
                  {audit.value && <AuditLog page={audit.value} />}
                </Flex>
              ),
            },
          ]}
        />
      </ProCard>
    </PageContainer>
  );
}

export default function LogsPage() {
  return useLocation().search ? <ScopeError /> : <Workspace />;
}
