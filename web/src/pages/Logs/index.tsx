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
import { useCallback, useEffect, useRef, useState } from "react";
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
type AccessQuery = Query<"/logs/access">;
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

function AccessSearch({
  edit,
  search,
}: {
  edit: () => void;
  search: (query: AccessQuery, minutes: number) => void;
}) {
  const { t } = useMessages();
  const [source, setSource] = useState("");
  const [period, setPeriod] = useState<number | "custom">(0);
  const [outcome, setOutcome] = useState<Schema<"AccessOutcome"> | "">("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const custom = period === "custom";
  // The inputs and table use the same UTC clock, independent of the browser zone.
  const start = custom && since ? Date.parse(`${since}Z`) : undefined;
  const end = custom && until ? Date.parse(`${until}Z`) : undefined;
  const invalidRange = start !== undefined && end !== undefined && start >= end;
  return (
    <form
      className="management-filter-bar"
      onChange={edit}
      onSubmit={(event) => {
        event.preventDefault();
        if (invalidRange) return;
        search(
          {
            source_ip: source.trim() || undefined,
            outcome: outcome || undefined,
            since_unix_ms: start?.toString(),
            until_unix_ms: end?.toString(),
          },
          custom ? 0 : period,
        );
      }}
      onReset={() => {
        setSource("");
        setPeriod(0);
        setOutcome("");
        setSince("");
        setUntil("");
        search({}, 0);
      }}
    >
      <div className="management-filter-field management-filter-identifier">
        <label htmlFor="log-source">{t("logs.source")}</label>
        <Input
          id="log-source"
          placeholder={t("logs.allSources")}
          autoComplete="off"
          spellCheck={false}
          value={source}
          onChange={(event) => setSource(event.target.value)}
        />
      </div>
      <div className="management-filter-field">
        <label htmlFor="log-period">{t("logs.period")}</label>
        <Select<number | "custom">
          id="log-period"
          value={period}
          onChange={(period) => {
            setPeriod(period);
            edit();
          }}
          options={[
            { value: 0, label: t("logs.allTime") },
            ...[5, 15, 60].map((value) => ({
              value,
              label: t("logs.minutes", { minutes: value }),
            })),
            { value: "custom", label: t("logs.custom") },
          ]}
        />
      </div>
      <div className="management-filter-field">
        <label htmlFor="log-outcome">{t("logs.result")}</label>
        <Select
          id="log-outcome"
          value={outcome}
          onChange={(outcome) => {
            setOutcome(outcome);
            edit();
          }}
          options={[
            { value: "", label: t("logs.allResults") },
            ...enums.AccessOutcome.map((value) => ({
              value,
              label: t(`logs.result.${value}`),
            })),
          ]}
        />
      </div>
      <Flex
        wrap
        gap={16}
        align="end"
        className={custom ? "log-interval" : "log-search-actions"}
      >
        {custom && (
          <>
            <div className="management-filter-field log-date">
              <label htmlFor="log-since">{t("logs.since")}</label>
              <Input
                type="datetime-local"
                id="log-since"
                min="1970-01-01T00:00"
                step="0.001"
                value={since}
                onChange={(event) => setSince(event.target.value)}
                required={!until}
              />
            </div>
            <div className="management-filter-field log-date">
              <label htmlFor="log-until">{t("logs.until")}</label>
              <Input
                type="datetime-local"
                id="log-until"
                min="1970-01-01T00:00"
                step="0.001"
                value={until}
                onChange={(event) => setUntil(event.target.value)}
                required={!since}
                aria-invalid={invalidRange}
                status={invalidRange ? "error" : undefined}
              />
            </div>
          </>
        )}
        <Flex gap={8}>
          <Button type="primary" htmlType="submit" disabled={invalidRange}>
            {t("logs.search")}
          </Button>
          <Button htmlType="reset">{t("logs.reset")}</Button>
        </Flex>
      </Flex>
      {invalidRange && (
        <Typography.Text role="status" type="danger">
          {t("logs.invalidRange")}
        </Typography.Text>
      )}
    </form>
  );
}

function AccessLog({
  page,
  trace,
}: {
  page: AccessPage;
  trace: (id: string, button: HTMLElement) => void;
}) {
  const { t } = useMessages();
  const gap = page.truncated && (
    <Alert showIcon type="warning" title={t("logs.accessGap")} />
  );
  if (!page.items.length && gap) return gap;
  return (
    <>
      <Typography.Text type="secondary">
        {t("logs.accessScope", { count: page.items.length })}{" "}
        {page.items.length > 0 && t("logs.sharedIp")}
      </Typography.Text>
      {gap}
      <DataTable
        size="small"
        tableLayout="fixed"
        pagination={pagination}
        locale={{ emptyText: t("logs.noAccess") }}
        dataSource={page.items.map((entry, index) => ({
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

function Workspace() {
  const { t } = useMessages();
  const [selection, setSelection] = useState<{
    query: AuditQuery;
    tracing?: boolean;
  } | null>(null);
  const query = selection?.query;
  const [automatic, setAutomatic] = useState(true);
  const [editing, setEditing] = useState(false);
  const origin = useRef<HTMLElement | null>(null);
  const [filter, setFilter] = useState<{ query: AccessQuery; minutes: number }>(
    { query: {}, minutes: 0 },
  );
  const access = useSessionRead(
    useCallback(
      (client, signal) => {
        const { query: criteria, minutes } = filter;
        // Recompute a rolling window only when requesting a new snapshot.
        return client.accessLog(
          minutes
            ? {
                ...criteria,
                since_unix_ms: String(Date.now() - minutes * 60_000),
              }
            : criteria,
          signal,
        );
      },
      [filter],
    ),
    { retain: "failure" },
  );
  const audit = useSessionRead(
    useCallback(
      (client, signal) => client.auditLog(query ?? {}, signal),
      [query],
    ),
    { enabled: !!query, retain: "failure" },
  );
  const { refresh, blocked, loading, error } = query ? audit : access;
  const seconds = query ? 30 : 5;
  const draft = !query && editing;
  const pollable = !error && !draft && (!!query || !filter.query.until_unix_ms);
  useEffect(() => {
    if (!automatic || !pollable || blocked || loading) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, seconds * 1000);
    return () => clearInterval(timer);
  }, [automatic, pollable, blocked, loading, refresh, seconds]);
  const accessPage =
    access.error &&
    (access.error.kind !== "network" || !access.value?.items.length)
      ? null
      : access.value;
  const page = query ? audit.value : accessPage;
  let notice;
  if (draft) {
    notice = <span role="status">{t("logs.pending")}</span>;
  } else if (error) {
    const message =
      !query && error.code === "invalid_query"
        ? "logs.invalidQuery"
        : errorMessage(error);
    notice = (
      <Alert
        showIcon
        type="error"
        title={t(message)}
        description={page ? t("logs.previous") : undefined}
      />
    );
  } else if (loading && !page) {
    notice = <span role="status">{t("logs.loading")}</span>;
  }
  return (
    <PageContainer className="management-page logs-page" title={t("menu.logs")}>
      <ProCard variant="outlined">
        <div className="management-list-toolbar">
          <Checkbox
            checked={automatic && pollable}
            disabled={!pollable}
            onChange={(e) => setAutomatic(e.target.checked)}
          >
            {t("logs.auto", { seconds })}
          </Checkbox>
          <Button
            icon={<ReloadOutlined aria-hidden />}
            loading={loading}
            disabled={blocked || draft}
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
                  <AccessSearch
                    edit={() => setEditing(true)}
                    search={(query, minutes) => {
                      setEditing(false);
                      setFilter({ query, minutes });
                    }}
                  />
                  {!query && notice}
                  {accessPage && (
                    <AccessLog
                      page={accessPage}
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
