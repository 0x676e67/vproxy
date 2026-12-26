import { PageContainer, ProCard } from "@ant-design/pro-components";
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import { useLocation } from "@umijs/max";
import {
  Alert,
  Button,
  Checkbox,
  Flex,
  Input,
  Modal,
  Select,
  Tabs,
  Tag,
  Typography,
} from "antd";
import {
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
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
import JournalSearch, {
  journalQuery,
  type JournalFilter,
} from "./JournalSearch";
import { downloadLog, LogStorage, LogTime } from "./LogTools";
import AccessSummary, { filterSources } from "./AccessSummary";
import "./logs.css";

type AccessPage = ReadResult<"/logs/access">;
type RuntimePage = ReadResult<"/logs/runtime">;
type AuditPage = ReadResult<"/logs/audit">;
type AuditQuery = Query<"/logs/audit">;

const pagination = {
  pageSize: 12,
  showSizeChanger: false,
  simple: { readOnly: true },
  hideOnSinglePage: true,
};

function JournalResults({
  page,
  children,
  proxy,
}: {
  page: AccessPage | RuntimePage;
  children: ReactNode;
  proxy?: boolean;
}) {
  const { t } = useMessages();
  const gap = page.truncated && (
    <Alert showIcon type="warning" title={t("logs.accessGap")} />
  );
  if (!page.items.length && gap) return gap;
  return (
    <>
      <Typography.Text type="secondary">
        {t(proxy ? "logs.accessScope" : "logs.runtimeScope", {
          count: page.items.length,
        })}{" "}
        {proxy && page.items.length > 0 && t("logs.sharedIp")}
      </Typography.Text>
      {gap}
      {children}
    </>
  );
}

function RuntimeLog({ page }: { page: RuntimePage }) {
  const { t } = useMessages();
  return (
    <JournalResults page={page}>
      <DataTable
        className="log-runtime"
        size="small"
        tableLayout="fixed"
        pagination={pagination}
        locale={{ emptyText: t("logs.noRuntime") }}
        dataSource={page.items.map((entry, key) => ({ ...entry, key }))}
        columns={[
          {
            title: t("logs.time"),
            width: "18%",
            render: (_, entry) => <LogTime value={entry.observed_at_unix_ms} />,
          },
          {
            title: t("logs.level"),
            width: 104,
            render: (_, { level }) => (
              <Tag
                color={
                  level === "error"
                    ? "error"
                    : level === "warn"
                      ? "warning"
                      : "default"
                }
              >
                {t(`logs.level.${level}`)}
              </Tag>
            ),
          },
          { title: t("logs.component"), dataIndex: "component", width: "24%" },
          { title: t("logs.message"), dataIndex: "message" },
        ]}
      />
    </JournalResults>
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
  return (
    <JournalResults proxy page={page}>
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
            render: (_, { outcome, status, target_port, tls_failure }) => (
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
                {tls_failure && <div>{t(`logs.tls.${tls_failure}`)}</div>}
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
    </JournalResults>
  );
}

function AuditLog({
  page,
  source,
  setSource,
}: {
  page: AuditPage;
  source: Schema<"AuditSource"> | "";
  setSource: (source: Schema<"AuditSource"> | "") => void;
}) {
  const { t } = useMessages();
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
          emptyText: t(source ? "logs.noMatch" : "logs.noAudit"),
        }}
        dataSource={page.items.map((entry, key) => ({ ...entry, key }))}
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

function AuditSearch({
  edit,
  search,
}: {
  edit: () => void;
  search: (query: AuditQuery) => void;
}) {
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
      onChange={edit}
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
  const [selection, setSelection] = useState<
    | { tab: "access" | "runtime" }
    | {
        tab: "audit";
        query: AuditQuery;
        tracing?: boolean;
        editing?: boolean;
        source?: Schema<"AuditSource"> | "";
      }
  >({ tab: "access" });
  const { tab } = selection;
  const [dialog, setDialog] = useState<"storage" | "export" | "failed" | null>(
    null,
  );
  const [automatic, setAutomatic] = useState(true);
  const origin = useRef<HTMLElement | null>(null);
  const [accessFilter, setAccessFilter] = useState<JournalFilter>({
    query: {},
    minutes: 0,
  });
  const [runtimeFilter, setRuntimeFilter] = useState<JournalFilter>({
    query: {},
    minutes: 0,
  });
  const auditQuery = selection.tab === "audit" ? selection.query : undefined;
  const source = selection.tab === "audit" ? selection.source : undefined;
  const { detail } = accessFilter;
  const showingSummary = accessFilter.summary && !detail;
  const log = tab === "access" && showingSummary ? "access_summary" : tab;
  const summary = useSessionRead(
    useCallback(
      async (client, signal) => {
        const query = journalQuery(
          accessFilter.query,
          accessFilter.minutes,
          true,
        );
        return { ...(await client.accessSummary(query, signal)), query };
      },
      [accessFilter.query, accessFilter.minutes],
    ),
    { enabled: !!accessFilter.summary, retain: "loading" },
  );
  const access = useSessionRead(
    useCallback(
      async (client, signal) => {
        const query =
          detail ?? journalQuery(accessFilter.query, accessFilter.minutes);
        return { ...(await client.accessLog(query, signal)), query };
      },
      [accessFilter.query, accessFilter.minutes, detail],
    ),
    { enabled: !showingSummary, retain: "failure" },
  );
  const runtime = useSessionRead(
    useCallback(
      async (client, signal) => {
        const query = journalQuery(runtimeFilter.query, runtimeFilter.minutes);
        return { ...(await client.runtimeLog(query, signal)), query };
      },
      [runtimeFilter.query, runtimeFilter.minutes],
    ),
    { enabled: tab === "runtime", retain: "loading" },
  );
  const audit = useSessionRead(
    useCallback(
      (client, signal) => client.auditLog(auditQuery ?? {}, signal),
      [auditQuery],
    ),
    { enabled: !!auditQuery, retain: "failure" },
  );

  const { refresh, blocked, loading, error } = {
    access,
    access_summary: summary,
    runtime,
    audit,
  }[log];
  const seconds = tab === "audit" ? 30 : 5;
  const filter = tab === "runtime" ? runtimeFilter : accessFilter;
  const draft = selection.tab === "audit" ? selection.editing : filter.editing;
  const pollable =
    !error &&
    !draft &&
    (tab === "audit" || (!filter.summary && !filter.query.until_unix_ms));
  useEffect(() => {
    if (!automatic || !pollable || blocked || loading || dialog) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, seconds * 1000);
    return () => clearInterval(timer);
  }, [automatic, pollable, blocked, loading, refresh, seconds, dialog]);

  const accessPage =
    access.error &&
    (access.error.kind !== "network" || !access.value?.items.length)
      ? null
      : access.value;
  const auditPage = audit.value && {
    ...audit.value,
    query: auditQuery,
    items: source
      ? audit.value.items.filter((entry) => entry.source === source)
      : audit.value.items,
  };
  const quickFilter = accessFilter.summary ?? "all";
  const summaryPage = summary.value && {
    ...summary.value,
    items: filterSources(summary.value.items, quickFilter),
  };
  const page = {
    access: accessPage,
    access_summary: summaryPage,
    runtime: runtime.value,
    audit: auditPage,
  }[log];
  const ready = !blocked && !draft && !loading && !error;
  const exportable = ready && !!page?.items.length;
  const close = () => setDialog(null);
  function save() {
    if (!exportable) return;
    try {
      downloadLog(
        log,
        JSON.stringify(
          {
            log,
            scope: "loaded_results",
            exported_at_unix_ms: String(Date.now()),
            query: page.query,
            source_filter: source || undefined,
            quick_filter: log === "access_summary" ? quickFilter : undefined,
            truncated: page.truncated,
            items: page.items,
          },
          null,
          2,
        ),
      );
      close();
    } catch {
      setDialog("failed");
    }
  }

  let notice;
  if (draft) {
    notice = <span role="status">{t("logs.pending")}</span>;
  } else if (error) {
    const message =
      tab !== "audit" && error.code === "invalid_query"
        ? tab === "access"
          ? "logs.invalidQuery"
          : "logs.invalidRuntimeQuery"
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
          <Flex gap={8} wrap>
            <Button onClick={() => setDialog("storage")}>
              {t("logs.storage")}
            </Button>
            <Button
              icon={<DownloadOutlined aria-hidden />}
              disabled={!exportable}
              onClick={() => setDialog("export")}
            >
              {t("logs.export")}
            </Button>
          </Flex>
        </div>
        <Tabs
          tabBarGutter={14}
          animated={{
            tabPane: false,
            tabPaneMotion: {
              // The active pane can still be display:none until Tabs reveals it.
              onVisibleChanged(visible) {
                if (visible && tab === "access" && origin.current) {
                  origin.current.focus();
                  origin.current = null;
                }
              },
            },
          }}
          activeKey={tab}
          onChange={(key) => {
            if (key !== "access") origin.current = null;
            setSelection(
              key === "audit"
                ? { tab: "audit", query: {} }
                : { tab: key === "runtime" ? "runtime" : "access" },
            );
          }}
          items={[
            {
              key: "access",
              label: t("logs.access"),
              children: (
                <Flex vertical gap={16}>
                  {detail && (
                    <Button
                      autoFocus
                      className="log-back"
                      icon={<ArrowLeftOutlined aria-hidden />}
                      onClick={() =>
                        setAccessFilter({
                          ...accessFilter,
                          detail: undefined,
                          editing: false,
                        })
                      }
                    >
                      {t("logs.backToSummary")}
                    </Button>
                  )}
                  <JournalSearch
                    key={detail?.source_ip ?? "access"}
                    filter={accessFilter}
                    update={setAccessFilter}
                  />
                  {tab === "access" && notice}
                  {summaryPage && (
                    <AccessSummary
                      page={summaryPage}
                      filter={quickFilter}
                      setFilter={(summary) =>
                        setAccessFilter({ ...accessFilter, summary })
                      }
                      hidden={!!detail}
                      disabled={!ready}
                      inspect={(source_ip) => {
                        const { since_unix_ms, until_unix_ms } =
                          summaryPage.query;
                        setAccessFilter({
                          ...accessFilter,
                          detail: { source_ip, since_unix_ms, until_unix_ms },
                        });
                      }}
                    />
                  )}
                  {accessPage && (
                    <AccessLog
                      page={accessPage}
                      trace={(id, button) => {
                        origin.current = button;
                        setSelection({
                          tab: "audit",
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
              children: selection.tab === "audit" && (
                <Flex vertical gap={16}>
                  {selection.tracing ? (
                    <Flex align="center" gap={12} wrap>
                      <Button
                        autoFocus
                        icon={<ArrowLeftOutlined aria-hidden />}
                        onClick={() => setSelection({ tab: "access" })}
                      >
                        {t("logs.back")}
                      </Button>
                      <strong>
                        {t("logs.credential")} {selection.query.resource_id}
                      </strong>
                      <Button
                        onClick={() => {
                          origin.current = null;
                          setSelection({ tab: "audit", query: {} });
                        }}
                      >
                        {t("logs.showAll")}
                      </Button>
                    </Flex>
                  ) : (
                    <AuditSearch
                      edit={() => setSelection({ ...selection, editing: true })}
                      search={(query) => setSelection({ tab: "audit", query })}
                    />
                  )}
                  {notice}
                  {auditPage && (
                    <AuditLog
                      page={auditPage}
                      source={source ?? ""}
                      setSource={(source) =>
                        setSelection({ ...selection, source })
                      }
                    />
                  )}
                </Flex>
              ),
            },
            {
              key: "runtime",
              label: t("logs.runtime"),
              children: (
                <Flex vertical gap={16}>
                  <JournalSearch
                    runtime
                    filter={runtimeFilter}
                    update={setRuntimeFilter}
                  />
                  {tab === "runtime" && notice}
                  {runtime.value && <RuntimeLog page={runtime.value} />}
                </Flex>
              ),
            },
          ]}
        />
      </ProCard>
      <LogStorage open={dialog === "storage"} close={close} />
      <Modal
        open={dialog === "export" || dialog === "failed"}
        title={t(
          log === "access_summary" ? "logs.exportSummary" : "logs.exportTitle",
          { count: page?.items.length ?? 0 },
        )}
        okText={t("logs.export")}
        cancelText={t("logs.cancel")}
        okButtonProps={{ disabled: !exportable }}
        onOk={save}
        onCancel={close}
      >
        <Flex vertical gap={12}>
          <span>{t("logs.privacy")}</span>
          {page?.truncated && (
            <Alert
              showIcon
              type="warning"
              title={t(
                log === "access_summary" ? "logs.summaryGap" : "logs.exportGap",
              )}
            />
          )}
          {dialog === "failed" && (
            <Alert showIcon type="error" title={t("logs.exportFailed")} />
          )}
        </Flex>
      </Modal>
    </PageContainer>
  );
}

export default function LogsPage() {
  return useLocation().search ? <ScopeError /> : <Workspace />;
}
