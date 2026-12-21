import {
  resourceLocation,
  resourcesHref,
  scopeHref,
  trafficHref,
} from "../../routing/scope";
import { PageContainer, ProCard } from "@ant-design/pro-components";
import { DownOutlined, SearchOutlined } from "@ant-design/icons";
import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Dropdown,
  Input,
  Modal,
  Space,
  Tabs,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation } from "@umijs/max";
import { policyState } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import { queries } from "../../api/contract";
import { readPolicyView, type Saved } from "../../api/scope";
import { useManagement } from "../../auth/context";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import {
  routingToken,
  type Address,
  type Pool,
  type Prefix,
  type Resource,
  type ResourceKind,
  type RoutingMutation,
} from "../../api/routing";
import { type Target } from "../../api/targets";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import Members from "./Members";
import ResourceForm from "./ResourceForm";
import Health from "./Health";
import ScopePicker from "../../components/ScopePicker";
import PresetEditor from "../../components/Presets/Editor";
import ScopeError from "../../components/ScopeError";
import { useScopeNavigation } from "../../routing/ScopeNavigation";
import AddressLookup, { AddressFinder } from "./AddressLookup";

type Dialog =
  | { kind: "create"; prefix?: Prefix }
  | { kind: "details"; resource: Resource }
  | { kind: "members" | "preset"; pool: Pool }
  | {
      kind: "confirm";
      resource: Resource;
      title: MessageKey;
      hint: MessageKey;
      change: RoutingMutation;
    };

function valueOfResource(row: Resource) {
  if ("cidr" in row) return row.cidr;
  if ("ip" in row) return row.ip;
  return `IP${row.family}`;
}

function Catalog({
  kind,
  onBusy,
  peer,
  onTarget,
  onHealth,
  onFind,
}: {
  kind: ResourceKind;
  onBusy: (busy: boolean) => void;
  peer: string | null;
  onTarget: (target: Target | null) => void;
  onHealth: (address: Address) => void;
  onFind: (id: string) => void;
}) {
  const { t } = useMessages();
  const pages = useCursorPages();
  const { cursor } = pages;
  const limit = queries[`/proxy/${kind}`].limit.default;
  const {
    view,
    loading,
    saving,
    denied,
    disabled: writeBlocked,
    errors,
    save,
    refresh,
  } = usePolicyEditor(
    useCallback(
      (client, signal) =>
        readPolicyView(client, peer, signal, () =>
          client.routingCatalog(peer, kind, { after: cursor, limit }, signal),
        ),
      [kind, cursor, limit, peer],
    ),
  );
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [saved, setSaved] = useState<Saved | null>(null);
  const [filter, setFilter] = useState("");
  const [lookup, setLookup] = useState(false);
  const returnFocus = useRef<HTMLElement | null>(null);
  const busy = loading || dialog !== null;
  const disabled = writeBlocked || dialog !== null;
  const page = view?.data;
  const policy = view?.context.policy;
  const detail = dialog?.kind === "details" ? dialog.resource : null;
  const term = filter.trim();
  const query = term.toLowerCase();
  const rows = page?.items.filter(
    (row) =>
      row.name.toLowerCase().includes(query) ||
      valueOfResource(row).toLowerCase().includes(query) ||
      row.id.includes(term),
  );
  useEffect(() => {
    if (view) onTarget(view.context.target);
  }, [view, onTarget]);
  useEffect(() => {
    if (!busy) return;
    onBusy(true);
    return () => onBusy(false);
  }, [busy, onBusy]);
  useEffect(() => {
    if (busy || !returnFocus.current) return;
    returnFocus.current.focus();
    returnFocus.current = null;
  }, [busy]);

  function openDialog(next: Dialog) {
    setSaved(null);
    setDialog(next);
  }
  function close() {
    setDialog(null);
  }
  function reload() {
    close();
    void refresh();
  }
  function complete(result: Saved | null) {
    close();
    setSaved(result);
    if (result) void refresh();
  }

  const savedNotice = saved && (
    <Alert
      type={saved.applied === false ? "warning" : "success"}
      showIcon
      title={
        peer === null
          ? t("resources.saved", { revision: saved.revision })
          : t(saved.applied ? "change.applied" : "change.saved")
      }
    />
  );
  const columns: ColumnsType<Resource> = [
    {
      title: t("resources.name"),
      dataIndex: "name",
      render: (_, row) => (
        <Space orientation="vertical" size={0}>
          <Typography.Text strong style={{ overflowWrap: "anywhere" }}>
            {row.name}
          </Typography.Text>
          <Typography.Text code copyable className="managed-identifier">
            {row.id}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t(
        kind === "prefixes"
          ? "resources.cidr"
          : kind === "addresses"
            ? "resources.ip"
            : "resources.family",
      ),
      render: (_, row) => (
        <Typography.Text style={{ overflowWrap: "anywhere" }}>
          {valueOfResource(row)}
        </Typography.Text>
      ),
    },
    {
      title: t(kind === "prefixes" ? "users.state" : "resources.selection"),
      render: (_, row) => {
        const status =
          "retired" in row
            ? row.retired
              ? "retired"
              : "registered"
            : row.state;
        return (
          <Tag
            color={
              status === "retired"
                ? "default"
                : status === "draining"
                  ? "orange"
                  : "blue"
            }
          >
            {t(`resources.${status}`)}
          </Tag>
        );
      },
    },
    ...(kind === "pools"
      ? [
          {
            title: t("resources.memberCount"),
            render: (_: unknown, row: Resource) =>
              "member_count" in row ? row.member_count : "—",
          },
        ]
      : []),
    {
      title: t("users.actions"),
      render: (_, row) => {
        const retired =
          "retired" in row ? row.retired : row.state === "retired";
        const active = "state" in row && row.state === "active";
        const stateTitle = active ? "resources.drain" : "resources.resume";
        return (
          <Space wrap>
            {"member_count" in row && (
              <Button
                size="small"
                disabled={busy}
                onClick={() => openDialog({ kind: "members", pool: row })}
              >
                {t("resources.members")}
              </Button>
            )}
            {"ip" in row && (
              <Button
                size="small"
                disabled={busy}
                onClick={() => onHealth(row)}
              >
                {t("resources.health")}
              </Button>
            )}
            {"cidr" in row && (
              <Button
                size="small"
                disabled={disabled || retired}
                onClick={() => openDialog({ kind: "create", prefix: row })}
              >
                {t("resources.register.addresses")}
              </Button>
            )}
            <Button
              size="small"
              disabled={busy}
              onClick={() => openDialog({ kind: "details", resource: row })}
            >
              {t("resources.details")}
            </Button>
            <Dropdown
              trigger={["click"]}
              autoFocus
              disabled={busy}
              onOpenChange={(open, info) => {
                if (!open && info.source === "trigger")
                  returnFocus.current = null;
              }}
              menu={{
                items: [
                  "family" in row
                    ? { key: "preset", label: t("presets.title") }
                    : null,
                  "family" in row ? { type: "divider" } : null,
                  "state" in row
                    ? {
                        key: "state",
                        label: t(stateTitle),
                        disabled: disabled || retired,
                      }
                    : null,
                  {
                    key: "retire",
                    label: t("resources.retire"),
                    danger: true,
                    disabled: disabled || retired,
                  },
                ],
                onClick: ({ key, domEvent }) => {
                  if ("key" in domEvent) domEvent.preventDefault();
                  if (key === "preset" && "family" in row) {
                    openDialog({ kind: "preset", pool: row });
                    return;
                  }
                  const retire = key === "retire";
                  const state = retire
                    ? "retired"
                    : active
                      ? "draining"
                      : "active";
                  openDialog({
                    kind: "confirm",
                    resource: row,
                    title: retire ? "resources.retire" : stateTitle,
                    hint: retire
                      ? "resources.retireHint"
                      : "resources.drainHint",
                    change:
                      "cidr" in row
                        ? { action: "retire_prefix", id: row.id }
                        : {
                            action:
                              "ip" in row
                                ? "set_address_state"
                                : "set_pool_state",
                            id: row.id,
                            state,
                          },
                  });
                },
              }}
            >
              <Button
                size="small"
                disabled={busy}
                aria-haspopup="menu"
                onClick={(event) => {
                  returnFocus.current = event.currentTarget;
                }}
              >
                {t("users.moreActions")} <DownOutlined aria-hidden />
              </Button>
            </Dropdown>
          </Space>
        );
      },
    },
  ];
  return (
    <Space orientation="vertical" size={16} className="full-width">
      {peer === null && view?.context.policy.controller_node_id && (
        <Alert
          type="warning"
          showIcon
          title={t("control.locallyManaged")}
          description={t("control.ownerHint")}
        />
      )}
      {peer !== null && denied && (
        <Alert
          type="warning"
          showIcon
          title={t("control.grantRequired")}
          description={t("resources.remoteWriteHint")}
        />
      )}
      {errors.map((error) => (
        <Alert key={error} type="error" showIcon title={t(error)} />
      ))}
      {dialog?.kind !== "members" && savedNotice}
      <Space wrap>
        <Typography.Text>
          {t("resources.globalRevision")}: {page?.revision ?? "—"}
        </Typography.Text>
        <Typography.Text>
          {t("users.appliedRevision")}: {policy?.applied_revision ?? "—"}
        </Typography.Text>
        {policy && <Tag>{t(policyState(policy))}</Tag>}
      </Space>
      <ProCard variant="outlined">
        <div className="management-list-toolbar">
          <Input
            type="search"
            prefix={<SearchOutlined aria-hidden />}
            aria-label={t(`resources.filter.${kind}`)}
            placeholder={t(`resources.filter.${kind}`)}
            style={{ flex: "1 1 240px", maxWidth: 380 }}
            autoComplete="off"
            allowClear
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
          />
          <Space wrap>
            {kind === "addresses" && (
              <Button
                aria-expanded={lookup}
                disabled={busy}
                onClick={() => {
                  if (!lookup && canonicalId(term)) onFind(term);
                  else setLookup(!lookup);
                }}
              >
                {t("resources.lookupTitle")}
              </Button>
            )}
            <Button
              aria-label={t("users.refresh")}
              aria-busy={loading}
              loading={loading}
              disabled={busy}
              onClick={refresh}
            >
              {t("users.refresh")}
            </Button>
            <Button
              type="primary"
              disabled={disabled}
              onClick={() => openDialog({ kind: "create" })}
            >
              {t(`resources.register.${kind}`)}
            </Button>
          </Space>
        </div>
        {lookup && (
          <AddressFinder address={null} blocked={busy} onFind={onFind} />
        )}
        <Table<Resource>
          size="middle"
          rowKey="id"
          columns={columns}
          dataSource={rows}
          loading={loading}
          pagination={false}
          locale={{
            emptyText: page ? (
              <Typography.Text type="secondary">
                {query
                  ? t("resources.noMatches")
                  : t(`resources.empty.${kind}`)}
              </Typography.Text>
            ) : (
              "—"
            ),
          }}
        />
        {(cursor || page?.next_cursor) && (
          <div className="management-admission-note">
            <CursorPager
              pages={pages}
              next={page?.next_cursor}
              disabled={busy}
            />
          </div>
        )}
      </ProCard>
      {dialog?.kind === "create" && (
        <ResourceForm
          kind={dialog.prefix ? "addresses" : kind}
          prefix={dialog.prefix}
          busy={saving}
          close={close}
          submit={(change) =>
            save(change, (result) => {
              if (result) setFilter("");
              complete(result);
            })
          }
        />
      )}
      {dialog?.kind === "confirm" && (
        <Modal
          open
          title={t(dialog.title) + " — " + dialog.resource.name}
          onOk={() => void save(dialog.change, complete)}
          onCancel={() => !saving && close()}
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
          confirmLoading={saving}
          okButtonProps={{ danger: true, disabled: writeBlocked }}
          cancelButtonProps={{ disabled: saving }}
          closable={!saving}
          mask={{ closable: false }}
        >
          <Typography.Paragraph>
            {valueOfResource(dialog.resource)}{" "}
            <Typography.Text code>{dialog.resource.id}</Typography.Text>
          </Typography.Paragraph>
          <Typography.Paragraph>{t(dialog.hint)}</Typography.Paragraph>
        </Modal>
      )}
      {detail && (
        <Drawer
          open
          size="large"
          title={detail.name}
          onClose={close}
          destroyOnHidden
        >
          <Alert type="info" showIcon title={t("resources.healthHint")} />
          {"member_count" in detail && (
            <Link to={trafficHref({ kind: "pool", id: detail.id }, peer)}>
              {t("traffic.open")}
            </Link>
          )}
          <Descriptions
            column={1}
            items={[
              {
                key: "id",
                label: t("resources.id"),
                children: (
                  <Typography.Text code copyable>
                    {detail.id}
                  </Typography.Text>
                ),
              },
              {
                key: "revision",
                label: t("resources.revision"),
                children: detail.revision,
              },
              {
                key: "value",
                label:
                  "cidr" in detail
                    ? t("resources.cidr")
                    : "ip" in detail
                      ? t("resources.ip")
                      : t("resources.family"),
                children: valueOfResource(detail),
              },
              ...("prefix_id" in detail
                ? [
                    {
                      key: "prefix",
                      label: t("resources.prefixId"),
                      children: detail.prefix_id ?? "—",
                    },
                  ]
                : []),
              ...(!("cidr" in detail)
                ? [
                    {
                      key: "selector",
                      label: t("resources.selector"),
                      children: (
                        <Typography.Text
                          code
                          copyable
                          className="managed-identifier"
                        >{`-${"ip" in detail ? "exit" : "pool"}-${routingToken(detail.id)}`}</Typography.Text>
                      ),
                    },
                  ]
                : []),
            ]}
          />
          {!("cidr" in detail) && (
            <Typography.Paragraph type="secondary">
              {t("resources.selectorHint")}
            </Typography.Paragraph>
          )}
        </Drawer>
      )}
      {dialog?.kind === "members" && (
        <Members
          pool={dialog.pool}
          peer={peer}
          saved={setSaved}
          notice={savedNotice}
          close={reload}
        />
      )}
      {dialog?.kind === "preset" && (
        <PresetEditor
          entity={{ kind: "pool", id: dialog.pool.id, name: dialog.pool.name }}
          peer={peer}
          writeBlocked={writeBlocked || dialog.pool.state === "retired"}
          close={reload}
          saved={complete}
        />
      )}
    </Space>
  );
}

function Resources({
  peer,
  address,
  findAddress,
  changeScope,
}: {
  peer: string | null;
  address: string | null;
  findAddress: (id: string | null) => void;
  changeScope: (peer: string | null) => void;
}) {
  const { controller } = useManagement();
  const { t } = useMessages();
  const [kind, setKind] = useState<ResourceKind | "observations">("addresses");
  const [observed, setObserved] = useState<Address | null>(null);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<Target | null>(null);
  const [lookupReading, setLookupReading] = useState(false);
  const [lookupVersion, setLookupVersion] = useState(0);

  function lookup(id: string) {
    if (id === address) setLookupVersion((version) => version + 1);
    findAddress(id);
  }

  function showHealth(row: Address) {
    setObserved(row);
    setKind("observations");
    if (address !== null) findAddress(null);
  }

  return (
    <PageContainer className="management-page" title={t("resources.title")}>
      <Space orientation="vertical" size={16} className="full-width">
        <ScopePicker
          value={peer}
          onChange={changeScope}
          disabled={busy}
          selected={selected}
        />
        {address !== null && (
          <AddressFinder
            address={address}
            blocked={lookupReading}
            onFind={lookup}
          />
        )}
        {address !== null ? (
          <AddressLookup
            key={`${peer ?? "local"}:${address}:${lookupVersion}`}
            peer={peer}
            id={address}
            onTarget={setSelected}
            onLoading={setLookupReading}
            onHealth={showHealth}
            browse={() => {
              setKind("addresses");
              findAddress(null);
            }}
          />
        ) : (
          <>
            <Tabs
              activeKey={kind}
              onChange={(value) => {
                if (!busy) {
                  setObserved(null);
                  setKind(value as ResourceKind | "observations");
                }
              }}
              items={(
                ["addresses", "pools", "prefixes", "observations"] as const
              ).map((key) => ({
                key,
                label: t(`resources.${key}`),
                disabled: busy && kind !== key,
              }))}
            />
            {kind === "observations" ? (
              <Health
                peer={peer}
                address={observed}
                showAll={() => setObserved(null)}
                onTarget={setSelected}
                onBusy={setBusy}
              />
            ) : (
              <Catalog
                key={`${controller.generation()}:${kind}`}
                kind={kind}
                onBusy={setBusy}
                peer={peer}
                onTarget={setSelected}
                onFind={lookup}
                onHealth={showHealth}
              />
            )}
          </>
        )}
      </Space>
    </PageContainer>
  );
}
export default function ResourcesPage() {
  const location = useLocation();
  const selectScope = useScopeNavigation();
  let peer: string | null;
  let address: string | null;
  try {
    ({ peer, address } = resourceLocation(location.search));
  } catch {
    return <ScopeError />;
  }
  return (
    <Resources
      key={peer ?? "local"}
      peer={peer}
      address={address}
      findAddress={(id) => selectScope(resourcesHref(peer, id))}
      changeScope={(target) => selectScope(scopeHref("/resources", target))}
    />
  );
}
