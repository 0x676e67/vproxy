import {
  resourceLocation,
  resourcesHref,
  scopeHref,
  trafficHref,
} from "../../routing/scope";
import {
  PageContainer,
  ProTable,
  type ProColumns,
} from "@ant-design/pro-components";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Drawer,
  Modal,
  Space,
  Tabs,
  Tag,
  Typography,
} from "antd";
import { useCallback, useEffect, useState } from "react";
import { Link, useLocation } from "@umijs/max";
import { policyState } from "../../api/messages";
import { queries } from "../../api/contract";
import { readPolicyView, type Saved } from "../../api/scope";
import { useManagement } from "../../auth/context";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import {
  resourceKinds,
  routingToken,
  type Pool,
  type Resource,
  type ResourceKind,
  type RoutingMutation,
} from "../../api/routing";
import { type Target } from "../../api/targets";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import { labelledColumns } from "../../components/DataTable";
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
  | { kind: "create" }
  | { kind: "details"; resource: Resource }
  | { kind: "members" | "preset"; pool: Pool }
  | {
      kind: "confirm";
      name: string;
      title: MessageKey;
      hint: MessageKey;
      change: RoutingMutation;
    };

function Catalog({
  kind,
  onBusy,
  peer,
  onTarget,
}: {
  kind: ResourceKind;
  onBusy: (busy: boolean) => void;
  peer: string | null;
  onTarget: (target: Target | null) => void;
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
  const busy = loading || dialog !== null;
  const disabled = writeBlocked || dialog !== null;
  const page = view?.data;
  const policy = view?.context.policy;
  const detail = dialog?.kind === "details" ? dialog.resource : null;
  useEffect(() => {
    if (view) onTarget(view.context.target);
  }, [view, onTarget]);
  useEffect(() => {
    if (!busy) return;
    onBusy(true);
    return () => onBusy(false);
  }, [busy, onBusy]);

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
  const columns: ProColumns<Resource>[] = [
    {
      title: t("resources.name"),
      dataIndex: "name",
      render: (_, row) => (
        <Space orientation="vertical" size={0}>
          <Typography.Text strong>{row.name}</Typography.Text>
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
      render: (_, row) =>
        "cidr" in row
          ? row.cidr
          : "ip" in row
            ? row.ip
            : row.family === "v4"
              ? "IPv4"
              : "IPv6",
    },
    {
      title: t("users.state"),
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
    { title: t("resources.revision"), dataIndex: "revision" },
    {
      title: t("users.actions"),
      render: (_, row) => {
        const retired =
          "retired" in row ? row.retired : row.state === "retired";
        return (
          <Space wrap>
            <Button
              size="small"
              disabled={busy}
              onClick={() => openDialog({ kind: "details", resource: row })}
            >
              {t("resources.details")}
            </Button>
            {"member_count" in row && (
              <Button
                size="small"
                disabled={busy}
                onClick={() => openDialog({ kind: "members", pool: row })}
              >
                {t("resources.members")}
              </Button>
            )}
            {"member_count" in row && (
              <Button
                size="small"
                disabled={busy}
                onClick={() => openDialog({ kind: "preset", pool: row })}
              >
                {t("presets.title")}
              </Button>
            )}
            {!("retired" in row) && (
              <Button
                size="small"
                disabled={disabled || retired}
                onClick={() => {
                  const next = row.state === "active" ? "draining" : "active";
                  openDialog({
                    kind: "confirm",
                    name: row.name,
                    title:
                      next === "active"
                        ? "resources.resume"
                        : "resources.drain",
                    hint: "resources.drainHint",
                    change: {
                      action:
                        "ip" in row ? "set_address_state" : "set_pool_state",
                      id: row.id,
                      state: next,
                    },
                  });
                }}
              >
                {t(
                  row.state === "active"
                    ? "resources.drain"
                    : "resources.resume",
                )}
              </Button>
            )}
            <Button
              size="small"
              danger
              disabled={disabled || retired}
              onClick={() => {
                openDialog({
                  kind: "confirm",
                  name: row.name,
                  title: "resources.retire",
                  hint: "resources.retireHint",
                  change:
                    "retired" in row
                      ? { action: "retire_prefix", id: row.id }
                      : {
                          action:
                            "ip" in row
                              ? "set_address_state"
                              : "set_pool_state",
                          id: row.id,
                          state: "retired",
                        },
                });
              }}
            >
              {t("resources.retire")}
            </Button>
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
      <ProTable<Resource>
        className="management-data-table"
        rowKey="id"
        columns={labelledColumns(columns)}
        dataSource={page?.items ?? []}
        loading={loading}
        search={false}
        options={false}
        pagination={false}
        scroll={{ x: 1100 }}
        headerTitle={t(`resources.${kind}`)}
        toolBarRender={() => [
          <Button
            key="refresh"
            aria-label={t("users.refresh")}
            aria-busy={loading}
            loading={loading}
            disabled={busy}
            onClick={refresh}
          >
            {t("users.refresh")}
          </Button>,
          <Button
            key="register"
            type="primary"
            disabled={disabled}
            onClick={() => openDialog({ kind: "create" })}
          >
            {t("resources.register")}
          </Button>,
        ]}
      />
      <CursorPager pages={pages} next={page?.next_cursor} disabled={busy} />
      {dialog?.kind === "create" && (
        <ResourceForm
          kind={kind}
          busy={saving}
          close={close}
          submit={(change) => save(change, complete)}
        />
      )}
      {dialog?.kind === "confirm" && (
        <Modal
          open
          title={t(dialog.title) + " — " + dialog.name}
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
                children:
                  "cidr" in detail
                    ? detail.cidr
                    : "ip" in detail
                      ? detail.ip
                      : detail.family === "v4"
                        ? "IPv4"
                        : "IPv6",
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
          <Typography.Paragraph type="secondary">
            {t("resources.selectorHint")}
          </Typography.Paragraph>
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
  const [kind, setKind] = useState<ResourceKind | "observations">(
    address === null ? "prefixes" : "addresses",
  );
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<Target | null>(null);
  const [lookupReading, setLookupReading] = useState(false);
  const [lookupVersion, setLookupVersion] = useState(0);
  const [lookupOpen, setLookupOpen] = useState(address !== null);
  useEffect(() => {
    if (address !== null) setLookupOpen(true);
  }, [address]);
  return (
    <PageContainer
      className="management-page"
      title={t("resources.title")}
      content={t("resources.description")}
    >
      <Space orientation="vertical" size={16} className="full-width">
        <ScopePicker
          value={peer}
          onChange={changeScope}
          disabled={busy}
          selected={selected}
        />
        <Collapse
          size="small"
          activeKey={lookupOpen ? ["lookup"] : []}
          onChange={(keys) => setLookupOpen(keys.length > 0)}
          items={[
            {
              key: "lookup",
              label: t("resources.lookupTitle"),
              children: (
                <AddressFinder
                  address={address}
                  blocked={busy || lookupReading}
                  onFind={(id) => {
                    setKind("addresses");
                    if (id === address)
                      setLookupVersion((version) => version + 1);
                    findAddress(id);
                  }}
                />
              ),
            },
          ]}
        />
        <Alert type="warning" showIcon title={t("resources.inventoryHint")} />
        {address !== null ? (
          <AddressLookup
            key={`${peer ?? "local"}:${address}:${lookupVersion}`}
            peer={peer}
            id={address}
            onTarget={setSelected}
            onLoading={setLookupReading}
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
                if (!busy) setKind(value as ResourceKind | "observations");
              }}
              items={([...resourceKinds, "observations"] as const).map(
                (key) => ({
                  key,
                  label: t(`resources.${key}`),
                  disabled: busy && kind !== key,
                }),
              )}
            />
            {kind === "observations" ? (
              <Health peer={peer} onTarget={setSelected} onBusy={setBusy} />
            ) : (
              <Catalog
                key={`${controller.generation()}:${kind}`}
                kind={kind}
                onBusy={setBusy}
                peer={peer}
                onTarget={setSelected}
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
