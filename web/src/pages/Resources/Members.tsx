import { Link } from "@umijs/max";
import {
  Alert,
  Button,
  Drawer,
  Input,
  Modal,
  Select,
  Space,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useCallback, useState, type ReactNode } from "react";
import { queries } from "../../api/contract";
import { ApiError } from "../../api/error";
import { errorMessage } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import type { Address, Pool, RoutingMutation } from "../../api/routing";
import { readPolicyView, type Saved } from "../../api/scope";
import { useMessages } from "../../hooks/useMessages";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import { useSessionRead } from "../../hooks/useSessionRead";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import { resourcesHref } from "../../routing/scope";

type MemberChange = Extract<RoutingMutation, { pool_id: string }>;

function ResourceId({ label, id }: { label: string; id: string }) {
  return (
    <details>
      <summary
        style={{ cursor: "pointer", minHeight: 44, alignContent: "center" }}
      >
        {label}
      </summary>
      <Typography.Text code copyable className="managed-identifier">
        {id}
      </Typography.Text>
    </details>
  );
}

export default function Members({
  pool,
  peer,
  saved,
  notice,
  close,
}: {
  pool: Pool;
  peer: string | null;
  saved: (change: Saved | null) => void;
  notice: ReactNode;
  close: () => void;
}) {
  const { t } = useMessages();
  const pages = useCursorPages();
  const { cursor } = pages;
  const { view, loading, saving, denied, disabled, errors, save, refresh } =
    usePolicyEditor(
      useCallback(
        (client, signal) =>
          readPolicyView(client, peer, signal, () =>
            client.poolMembers(
              peer,
              pool.id,
              {
                after: cursor,
                limit: queries["/proxy/pools/{resource}/members"].limit.default,
              },
              signal,
            ),
          ),
        [pool.id, cursor, peer],
      ),
      pool.state === "retired",
    );
  const [remove, setRemove] = useState<string | null>(null);
  const [manual, setManual] = useState(false);
  const [addressId, setAddressId] = useState("");
  const busy = saving || (peer !== null && loading);
  const listBusy = loading || saving || !!remove;
  const page = view?.data;
  const revision = page?.revision;
  const addressPages = useCursorPages();
  const after = addressPages.cursor;
  // The member endpoint returns IDs. Resolve labels from one directory page
  // at the same revision, without a remote request for every member.
  const directory = useSessionRead(
    useCallback(
      async (client, signal) => {
        const result = await client.routingCatalog(
          peer,
          "addresses",
          {
            after,
            limit: queries["/proxy/addresses"].limit.default,
          },
          signal,
        );
        if (result.revision !== revision)
          throw new ApiError("server", "policy_conflict", 409);
        return result;
      },
      [peer, after, revision],
    ),
    { enabled: !!page },
  );
  const addresses =
    directory.value?.items.filter((item): item is Address => "ip" in item) ??
    [];
  const candidates = addresses.filter(
    (item) =>
      item.state !== "retired" &&
      item.ip.includes(":") === (pool.family === "v6") &&
      !page?.items.includes(item.id),
  );
  const selected = addresses.find((item) => item.id === addressId);
  const removing = addresses.find((item) => item.id === remove);
  const invalid = manual && !!addressId && !canonicalId(addressId);
  const canAdd = selected
    ? candidates.includes(selected)
    : manual && canonicalId(addressId);
  const label = (item: Address) =>
    `${item.ip} · ${item.name} · ${t(`resources.${item.state}`)}`;

  function change(action: MemberChange["action"], address_id: string) {
    saved(null);
    return save({ action, pool_id: pool.id, address_id }, (result) => {
      setRemove(null);
      setAddressId("");
      if (result) {
        saved(result);
        // Keep editing against the new list. The catalog reloads on close.
        void refresh();
      }
    });
  }
  const columns: ColumnsType<{ id: string }> = [
    {
      title: t("resources.memberAddress"),
      dataIndex: "id",
      render: (_, row) => {
        const address = addresses.find((item) => item.id === row.id);
        return address ? (
          <Space orientation="vertical" size={0}>
            <Typography.Text strong style={{ overflowWrap: "anywhere" }}>
              {label(address)}
            </Typography.Text>
            <ResourceId label={t("resources.addressId")} id={row.id} />
          </Space>
        ) : (
          <Typography.Text code copyable className="managed-identifier">
            {row.id}
          </Typography.Text>
        );
      },
    },
    {
      title: t("users.actions"),
      render: (_, row) => (
        <Space wrap>
          {!listBusy && (
            <Link to={resourcesHref(peer, row.id)}>
              {t("resources.lookupOpen")}
            </Link>
          )}
          <Button
            danger
            size="small"
            disabled={disabled || !!remove}
            onClick={() => setRemove(row.id)}
          >
            {t("resources.removeMember")}
          </Button>
        </Space>
      ),
    },
  ];
  return (
    <Drawer
      open
      size="large"
      title={`${t("resources.members")} — ${pool.name} · IP${pool.family}`}
      onClose={() => !busy && !remove && close()}
      closable={!busy}
      mask={{ closable: !busy }}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} className="full-width">
        <div className="management-scope-bar">
          <ResourceId label={t("resources.poolId")} id={pool.id} />
          <Button onClick={refresh} disabled={listBusy} loading={loading}>
            {t("users.refresh")}
          </Button>
        </div>
        {notice}
        {denied && (
          <Alert
            type="warning"
            showIcon
            title={t(
              peer === null
                ? "control.locallyManaged"
                : "resources.remoteWriteHint",
            )}
          />
        )}
        {errors.map((error) => (
          <Alert key={error} type="error" showIcon title={t(error)} />
        ))}
        {directory.error && (
          <Alert
            type="warning"
            showIcon
            title={t(errorMessage(directory.error))}
            description={t("resources.directoryUnavailable")}
          />
        )}
        <Space orientation="vertical" className="full-width">
          <div className="management-scope-bar">
            {manual ? (
              <Input
                style={{ flex: "1 1 240px" }}
                aria-label={t("resources.lookupId")}
                placeholder={t("resources.lookupId")}
                aria-invalid={invalid}
                status={invalid ? "error" : undefined}
                disabled={disabled || !!remove}
                value={addressId}
                onChange={(event) => setAddressId(event.target.value)}
                spellCheck={false}
                autoComplete="off"
              />
            ) : (
              <Select
                style={{ flex: "1 1 240px", minWidth: 0, height: "auto" }}
                styles={{
                  content: { whiteSpace: "normal", overflowWrap: "anywhere" },
                }}
                aria-label={t("resources.chooseAddress")}
                placeholder={t("resources.chooseAddress")}
                showSearch={{ optionFilterProp: "label" }}
                allowClear
                value={addressId || undefined}
                onChange={(value) => setAddressId(value ?? "")}
                loading={directory.loading}
                disabled={disabled || !!remove || !directory.value}
                notFoundContent={t("resources.noCandidates")}
                options={candidates.map((item) => ({
                  value: item.id,
                  label: label(item),
                }))}
                optionRender={(option) => (
                  <div
                    style={{ whiteSpace: "normal", overflowWrap: "anywhere" }}
                  >
                    {option.label}
                  </div>
                )}
              />
            )}
            <Button
              disabled={disabled || !!remove}
              onClick={() => {
                setManual(!manual);
                setAddressId("");
              }}
            >
              {t(manual ? "resources.selectFromList" : "resources.enterId")}
            </Button>
            <Button
              type="primary"
              disabled={disabled || !!remove || !canAdd}
              loading={saving && !remove}
              onClick={() => void change("add_pool_member", addressId)}
            >
              {t("resources.addMember")}
            </Button>
          </div>
          {invalid && (
            <Typography.Text type="danger" role="alert">
              {t("resources.idRule")}
            </Typography.Text>
          )}
          {selected &&
            (manual ? (
              <Typography.Text style={{ overflowWrap: "anywhere" }}>
                {label(selected)}
              </Typography.Text>
            ) : (
              <ResourceId
                key={selected.id}
                label={t("resources.addressId")}
                id={selected.id}
              />
            ))}
          {!manual && (after || directory.value?.next_cursor) && (
            <CursorPager
              pages={addressPages}
              next={directory.value?.next_cursor}
              disabled={listBusy || directory.loading}
              leading={
                <Typography.Text>{t("resources.addresses")}</Typography.Text>
              }
              beforeChange={() => setAddressId("")}
            />
          )}
          <Typography.Text type="secondary">
            {t("resources.memberHint")}
          </Typography.Text>
        </Space>
        <Table<{ id: string }>
          size="middle"
          rowKey="id"
          columns={columns}
          dataSource={page?.items.map((id) => ({ id })) ?? []}
          loading={loading}
          pagination={false}
          locale={{
            emptyText: page ? (
              <Typography.Text type="secondary">
                {t("resources.emptyMembers")}
              </Typography.Text>
            ) : (
              "—"
            ),
          }}
        />
        {(cursor || page?.next_cursor) && (
          <CursorPager
            pages={pages}
            next={page?.next_cursor}
            disabled={listBusy}
            leading={
              <Typography.Text>{t("resources.members")}</Typography.Text>
            }
            beforeChange={() => setAddressId("")}
          />
        )}
      </Space>
      {remove && (
        <Modal
          open
          title={`${t("resources.removeMember")} — ${pool.name} · IP${pool.family}`}
          onCancel={() => !busy && setRemove(null)}
          onOk={() => void change("remove_pool_member", remove)}
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
          confirmLoading={busy}
          okButtonProps={{ danger: true, disabled }}
          cancelButtonProps={{ disabled: busy }}
          closable={!busy}
          mask={{ closable: false }}
        >
          <Typography.Paragraph>
            {t("resources.removeHint")}
          </Typography.Paragraph>
          {removing && (
            <Typography.Paragraph style={{ overflowWrap: "anywhere" }}>
              {label(removing)}
            </Typography.Paragraph>
          )}
          <Typography.Text code className="managed-identifier">
            {remove}
          </Typography.Text>
        </Modal>
      )}
    </Drawer>
  );
}
