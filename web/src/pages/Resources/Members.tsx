import {
  ModalForm,
  ProFormText,
  ProTable,
  type ProColumns,
} from "@ant-design/pro-components";
import { Alert, Button, Drawer, Modal, Space, Typography } from "antd";
import { useCallback, useState, type ReactNode } from "react";
import { queries, schemas } from "../../api/contract";
import { canonicalId } from "../../api/proxy";
import type { Pool, RoutingMutation } from "../../api/routing";
import { readPolicyView, type Saved } from "../../api/scope";
import { useMessages } from "../../hooks/useMessages";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import { labelledColumns } from "../../components/DataTable";
import { fieldRule } from "../../components/fieldRule";

type MemberChange = Extract<RoutingMutation, { pool_id: string }>;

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
  const [dialog, setDialog] = useState<"add" | { remove: string } | null>(null);
  const busy = saving || (peer !== null && loading);
  const listBusy = loading || !!dialog;
  const page = view?.data;

  function change(action: MemberChange["action"], address_id: string) {
    saved(null);
    return save({ action, pool_id: pool.id, address_id }, (result) => {
      setDialog(null);
      if (result) {
        saved(result);
        // Keep editing against the new list. The catalog reloads on close.
        void refresh();
      }
    });
  }
  const columns: ProColumns<{ id: string }>[] = [
    {
      title: t("resources.id"),
      dataIndex: "id",
      render: (_, row) => (
        <Typography.Text code copyable className="managed-identifier">
          {row.id}
        </Typography.Text>
      ),
    },
    {
      title: t("users.actions"),
      render: (_, row) => (
        <Button
          danger
          size="small"
          disabled={disabled || !!dialog}
          onClick={() => setDialog({ remove: row.id })}
        >
          {t("resources.removeMember")}
        </Button>
      ),
    },
  ];
  return (
    <Drawer
      open
      size="large"
      title={`${t("resources.members")} — ${pool.name}`}
      onClose={() => !busy && !dialog && close()}
      closable={!busy}
      mask={{ closable: !busy }}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} className="full-width">
        {notice}
        <Alert
          type="info"
          showIcon
          title={t("resources.memberHint")}
          description={t("resources.poolHint")}
        />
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
        <ProTable<{ id: string }>
          className="management-data-table"
          rowKey="id"
          columns={labelledColumns(columns)}
          dataSource={page?.items.map((id) => ({ id })) ?? []}
          loading={loading}
          search={false}
          options={false}
          pagination={false}
          scroll={{ x: 600 }}
          toolBarRender={() => [
            <Button key="refresh" onClick={refresh} disabled={listBusy}>
              {t("users.refresh")}
            </Button>,
            <Button
              key="add"
              type="primary"
              disabled={disabled || !!dialog}
              onClick={() => setDialog("add")}
            >
              {t("resources.addMember")}
            </Button>,
          ]}
        />
        <CursorPager
          pages={pages}
          next={page?.next_cursor}
          disabled={listBusy}
        />
      </Space>
      {dialog === "add" ? (
        <ModalForm<Pick<MemberChange, "address_id">>
          open
          title={t("resources.addMember")}
          modalProps={{
            onCancel: () => !busy && setDialog(null),
            destroyOnHidden: true,
            mask: { closable: false },
            closable: !busy,
          }}
          submitter={{
            searchConfig: {
              submitText: t("users.save"),
              resetText: t("users.cancel"),
            },
            submitButtonProps: { loading: busy, disabled },
            resetButtonProps: { disabled: busy },
          }}
          onFinish={({ address_id }) => change("add_pool_member", address_id)}
        >
          <ProFormText
            name="address_id"
            label={t("resources.id")}
            fieldProps={{
              disabled: busy,
              maxLength: schemas.Id.maxLength,
              autoComplete: "off",
            }}
            rules={[
              {
                required: true,
                ...fieldRule(canonicalId, t("resources.idRule")),
              },
            ]}
          />
        </ModalForm>
      ) : (
        dialog && (
          <Modal
            open
            title={t("resources.removeMember")}
            onCancel={() => !busy && setDialog(null)}
            onOk={() => void change("remove_pool_member", dialog.remove)}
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
            <Typography.Text code>{dialog.remove}</Typography.Text>
          </Modal>
        )
      )}
    </Drawer>
  );
}
