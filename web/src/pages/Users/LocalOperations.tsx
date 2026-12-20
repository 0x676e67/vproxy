import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Input,
  Space,
  Tag,
  Typography,
} from "antd";
import { useCallback, useEffect, useRef, useState } from "react";
import Table from "../../components/DataTable";
import { useCursorPages } from "../../components/CursorPager";
import { useSessionRead } from "../../hooks/useSessionRead";
import { ApiError } from "../../api/error";
import { errorMessage } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import type { UserOperation } from "../../api/userOperations";
import { queries, schemas } from "../../api/contract";
import { useManagement } from "../../auth/context";
import { useMessages, type MessageKey } from "../../hooks/useMessages";

const actionLabels = {
  create_user: "users.create",
  update_user: "users.edit",
  set_user_active: "users.historySetActive",
  delete_user: "users.delete",
} as const satisfies Record<UserOperation["action"], MessageKey>;

const stateLabels = {
  reserved: "users.historyReserved",
  saved: "users.historySaved",
  rejected: "users.historyRejected",
} as const satisfies Record<UserOperation["result"]["state"], MessageKey>;

/** Only explicit reads of historical operations. Current UI writes use the direct APIs. */
export default function LocalOperations({
  open,
  onClose,
  onClosed,
  disabled,
}: {
  open: boolean;
  onClose: () => void;
  onClosed: (region: HTMLElement | null) => void;
  disabled: boolean;
}) {
  const { t } = useMessages();
  const { state } = useManagement();
  const visible = open && state.phase === "authenticated" && !state.busy;
  const panel = useRef<HTMLDivElement | null>(null);
  const pages = useCursorPages();
  const { cursor, reset } = pages;
  const [id, setId] = useState("");
  const [selected, setSelected] = useState("");
  const records = useSessionRead(
    useCallback(
      (client, signal) =>
        client.userOperations(
          {
            before: cursor,
            limit: queries["/proxy/user-operations"].limit.default,
          },
          signal,
        ),
      [cursor],
    ),
    { enabled: visible },
  );
  const lookup = useSessionRead(
    useCallback(
      (client, signal) => client.userOperation(selected, signal),
      [selected],
    ),
    { enabled: visible && !!selected },
  );

  useEffect(() => {
    if (!visible) {
      reset();
      setId("");
      setSelected("");
    }
  }, [visible, reset]);

  const page = records.value;
  const detail = lookup.value;
  const error = selected ? lookup.error : records.error;
  const pending = records.loading || lookup.loading;
  const blocked = disabled || pending || !visible;
  const exact = (operationId: string) => {
    if (blocked || !canonicalId(operationId)) return;
    setId(operationId);
    if (selected === operationId) void lookup.refresh();
    else setSelected(operationId);
  };
  const status = (operation: UserOperation) => (
    <Tag
      color={
        operation.result.state === "saved"
          ? "green"
          : operation.result.state === "rejected"
            ? "warning"
            : "default"
      }
    >
      {t(stateLabels[operation.result.state])}
    </Tag>
  );
  return (
    <Drawer
      open={visible}
      size="large"
      title={t("users.localOperations")}
      onClose={onClose}
      panelRef={panel}
      focusable={{ focusTriggerAfterClose: false }}
      afterOpenChange={(nextOpen) => {
        if (!nextOpen) onClosed(panel.current);
      }}
      destroyOnHidden
    >
      <Space orientation="vertical" size="middle" className="full-width">
        <Typography.Paragraph type="secondary">
          {t("users.historyHint")}
        </Typography.Paragraph>
        <Space.Compact className="management-id-lookup">
          <Input
            value={id}
            maxLength={schemas.Id.maxLength}
            aria-label={t("users.operationId")}
            placeholder={t("users.operationId")}
            disabled={blocked}
            onChange={(event) => setId(event.target.value)}
            onPressEnter={() => exact(id)}
          />
          <Button
            disabled={blocked || !canonicalId(id)}
            onClick={() => exact(id)}
          >
            {t("users.checkOperation")}
          </Button>
        </Space.Compact>
        {error && (
          <Alert type="error" title={t(errorMessage(error))} showIcon />
        )}
        {detail && (
          <>
            <Descriptions
              title={t("users.historyDetail")}
              column={1}
              items={[
                {
                  key: "state",
                  label: t("users.state"),
                  children: status(detail),
                },
                {
                  key: "id",
                  label: t("users.operationId"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {detail.id}
                    </Typography.Text>
                  ),
                },
                {
                  key: "node",
                  label: t("users.historyNode"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {detail.node_id}
                    </Typography.Text>
                  ),
                },
                {
                  key: "action",
                  label: t("users.actions"),
                  children: t(actionLabels[detail.action]),
                },
                {
                  key: "user",
                  label: t("users.historyUser"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {detail.user_id ?? "—"}
                    </Typography.Text>
                  ),
                },
                {
                  key: "sequence",
                  label: t("control.sequence"),
                  children: detail.sequence,
                },
                {
                  key: "expected",
                  label: t("users.historyExpected"),
                  children: detail.expected_revision,
                },
                {
                  key: "epoch",
                  label: t("control.epoch"),
                  children: detail.expected_epoch,
                },
                {
                  key: "saved",
                  label: t("users.savedRevision"),
                  children:
                    detail.result.state === "saved"
                      ? detail.result.saved_revision
                      : "—",
                },
              ]}
            />
            <Alert
              type={detail.result.state === "rejected" ? "warning" : "info"}
              title={t(
                detail.result.state === "rejected"
                  ? errorMessage(
                      new ApiError("server", detail.result.rejection),
                    )
                  : detail.result.state === "saved"
                    ? "users.historySavedHint"
                    : "users.historyReservedHint",
              )}
            />
          </>
        )}
        <Button
          disabled={blocked}
          loading={pending}
          onClick={() => {
            setSelected("");
            if (cursor) reset();
            else void records.refresh();
          }}
        >
          {t("users.historyRefresh")}
        </Button>
        <Table<UserOperation>
          rowKey="id"
          size="small"
          loading={pending}
          dataSource={page?.items ?? []}
          pagination={false}
          columns={[
            {
              title: t("users.actions"),
              render: (_value, operation) => (
                <Space orientation="vertical" size={0}>
                  <Typography.Text>
                    {t(actionLabels[operation.action])}
                  </Typography.Text>
                  <Typography.Text
                    type="secondary"
                    className="managed-identifier"
                  >
                    {operation.id}
                  </Typography.Text>
                </Space>
              ),
            },
            {
              title: t("users.state"),
              render: (_value, operation) => status(operation),
            },
            {
              title: t("users.historyDetail"),
              render: (_value, operation) => (
                <Button disabled={blocked} onClick={() => exact(operation.id)}>
                  {t("users.historyInspect")}
                </Button>
              ),
            },
          ]}
          locale={{
            emptyText: t(page ? "users.historyEmpty" : "users.historyUnread"),
          }}
        />
        <Space wrap>
          <Button
            disabled={blocked || pages.page === 1}
            onClick={() => {
              setSelected("");
              pages.back();
            }}
          >
            {t("users.historyPrevious")}
          </Button>
          <Button
            disabled={blocked || !page?.next_cursor}
            onClick={() => {
              setSelected("");
              if (page?.next_cursor) pages.advance(page.next_cursor);
            }}
          >
            {t("users.historyNext")}
          </Button>
        </Space>
      </Space>
    </Drawer>
  );
}
