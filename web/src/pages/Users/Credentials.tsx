import { trafficHref } from "../../routing/scope";
import { Button, Drawer, Dropdown, Empty, Space, Tag, Typography } from "antd";
import { DownOutlined } from "@ant-design/icons";
import type { ColumnsType } from "antd/es/table";
import CursorPager, { type useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import {
  useEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { Link } from "@umijs/max";
import type { Page, ProxyCredential, ProxyUser } from "../../api/proxy";
import { useMessages } from "../../hooks/useMessages";
import type { useSessionRead } from "../../hooks/useSessionRead";
import ConnectionModal from "../../components/Connections/ConnectionModal";
import type { Confirmation } from "./Review";

type Confirm = (operation: Confirmation, trigger: HTMLElement) => void;

function CredentialMenu({
  user,
  row,
  disabled,
  confirm,
}: {
  user: ProxyUser;
  row: ProxyCredential;
  disabled: boolean;
  confirm: Confirm;
}) {
  const { t } = useMessages();
  const trigger = useRef<HTMLButtonElement>(null);
  const stateAction = row.active ? "users.disable" : "users.enable";
  return (
    <Dropdown
      disabled={disabled}
      trigger={["click"]}
      menu={{
        items: [
          { key: "state", label: t(stateAction) },
          { type: "divider" },
          { key: "revoke", label: t("users.revoke"), danger: true },
        ],
        onClick: ({ key, domEvent }) => {
          if ("key" in domEvent) domEvent.preventDefault();
          if (!trigger.current || disabled) return;
          const revoke = key === "revoke";
          confirm(
            {
              title: revoke ? "users.revoke" : stateAction,
              detail: revoke ? "users.revokeHint" : "users.disableHint",
              user,
              credential: row,
              danger: revoke,
              change: {
                kind: "credential",
                data: revoke
                  ? { action: "revoke_credential", id: row.id }
                  : {
                      action: "set_credential_active",
                      id: row.id,
                      active: !row.active,
                    },
              },
            },
            trigger.current,
          );
        },
      }}
    >
      <Button
        ref={trigger}
        size="small"
        aria-haspopup="menu"
        disabled={disabled}
      >
        {t("users.moreActions")} <DownOutlined aria-hidden />
      </Button>
    </Dropdown>
  );
}

export default function Credentials({
  user,
  busy,
  readBlocked,
  close,
  confirm,
  notice,
  peer,
  onReadBusy,
  pages,
  view,
  focusRegion,
}: {
  user: ProxyUser;
  busy: boolean;
  readBlocked: boolean;
  close: () => void;
  confirm: Confirm;
  notice: ReactNode;
  peer: string | null;
  onReadBusy: (busy: boolean) => void;
  pages: ReturnType<typeof useCursorPages>;
  view: ReturnType<typeof useSessionRead<Page<ProxyCredential>>>;
  focusRegion: RefObject<HTMLElement | null>;
}) {
  const { t } = useMessages();
  const [credentialId, setCredentialId] = useState<string | null>(null);
  const generator = view.value?.items.find((row) => row.id === credentialId);
  const generatorTrigger = useRef<HTMLElement | null>(null);
  useEffect(() => {
    if (!generator) {
      setCredentialId(null);
      generatorTrigger.current?.focus();
    }
  }, [generator]);
  const disabled = busy || view.loading || !view.value || user.deleted;
  const actions = (
    <Space wrap>
      <Button
        type="primary"
        disabled={disabled}
        onClick={(event) =>
          confirm(
            {
              title: "users.createCredential",
              detail: "users.createCredentialHint",
              user,
              change: {
                kind: "credential",
                data: { action: "create_credential", user_id: user.id },
              },
            },
            event.currentTarget,
          )
        }
      >
        {t("users.createCredential")}
      </Button>
      <Button
        onClick={view.refresh}
        disabled={readBlocked}
        loading={view.loading}
      >
        {t("users.refresh")}
      </Button>
    </Space>
  );
  const columns: ColumnsType<ProxyCredential> = [
    {
      title: t("users.login"),
      dataIndex: "login",
      render: (login: string, row) => (
        <Space orientation="vertical" size={4}>
          <Typography.Text code className="managed-identifier">
            {login}
          </Typography.Text>
          <Typography.Text type="secondary" className="managed-identifier">
            ID · {row.id}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t("users.state"),
      render: (_, row) => (
        <Space wrap>
          <Tag color={row.revoked ? "red" : row.active ? "green" : "default"}>
            {t(
              row.revoked
                ? "users.revoked"
                : row.active
                  ? "users.enabled"
                  : "users.disabled",
            )}
          </Tag>
          <Typography.Text type="secondary">
            {t("users.verifierRevision")} {row.verifier_revision}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t("users.actions"),
      render: (_, row) => (
        <Space wrap>
          {!row.revoked && !user.deleted && (
            <>
              <Button
                size="small"
                disabled={
                  readBlocked || view.loading || !row.active || !user.active
                }
                type="primary"
                onClick={(event) => {
                  generatorTrigger.current = event.currentTarget;
                  setCredentialId(row.id);
                }}
              >
                {t("users.openConnection")}
              </Button>
              <Button
                size="small"
                disabled={disabled}
                onClick={(event) =>
                  confirm(
                    {
                      title: "users.rotate",
                      detail: "users.rotateHint",
                      user,
                      credential: row,
                      danger: true,
                      change: {
                        kind: "credential",
                        data: { action: "rotate_credential", id: row.id },
                      },
                    },
                    event.currentTarget,
                  )
                }
              >
                {t("users.rotate")}
              </Button>
              <CredentialMenu
                user={user}
                row={row}
                disabled={disabled}
                confirm={confirm}
              />
            </>
          )}
          <Link to={trafficHref({ kind: "credential", id: row.id }, peer)}>
            {t("traffic.open")}
          </Link>
        </Space>
      ),
    },
  ];
  return (
    <Drawer
      open
      size={1040}
      classNames={{
        body: "credential-workspace-body",
        wrapper: "credential-workspace-wrapper",
      }}
      title={t("users.credentialsFor", { name: user.name })}
      onClose={close}
      destroyOnHidden
    >
      <section
        ref={focusRegion}
        tabIndex={-1}
        aria-label={
          generator ? undefined : t("users.credentialsFor", { name: user.name })
        }
      >
        <div hidden={!!generator}>
          <Space orientation="vertical" size={16} className="full-width">
            {notice}
            {actions}
            <Table<ProxyCredential>
              rowKey="id"
              columns={columns}
              dataSource={view.value?.items ?? []}
              loading={view.loading}
              pagination={false}
              scroll={{ x: 800 }}
              locale={{
                emptyText: <Empty description={t("users.noCredentials")} />,
              }}
            />
            {(pages.cursor || view.value?.next_cursor) && (
              <CursorPager
                pages={pages}
                next={view.value?.next_cursor}
                disabled={view.loading || readBlocked}
              />
            )}
          </Space>
        </div>
      </section>
      {generator && !view.blocked && (
        <ConnectionModal
          inline
          key={generator.id}
          user={user}
          credential={generator}
          peer={peer}
          close={() => setCredentialId(null)}
          onBusy={onReadBusy}
          readBlocked={view.loading}
        />
      )}
    </Drawer>
  );
}
