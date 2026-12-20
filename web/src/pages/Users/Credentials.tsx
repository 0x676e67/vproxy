import { trafficHref } from "../../routing/scope";
import { Button, Drawer, Empty, Space, Tag, Typography, Alert } from "antd";
import type { ColumnsType } from "antd/es/table";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import Table from "../../components/DataTable";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { Link } from "@umijs/max";
import { queries } from "../../api/contract";
import type { Page, ProxyCredential, ProxyUser } from "../../api/proxy";
import { errorMessage } from "../../api/messages";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import ConnectionModal from "../../components/Connections/ConnectionModal";
import type { Confirmation } from "./Review";

export default function Credentials({
  user,
  policyRevision,
  createdRevision,
  refreshPolicy,
  busy,
  readBlocked,
  close,
  confirm,
  notice,
  peer,
  onReadBusy,
  onPage,
  focusRegion,
}: {
  user: ProxyUser;
  policyRevision: string;
  createdRevision?: string;
  refreshPolicy: () => void;
  busy: boolean;
  readBlocked: boolean;
  close: () => void;
  confirm: (operation: Confirmation, trigger: HTMLElement) => void;
  notice: ReactNode;
  peer: string | null;
  onReadBusy: (busy: boolean) => void;
  onPage: (value: Page<ProxyCredential> | null) => void;
  focusRegion: RefObject<HTMLElement | null>;
}) {
  const { t } = useMessages();
  const pages = useCursorPages();
  const { cursor } = pages;
  const [generator, setGenerator] = useState<ProxyCredential | null>(null);
  const generatorTrigger = useRef<HTMLElement | null>(null);
  useEffect(() => {
    if (!generator) generatorTrigger.current?.focus();
  }, [generator]);
  const view = useSessionRead(
    useCallback(
      (client, signal) =>
        client.credentials(
          peer,
          {
            user_id: user.id,
            after: cursor,
            limit: queries["/proxy/credentials"].limit.default,
          },
          signal,
        ),
      [cursor, peer, user.id],
    ),
    { retain: "loading" },
  );
  // A visible previous page may not authorize a new confirmation while refreshing.
  useLayoutEffect(() => {
    if (view.loading || !view.value) return;
    onPage(view.value);
    return () => onPage(null);
  }, [onPage, view.loading, view.value]);
  const revision = view.value?.revision;
  const changed = !!revision && revision !== policyRevision;
  const disabled = busy || view.loading || !revision || changed || user.deleted;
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
        {t(
          createdRevision
            ? "users.createCredentialAndConnect"
            : "users.createCredential",
        )}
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
      render: (login: string) => (
        <Typography.Text code className="managed-identifier">
          {login}
        </Typography.Text>
      ),
    },
    {
      title: t("users.state"),
      render: (_, row) => (
        <Tag color={row.revoked ? "red" : row.active ? "green" : "default"}>
          {t(
            row.revoked
              ? "users.revoked"
              : row.active
                ? "users.enabled"
                : "users.disabled",
          )}
        </Tag>
      ),
    },
    { title: t("users.verifierRevision"), dataIndex: "verifier_revision" },
    {
      title: t("users.actions"),
      render: (_, row) => (
        <Space wrap>
          <Link to={trafficHref({ kind: "credential", id: row.id }, peer)}>
            {t("traffic.open")}
          </Link>
          <Button
            size="small"
            disabled={
              readBlocked ||
              view.loading ||
              row.revoked ||
              !row.active ||
              user.deleted ||
              !user.active
            }
            type="primary"
            onClick={(event) => {
              generatorTrigger.current = event.currentTarget;
              setGenerator(row);
            }}
          >
            {t("presets.generator")}
          </Button>
          <Button
            size="small"
            disabled={disabled || row.revoked}
            onClick={(event) =>
              confirm(
                {
                  title: row.active ? "users.disable" : "users.enable",
                  detail: "users.disableHint",
                  user,
                  credential: row,
                  change: {
                    kind: "credential",
                    data: {
                      action: "set_credential_active",
                      id: row.id,
                      active: !row.active,
                    },
                  },
                },
                event.currentTarget,
              )
            }
          >
            {t(row.active ? "users.disable" : "users.enable")}
          </Button>
          <Button
            size="small"
            disabled={disabled || row.revoked}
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
          <Button
            size="small"
            danger
            disabled={disabled || row.revoked}
            onClick={(event) =>
              confirm(
                {
                  title: "users.revoke",
                  detail: "users.revokeHint",
                  user,
                  credential: row,
                  danger: true,
                  change: {
                    kind: "credential",
                    data: { action: "revoke_credential", id: row.id },
                  },
                },
                event.currentTarget,
              )
            }
          >
            {t("users.revoke")}
          </Button>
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
        <div hidden={generator !== null}>
          <Space orientation="vertical" size={16} className="full-width">
            {createdRevision && (
              <Alert
                type="success"
                showIcon
                title={t("users.deliveryCreated", {
                  name: user.name,
                  revision: createdRevision,
                })}
                description={t("users.deliveryNext")}
              />
            )}
            {view.error && (
              <Alert
                type="error"
                showIcon
                title={t(errorMessage(view.error))}
                action={
                  <Button onClick={view.refresh}>{t("users.readAgain")}</Button>
                }
              />
            )}
            {changed && (
              <Alert
                type="warning"
                showIcon
                title={t("users.conflict")}
                action={
                  <Button onClick={refreshPolicy}>
                    {t("users.readLatest")}
                  </Button>
                }
              />
            )}
            {createdRevision && actions}
            {notice}
            {!createdRevision && actions}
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
            <CursorPager
              pages={pages}
              next={view.value?.next_cursor}
              disabled={view.loading || readBlocked}
            />
          </Space>
        </div>
      </section>
      {generator && !view.blocked && (
        <ConnectionModal
          inline
          key={generator.id}
          user={user}
          credential={
            view.value?.items.find((row) => row.id === generator.id) ??
            generator
          }
          peer={peer}
          close={() => setGenerator(null)}
          onBusy={onReadBusy}
          readBlocked={view.loading}
        />
      )}
    </Drawer>
  );
}
