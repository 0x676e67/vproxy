import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Modal,
  Space,
  Typography,
} from "antd";
import { useRef, type ReactNode } from "react";
import type {
  IdentityChange,
  Page,
  ProxyCredential,
  ProxyUser,
} from "../../api/proxy";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import type { UserView } from "./userView";

export interface Confirmation {
  title: MessageKey;
  detail: MessageKey;
  user: ProxyUser;
  credential?: ProxyCredential;
  danger?: boolean;
  change: IdentityChange;
}

// Each successful read installs a new immutable snapshot, including at the
// same revision. The dialog displays the snapshot it was opened against.
export interface Review extends Confirmation {
  view: UserView;
  credentials: Page<ProxyCredential> | null;
  trigger: HTMLElement;
}

function Identity({ name, id }: { name: string; id?: string }) {
  return (
    <Space orientation="vertical" size={0} className="full-width">
      <Typography.Text strong className="managed-identifier">
        {name}
      </Typography.Text>
      {id && (
        <Typography.Text code className="managed-identifier">
          {id}
        </Typography.Text>
      )}
    </Space>
  );
}

export default function ReviewDialog({
  review,
  busy,
  changed,
  notice,
  disabled,
  cancel,
  submit,
}: {
  review: Omit<Confirmation, "change"> & { view: UserView };
  busy: boolean;
  changed: boolean;
  notice?: ReactNode;
  disabled?: boolean;
  cancel: () => void;
  submit: () => void;
}) {
  const { t } = useMessages();
  const cancelReview = useRef<HTMLButtonElement | null>(null);
  const { target, policy, page } = review.view;
  const origin = target?.origin ?? globalThis.location?.origin;
  const epoch = policy.controller_epoch;
  const firstCredential = review.title === "users.createCredentialAndConnect";

  return (
    <Modal
      open
      title={
        firstCredential
          ? t("users.deliveryCreated", { name: review.user.name })
          : t(review.title)
      }
      mask={{ closable: false }}
      focusable={{ focusTriggerAfterClose: false }}
      closable={!busy}
      onCancel={cancel}
      style={{ top: 16, margin: "0 auto", paddingBottom: 0 }}
      styles={{
        body: { maxHeight: "calc(100dvh - 220px)", overflowY: "auto" },
      }}
      afterOpenChange={(open) => {
        if (open && !busy) cancelReview.current?.focus();
      }}
      footer={
        <Space wrap>
          <Button ref={cancelReview} autoFocus disabled={busy} onClick={cancel}>
            {t(firstCredential ? "users.later" : "users.cancel")}
          </Button>
          <Button
            type="primary"
            danger={review.danger}
            loading={busy}
            disabled={disabled || changed || busy}
            onClick={submit}
          >
            {t(review.title)}
          </Button>
        </Space>
      }
    >
      {notice && <div className="management-form-notice">{notice}</div>}
      {changed && !busy && (
        <Alert
          type="warning"
          showIcon
          title={t("users.reviewChanged")}
          description={t("users.reviewChangedHint")}
        />
      )}
      <Descriptions
        column={1}
        items={[
          {
            key: "node",
            label: t("users.reviewNode"),
            children: (
              <Identity
                name={target?.name ?? t("users.reviewLocalNode")}
                id={target?.node_id}
              />
            ),
          },
          ...(origin
            ? [
                {
                  key: "origin",
                  label: t("users.reviewOrigin"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {origin}
                    </Typography.Text>
                  ),
                },
              ]
            : []),
          {
            key: "user",
            label: t("users.reviewUser"),
            children: <Identity name={review.user.name} id={review.user.id} />,
          },
          ...(review.credential
            ? [
                {
                  key: "credential",
                  label: t("users.reviewCredential"),
                  children: (
                    <Identity
                      name={review.credential.login}
                      id={review.credential.id}
                    />
                  ),
                },
              ]
            : []),
        ]}
      />
      <Typography.Paragraph>{t(review.detail)}</Typography.Paragraph>
      <Collapse
        size="small"
        items={[
          {
            key: "details",
            label: t("users.operationDetails"),
            children: (
              <Descriptions
                column={1}
                items={[
                  {
                    key: "revision",
                    label: t("users.reviewRevision"),
                    children: page.revision,
                  },
                  ...(target?.revision
                    ? [
                        {
                          key: "target",
                          label: t("control.configRevision"),
                          children: target?.revision,
                        },
                      ]
                    : []),
                  ...(epoch
                    ? [
                        {
                          key: "epoch",
                          label: t("control.epoch"),
                          children: epoch,
                        },
                      ]
                    : []),
                ]}
              />
            ),
          },
        ]}
      />
    </Modal>
  );
}
