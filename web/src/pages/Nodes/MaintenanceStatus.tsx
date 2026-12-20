import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Modal,
  Space,
  Typography,
} from "antd";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { apiError, ApiError, changeUnknown } from "../../api/error";
import { schemas } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import type { RuntimeStatus as Status } from "../../api/runtime";
import { controlsProxy } from "../../api/scope";
import type { Target } from "../../api/targets";
import { useManagement } from "../../auth/context";
import { useMessages, type MessageKey } from "../../hooks/useMessages";

interface Props {
  localNodeId: string;
  target: Target | null;
  unavailable: boolean;
}

export default function MaintenanceStatus(props: Props) {
  const { controller } = useManagement();
  const { localNodeId, target } = props;
  return (
    <AdmissionPanel
      key={[
        controller.generation(),
        localNodeId,
        target?.node_id,
        target?.revision,
      ].join(":")}
      {...props}
    />
  );
}

/** Admission changes affect new authentications. Reading current runtime
 * status is a separate action and never repeats a previous write. */
function AdmissionPanel({ localNodeId, target, unavailable }: Props) {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  const peer = target?.node_id ?? null;
  const nodeId = peer ?? localNodeId;
  const changes = controller.nodeChanges;
  useSyncExternalStore(changes.subscribe, changes.snapshot);
  const change = state.session
    ? changes.find(
        {
          administratorId: state.session.administrator.id,
          nodeId: localNodeId,
        },
        peer,
      )
    : null;
  const [open, setOpen] = useState(false);
  const [observed, setObserved] = useState<Status | null>(null);
  const [confirm, setConfirm] = useState<Status | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [notice, setNotice] = useState<MessageKey | null>(null);
  const [pending, setPending] = useState<"read" | "write" | null>(null);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  // A retained drain count can outlive the process. Only a live counter
  // confirms that the running policy matches the saved revision.
  const active = observed?.running
    ? (observed.runtime?.active_operations ?? null)
    : null;
  const blocked = unavailable || !state.session || state.busy || !!pending;
  const refreshSession = error?.code === "invalid_csrf";
  const refreshLabel = t(
    refreshSession ? "users.checkSession" : "maintenance.read",
  );
  const authorized =
    !!observed &&
    controlsProxy(target, observed.ownership.controller_node_id, localNodeId);
  const atLimit =
    observed?.saved_revision === schemas.Revision["x-vproxy-maximum-decimal"];
  const writable =
    !blocked &&
    !change &&
    authorized &&
    !atLimit &&
    (observed.saved_accepting || observed.can_resume);

  const refresh = async () => {
    if (!state.session || blocked || request.current) return;
    const work = new AbortController();
    request.current = work;
    setPending("read");
    setConfirm(null);
    setObserved(null);
    setError(null);
    try {
      const next = await controller.resource(
        state.session,
        (client, _csrf, signal) => client.proxyRuntime(nodeId, peer, signal),
        work.signal,
      );
      if (work.signal.aborted) return;
      setObserved(next);
      setNotice(null);
    } catch (problem) {
      if (!work.signal.aborted) setError(apiError(problem));
    } finally {
      request.current = null;
      setPending(null);
    }
  };
  const submit = async () => {
    if (
      !state.session ||
      !observed ||
      confirm !== observed ||
      !writable ||
      request.current
    )
      return;
    const work = new AbortController();
    request.current = work;
    setPending("write");
    setError(null);
    setNotice(null);
    try {
      const saved = await controller.resource(
        state.session,
        (client, csrf, signal) =>
          client.setMaintenance(
            target,
            observed,
            !observed.saved_accepting,
            csrf,
            signal,
          ),
        work.signal,
      );
      setNotice(saved.applied ? "change.applied" : "change.saved");
    } catch (problem) {
      if (changeUnknown(problem)) setNotice("change.unknown");
      else setError(apiError(problem));
    } finally {
      // Every subsequent decision needs a new observation, including after a rejection.
      request.current = null;
      setPending(null);
      setObserved(null);
      setConfirm(null);
    }
  };
  const display = (value: boolean | null) =>
    value === null
      ? t("maintenance.unknown")
      : t(value ? "maintenance.accepting" : "maintenance.paused");
  return (
    <Collapse
      ghost
      activeKey={open ? ["maintenance"] : []}
      onChange={(keys) => {
        if (pending) return;
        const opening = keys.includes("maintenance");
        setOpen(opening);
        if (opening) void refresh();
      }}
      items={[
        {
          key: "maintenance",
          label: t("maintenance.title"),
          children: open && (
            <Space orientation="vertical" size={12} className="full-width">
              <Typography.Paragraph type="secondary">
                {t("maintenance.scope")}
              </Typography.Paragraph>
              <Alert type="info" showIcon title={t("maintenance.shutdown")} />

              {change && (
                <Alert
                  type="warning"
                  showIcon
                  title={t("maintenance.otherChange")}
                />
              )}
              {notice && (
                <Alert
                  type={notice === "change.unknown" ? "warning" : "success"}
                  showIcon
                  title={t(notice)}
                />
              )}
              {error && (
                <Alert type="error" showIcon title={t(errorMessage(error))} />
              )}
              {observed && (
                <Descriptions
                  column={{ xs: 1, sm: 2 }}
                  items={[
                    {
                      key: "saved",
                      label: t("maintenance.saved"),
                      children: display(observed.saved_accepting),
                    },
                    {
                      key: "runtime",
                      label: t("maintenance.runtime"),
                      children: display(
                        active === null ? null : observed.saved_accepting,
                      ),
                    },
                    {
                      key: "active",
                      label: t("maintenance.active"),
                      children:
                        active === null
                          ? t("maintenance.unknown")
                          : active === "0"
                            ? t("maintenance.zero")
                            : active,
                    },
                    {
                      key: "savedrev",
                      label: t("maintenance.savedRevision"),
                      children: observed.saved_revision,
                    },
                    {
                      key: "runtimeRev",
                      label: t("maintenance.runtimeRevision"),
                      children:
                        active === null
                          ? t("maintenance.unknown")
                          : observed.saved_revision,
                    },
                    {
                      key: "durable",
                      label: t("maintenance.durableRevision"),
                      children:
                        observed.durable_applied_revision ??
                        t("maintenance.unknown"),
                    },
                  ]}
                />
              )}
              {observed && !authorized && (
                <Alert
                  type="warning"
                  showIcon
                  title={t(
                    target
                      ? "maintenance.remoteUnavailable"
                      : "maintenance.localControlled",
                  )}
                />
              )}
              {atLimit && (
                <Alert
                  type="warning"
                  showIcon
                  title={t("maintenance.sequenceExhausted")}
                />
              )}
              {observed &&
                !observed.saved_accepting &&
                !observed.can_resume && (
                  <Alert
                    type="warning"
                    showIcon
                    title={t("runtime.resumeBlocked")}
                  />
                )}
              <Space wrap>
                <Button
                  aria-label={refreshLabel}
                  loading={pending === "read"}
                  disabled={blocked}
                  onClick={() =>
                    void (refreshSession ? controller.check() : refresh())
                  }
                >
                  {refreshLabel}
                </Button>
                {observed && (
                  <Button
                    danger={observed.saved_accepting}
                    disabled={!writable}
                    onClick={() => setConfirm(observed)}
                  >
                    {t(
                      observed.saved_accepting
                        ? "maintenance.pause"
                        : "maintenance.resume",
                    )}
                  </Button>
                )}
              </Space>
              <Modal
                open={!!confirm}
                title={t(
                  confirm?.saved_accepting
                    ? "maintenance.pause"
                    : "maintenance.resume",
                )}
                okText={t("maintenance.confirm")}
                cancelText={t("maintenance.cancel")}
                confirmLoading={pending === "write"}
                okButtonProps={{ disabled: !writable || confirm !== observed }}
                cancelButtonProps={{ disabled: pending === "write" }}
                closable={pending !== "write"}
                onOk={() => void submit()}
                onCancel={() => {
                  if (!pending) setConfirm(null);
                }}
                destroyOnHidden
              >
                <Typography.Paragraph>
                  {t("maintenance.confirmHint")}
                </Typography.Paragraph>
                {peer !== null && (
                  <Typography.Paragraph>
                    {t("maintenance.confirmRemote")}
                  </Typography.Paragraph>
                )}
                <Typography.Text className="managed-identifier">
                  {nodeId}
                </Typography.Text>
                {confirm && (
                  <Descriptions
                    column={1}
                    items={[
                      {
                        key: "revision",
                        label: t("maintenance.expectedRevision"),
                        children: confirm.saved_revision,
                      },
                      {
                        key: "epoch",
                        label: t("maintenance.expectedEpoch"),
                        children: confirm.ownership.epoch,
                      },
                    ]}
                  />
                )}
              </Modal>
            </Space>
          ),
        },
      ]}
    />
  );
}
