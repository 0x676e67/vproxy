import { BellOutlined } from "@ant-design/icons";
import { Badge, Button, Drawer } from "antd";
import {
  lazy,
  Suspense,
  useEffect,
  useState,
  useSyncExternalStore,
} from "react";
import type { AlertSummary } from "../../api/alertEvents";
import { useManagement } from "../../auth/context";
import { pollVisible } from "../../hooks/pollVisible";
import { useMessages } from "../../hooks/useMessages";
const UnreadNotifications = lazy(() => import("./UnreadNotifications"));

export const ALERT_SUMMARY_POLL_MS = 30_000;
/** One visible, controller-local summary poller. Failures are unknown counts,
 * never zero problems, and no remote inventory or service is contacted. */
export default function AlertInbox() {
  const { controller, state } = useManagement(),
    { t } = useMessages();
  const epoch = controller.generation(),
    session = state.session;
  const [opened, setOpened] = useState<number | null>(null);
  const open = opened === epoch;
  const notes = useSyncExternalStore(
    controller.alertAcknowledgements.subscribe,
    controller.alertAcknowledgements.snapshot,
  );
  const [view, setView] = useState<{
    epoch: number;
    summary: AlertSummary;
  } | null>(null);
  useEffect(() => {
    if (!session || state.busy || open) return;
    return pollVisible(
      async (signal) => {
        const current = () =>
          !signal.aborted && epoch === controller.generation();
        try {
          const summary = await controller.resource(
            session,
            (client, _csrf, signal) => client.alertSummary(signal),
            signal,
          );
          if (current()) setView({ epoch, summary });
        } catch {
          if (current()) setView(null);
        }
        return current() ? ALERT_SUMMARY_POLL_MS : null;
      },
      (hidden) => {
        if (hidden) setView(null);
      },
    );
  }, [controller, epoch, session, state.busy, notes, open]);
  if (!session) return null;
  const summary = view?.epoch === epoch && !state.busy ? view.summary : null;
  const label = summary
    ? t("alertEvents.badge", { count: summary.unacknowledged_count })
    : t("alertEvents.badgeUnknown");
  return (
    <>
      <Button
        type="text"
        className="management-header-action"
        aria-label={label}
        aria-haspopup="dialog"
        aria-expanded={open}
        disabled={state.busy}
        onClick={() => setOpened(epoch)}
        title={label}
      >
        <Badge
          count={summary ? summary.unacknowledged_count : "?"}
          overflowCount={99}
          title={label}
          styles={{
            indicator: {
              backgroundColor: "var(--console-accent)",
              color: "var(--console-onAccent)",
              fontVariantNumeric: "tabular-nums",
            },
          }}
        >
          <span className="management-header-icon">
            <BellOutlined aria-hidden />
          </span>
        </Badge>
      </Button>
      <Drawer
        open={open}
        onClose={() => setOpened(null)}
        title={t("inbox.title")}
        size={480}
        classNames={{ body: "notification-inbox-body" }}
        destroyOnHidden
      >
        {open && (
          <Suspense fallback={<div role="status">{t("auth.checking")}</div>}>
            <UnreadNotifications
              key={epoch}
              onNavigate={() => setOpened(null)}
            />
          </Suspense>
        )}
      </Drawer>
    </>
  );
}
