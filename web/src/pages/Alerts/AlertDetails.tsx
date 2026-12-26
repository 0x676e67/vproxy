import { Link } from "@umijs/max";
import { Space, Tag, Typography } from "antd";
import type { AlertEpisode, AlertEvent } from "../../api/alertEvents";
import type { OperationAlert } from "../../api/alerts";
import { useMessages } from "../../hooks/useMessages";
import { resourcesHref, scopeHref, trafficHref } from "../../routing/scope";
import "./alerts.css";

export function sourceItems(
  row: AlertEvent | AlertEpisode,
  t: ReturnType<typeof useMessages>["t"],
) {
  return [
    {
      key: "origin",
      label: t("alerts.subject"),
      children: (
        <Space wrap>
          <Typography.Text code>{row.origin_node_id}</Typography.Text>
          {row.resource_id && (
            <Typography.Text code>{row.resource_id}</Typography.Text>
          )}
          {row.target && <Typography.Text code>{row.target}</Typography.Text>}
        </Space>
      ),
    },
    ...(row.origin_node_id !== row.node_id
      ? [
          {
            key: "observer",
            label: t("alertEvents.observer"),
            children: <Typography.Text code>{row.node_id}</Typography.Text>,
          },
        ]
      : []),
    {
      key: "boot",
      label: t("alertEvents.boot"),
      children: <Typography.Text code>{row.boot_id}</Typography.Text>,
    },
    {
      key: "incident",
      label: t("alertEvents.incident"),
      children: row.incident_id,
    },
  ];
}

export function AlertStatus({ row }: { row: OperationAlert | AlertEpisode }) {
  const { t } = useMessages();
  if (row.status === "active")
    return row.kind === "traffic_continuity" ? (
      <Tag color="gold">{t("alerts.historyRisk")}</Tag>
    ) : (
      <Tag color="orange">{t("alerts.status.active")}</Tag>
    );
  if (row.status === "recovered")
    return <Tag color="blue">{t("alerts.status.recovered")}</Tag>;
  return (
    <Tag>
      {t(
        "end_reason" in row && row.end_reason
          ? `alertEvents.end.${row.end_reason}`
          : "alerts.status.unmonitored",
      )}
    </Tag>
  );
}

/** History is stored locally even when the resource belongs to another node. */
export function AlertDestination({
  row,
  peer: selectedPeer = null,
  onNavigate,
}: {
  row: OperationAlert | AlertEvent | AlertEpisode;
  peer?: string | null;
  onNavigate?: () => void;
}) {
  const { t } = useMessages();
  const peer =
    "node_id" in row && row.origin_node_id !== row.node_id
      ? row.origin_node_id
      : selectedPeer;
  if (
    [
      "management_https",
      "node_tls",
      "proxy_tls",
      "remote_observation",
    ].includes(row.kind) ||
    (row.kind === "policy" &&
      [
        "proxy_not_running",
        "proxy_drain_failed",
        "proxy_drain_interrupted",
      ].includes(row.code))
  )
    return (
      <Space orientation="vertical" size={4}>
        <Link to="/nodes" onClick={onNavigate}>
          {t("alerts.openNode")}
        </Link>
        {peer && <Typography.Text code>{peer}</Typography.Text>}
        {peer && (
          <Typography.Text type="secondary">
            {t("fleet.nodeLocationHint")}
          </Typography.Text>
        )}
      </Space>
    );
  if (row.kind === "egress_check" && row.resource_id)
    return (
      <Link to={resourcesHref(peer, row.resource_id)} onClick={onNavigate}>
        {t("resources.lookupOpen")}
      </Link>
    );
  if (row.kind === "health_catalog")
    return (
      <Link to={resourcesHref(peer)} onClick={onNavigate}>
        {t(peer === null ? "alerts.openResources" : "alerts.openNodeResources")}
      </Link>
    );
  if (row.kind === "policy")
    return (
      <Link to={scopeHref("/users", peer)} onClick={onNavigate}>
        {t("alerts.openPolicy")}
      </Link>
    );
  return (
    <Link
      to={trafficHref(
        { kind: "node" },
        row.kind === "remote_traffic" ? row.origin_node_id : peer,
      )}
      onClick={onNavigate}
    >
      {t("alerts.openTraffic")}
    </Link>
  );
}
