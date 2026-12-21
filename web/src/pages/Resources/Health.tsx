import { resourcesHref } from "../../routing/scope";
import { ProTable, type ProColumns } from "@ant-design/pro-components";
import { Link } from "@umijs/max";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Select,
  Space,
  Tag,
  Typography,
} from "antd";
import { useCallback, useEffect, useRef, useState } from "react";
import type { HealthCheck, HealthEntry } from "../../api/health";
import type { Address } from "../../api/routing";
import { queries } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import { labelledColumns } from "../../components/DataTable";
import { type Target } from "../../api/targets";

interface CheckRow {
  id: string;
  entry: HealthEntry;
  check: HealthCheck;
}

function healthAdvice(check: HealthCheck): MessageKey {
  if (check.outcome === "success")
    return check.kind === "bind"
      ? "resources.guidance.bindSuccess"
      : "resources.guidance.tcpSuccess";
  return `resources.guidance.${check.outcome}`;
}

export default function Health({
  peer,
  address,
  showAll,
  onTarget,
  onBusy,
}: {
  peer: string | null;
  address: Address | null;
  showAll: () => void;
  onTarget: (target: Target | null) => void;
  onBusy: (busy: boolean) => void;
}) {
  const { t, intl } = useMessages();
  const pages = useCursorPages();
  const { cursor } = pages;
  const [limit, setLimit] = useState<number>(
    queries["/proxy/health"].limit.default,
  );
  const lastBoot = useRef<string | undefined>(undefined);
  const view = useSessionRead(
    useCallback(
      async (client, signal) => {
        const target = peer === null ? null : await client.target(peer, signal);
        const snapshot = await client.health(
          peer,
          { after: cursor, limit },
          signal,
        );
        return {
          target,
          snapshot,
          received: Date.now(),
          restarted:
            lastBoot.current !== undefined &&
            lastBoot.current !== snapshot.boot_id,
        };
      },
      [cursor, limit, peer],
    ),
    { retain: "loading" },
  );
  useEffect(() => {
    lastBoot.current = view.value?.snapshot.boot_id;
    if (view.value) onTarget(view.value.target);
  }, [onTarget, view.value]);
  useEffect(() => {
    onBusy(peer !== null && view.loading);
    return () => onBusy(false);
  }, [view.loading, peer, onBusy]);
  const received = view.value?.received ?? null;
  const time = (value: number | null) =>
    value === null || Number.isNaN(new Date(value).getTime())
      ? "—"
      : new Date(value).toLocaleString(intl.locale);
  const columns: ProColumns<CheckRow>[] = [
    {
      title: t("resources.ip"),
      render: (_, { entry }) => (
        <Space orientation="vertical" size={0}>
          <Typography.Text code>{entry.ip}</Typography.Text>
          <Link
            to={resourcesHref(peer, entry.address_id)}
            className="managed-identifier"
          >
            {entry.address_id}
          </Link>
          <Typography.Text type="secondary">
            {t("resources.revision")}: {entry.address_revision}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t("resources.check"),
      render: (_, { check }) => (
        <Space orientation="vertical" size={0}>
          <span>
            {t(check.kind === "bind" ? "resources.bind" : "resources.tcp")}
          </span>
          {check.target && (
            <Typography.Text code className="managed-identifier">
              {check.target}
            </Typography.Text>
          )}
        </Space>
      ),
    },
    {
      title: t("users.state"),
      render: (_, { check }) => (
        <Space
          orientation="vertical"
          size={4}
          style={{ width: "100%", maxWidth: 240 }}
        >
          <Tag
            color={
              check.outcome === "unknown"
                ? "default"
                : check.outcome === "success"
                  ? "blue"
                  : "orange"
            }
          >
            {t(`resources.${check.outcome}`)}
          </Tag>
          {!view.loading && !view.blocked && !view.error && (
            <Collapse
              size="small"
              ghost
              style={{ width: "100%" }}
              items={[
                {
                  key: "guidance",
                  label: t("resources.guidanceTitle"),
                  children: (
                    <Typography.Text>{t(healthAdvice(check))}</Typography.Text>
                  ),
                },
              ]}
            />
          )}
        </Space>
      ),
    },
    {
      title: t("resources.observed"),
      render: (_, { check }) => time(check.observed_at_unix_ms),
    },
    {
      title: t("resources.age"),
      render: (_, { check }) => check.age_millis ?? "—",
    },
    {
      title: t("resources.latency"),
      render: (_, { check }) => check.latency_millis ?? "—",
    },
  ];
  const snapshot = view.value?.snapshot;
  const rows =
    snapshot?.entries
      .filter((entry) => !address || address.id === entry.address_id)
      .flatMap((entry) =>
        entry.checks.map((check) => ({
          id: `${entry.address_id}:${check.kind}:${check.target ?? ""}`,
          entry,
          check,
        })),
      ) ?? [];
  return (
    <Space orientation="vertical" size={16} className="full-width">
      {address && (
        <Space wrap>
          <Typography.Text strong style={{ overflowWrap: "anywhere" }}>
            {address.ip} · {address.name}
          </Typography.Text>
          <Typography.Text code className="managed-identifier">
            {address.id}
          </Typography.Text>
          <Button onClick={showAll}>{t("resources.showAll")}</Button>
        </Space>
      )}
      <Alert type="info" showIcon title={t("resources.observationHint")} />
      {view.error && (
        <Alert
          type="error"
          showIcon
          title={t(errorMessage(view.error))}
          action={
            <Button onClick={view.refresh}>
              {t("resources.readLatestSnapshot")}
            </Button>
          }
        />
      )}
      {snapshot?.catalog_error && (
        <Alert type="warning" showIcon title={t("resources.catalogError")} />
      )}
      {snapshot && !snapshot.catalog_loaded && (
        <Alert type="info" showIcon title={t("resources.catalogNotLoaded")} />
      )}
      {view.value?.restarted && (
        <Alert type="info" showIcon title={t("resources.restartHint")} />
      )}
      <ProTable<CheckRow>
        className="management-data-table"
        headerTitle={t("resources.snapshotTitle", {
          time: time(received),
        })}
        rowKey="id"
        columns={labelledColumns(columns)}
        dataSource={rows}
        loading={view.loading || view.blocked}
        options={false}
        search={false}
        pagination={false}
        locale={{
          emptyText:
            snapshot && !view.loading ? (
              <Typography.Text type="secondary">
                {t(
                  address
                    ? "resources.noAddressObservation"
                    : "resources.noObservations",
                )}
              </Typography.Text>
            ) : (
              "—"
            ),
        }}
        toolBarRender={() => [
          <Button
            key="refresh"
            disabled={view.blocked || (peer !== null && view.loading)}
            loading={view.loading}
            onClick={view.refresh}
          >
            {t("resources.readLatestSnapshot")}
          </Button>,
        ]}
      />
      <CursorPager
        pages={pages}
        next={snapshot?.next_cursor}
        disabled={view.loading || view.blocked}
        leading={
          <>
            <Typography.Text>{t("resources.pageSize")}</Typography.Text>
            <Select<number>
              aria-label={t("resources.pageSize")}
              value={limit}
              disabled={view.loading || view.blocked}
              options={[5, 10, 16].map((value) => ({ value, label: value }))}
              onChange={(value) => {
                setLimit(value);
                pages.reset();
              }}
            />
          </>
        }
      />
      {snapshot && (
        <Typography.Text type="secondary">
          {t("resources.snapshotHint")}
        </Typography.Text>
      )}
      {snapshot && (
        <Descriptions
          column={{ xs: 1, sm: 2 }}
          items={[
            {
              key: "boot",
              label: t("resources.bootId"),
              children: (
                <Typography.Text code>{snapshot.boot_id}</Typography.Text>
              ),
            },
            {
              key: "sequence",
              label: t("resources.sequence"),
              children: snapshot.sequence,
            },
            {
              key: "revision",
              label: t("resources.globalRevision"),
              children: snapshot.catalog_revision ?? "—",
            },
            {
              key: "observed",
              label: t("resources.catalogObserved"),
              children: time(snapshot.catalog_observed_at_unix_ms),
            },
            {
              key: "age",
              label: t("resources.catalogAge"),
              children: snapshot.catalog_age_millis ?? "—",
            },
            {
              key: "flight",
              label: t("resources.inFlight"),
              children: snapshot.in_flight,
            },
            {
              key: "retrieved",
              label: t("resources.retrieved"),
              children: time(received),
            },
          ]}
        />
      )}
    </Space>
  );
}
