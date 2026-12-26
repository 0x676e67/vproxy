import { Button, Flex, Input, Select, Typography } from "antd";
import { useState } from "react";
import { enums, type Query, type Schema } from "../../api/contract";
import { useMessages } from "../../hooks/useMessages";
import type { QuickFilter } from "./AccessSummary";

export type JournalFilter = {
  query:
    | Query<"/logs/access">
    | Query<"/logs/access/summary">
    | Query<"/logs/runtime">;
  minutes: number;
  editing?: boolean;
  summary?: QuickFilter;
  detail?: Query<"/logs/access">;
};

// Freeze open-ended summaries so later activity cannot enter the drill-down.
export function journalQuery(
  query: JournalFilter["query"],
  minutes: number,
  summary = false,
) {
  if (!minutes && !summary) return query;
  const now = Date.now();
  return {
    ...query,
    since_unix_ms: minutes
      ? String(now - minutes * 60_000)
      : query.since_unix_ms,
    until_unix_ms: query.until_unix_ms ?? (summary ? String(now) : undefined),
  };
}

function utcInput(value?: string) {
  return value ? new Date(Number(value)).toISOString().slice(0, -1) : "";
}

export default function JournalSearch({
  runtime = false,
  filter,
  update,
}: {
  runtime?: boolean;
  filter: JournalFilter;
  update: (filter: JournalFilter) => void;
}) {
  const prefix = runtime ? "runtime" : "log";
  const edit = () => {
    if (!filter.editing) update({ ...filter, editing: true });
  };
  const [level, setLevel] = useState<Schema<"RuntimeLogLevel"> | "">("");
  const { t } = useMessages();
  const initial = filter.detail ?? filter.query;
  const [source, setSource] = useState(
    "source_ip" in initial ? (initial.source_ip ?? "") : "",
  );
  const [since, setSince] = useState(() => utcInput(initial.since_unix_ms));
  const [until, setUntil] = useState(() => utcInput(initial.until_unix_ms));
  const [period, setPeriod] = useState<number | "custom">(
    since || until ? "custom" : filter.minutes,
  );
  const [outcome, setOutcome] = useState<Schema<"AccessOutcome"> | "">(
    "has_outcome" in initial
      ? (initial.has_outcome ?? "")
      : "outcome" in initial
        ? (initial.outcome ?? "")
        : "",
  );
  const custom = period === "custom";
  // The inputs and table use the same UTC clock, independent of the browser zone.
  const start = custom && since ? Date.parse(`${since}Z`) : undefined;
  const end = custom && until ? Date.parse(`${until}Z`) : undefined;
  const invalidRange = start !== undefined && end !== undefined && start >= end;
  return (
    <form
      className="management-filter-bar"
      onChange={edit}
      onSubmit={(event) => {
        event.preventDefault();
        if (invalidRange) return;
        const times = {
          since_unix_ms: start?.toString(),
          until_unix_ms: end?.toString(),
        };
        const summary =
          (event.nativeEvent as SubmitEvent).submitter?.getAttribute(
            "value",
          ) === "summary";
        const source_ip = source.trim() || undefined;
        update({
          query: runtime
            ? { ...times, level: level || undefined }
            : summary
              ? { ...times, source_ip, has_outcome: outcome || undefined }
              : { ...times, source_ip, outcome: outcome || undefined },
          summary: summary ? "all" : undefined,
          minutes: custom ? 0 : period,
        });
      }}
      onReset={() => {
        setSource("");
        setPeriod(0);
        setOutcome("");
        setSince("");
        setUntil("");
        setLevel("");
        update({ query: {}, minutes: 0 });
      }}
    >
      {!runtime && (
        <div className="management-filter-field management-filter-identifier">
          <label htmlFor="log-source">{t("logs.source")}</label>
          <Input
            id="log-source"
            placeholder={t("logs.allSources")}
            autoComplete="off"
            spellCheck={false}
            value={source}
            onChange={(event) => setSource(event.target.value)}
          />
        </div>
      )}
      <div className="management-filter-field">
        <label htmlFor={`${prefix}-period`}>{t("logs.period")}</label>
        <Select<number | "custom">
          id={`${prefix}-period`}
          value={period}
          onChange={(period) => {
            setPeriod(period);
            edit();
          }}
          options={[
            { value: 0, label: t("logs.allTime") },
            ...[5, 15, 60].map((value) => ({
              value,
              label: t("logs.minutes", { minutes: value }),
            })),
            { value: "custom", label: t("logs.custom") },
          ]}
        />
      </div>
      {runtime ? (
        <div className="management-filter-field">
          <label htmlFor="runtime-level">{t("logs.level")}</label>
          <Select
            id="runtime-level"
            value={level}
            onChange={(level) => {
              setLevel(level);
              edit();
            }}
            options={[
              { value: "", label: t("logs.allLevels") },
              ...enums.RuntimeLogLevel.map((value) => ({
                value,
                label: t(`logs.level.${value}`),
              })),
            ]}
          />
        </div>
      ) : (
        <div className="management-filter-field">
          <label htmlFor="log-outcome">{t("logs.result")}</label>
          <Select
            id="log-outcome"
            value={outcome}
            onChange={(outcome) => {
              setOutcome(outcome);
              edit();
            }}
            options={[
              { value: "", label: t("logs.allResults") },
              ...enums.AccessOutcome.map((value) => ({
                value,
                label: t(`logs.result.${value}`),
              })),
            ]}
          />
        </div>
      )}
      <Flex
        wrap
        gap={16}
        align="end"
        className={custom ? "log-interval" : "log-search-actions"}
      >
        {custom && (
          <>
            <div className="management-filter-field log-date">
              <label htmlFor={`${prefix}-since`}>{t("logs.since")}</label>
              <Input
                type="datetime-local"
                id={`${prefix}-since`}
                min="1970-01-01T00:00"
                step="0.001"
                value={since}
                onChange={(event) => setSince(event.target.value)}
                required={!until}
              />
            </div>
            <div className="management-filter-field log-date">
              <label htmlFor={`${prefix}-until`}>{t("logs.until")}</label>
              <Input
                type="datetime-local"
                id={`${prefix}-until`}
                min="1970-01-01T00:00"
                step="0.001"
                value={until}
                onChange={(event) => setUntil(event.target.value)}
                required={!since}
                aria-invalid={invalidRange}
                status={invalidRange ? "error" : undefined}
              />
            </div>
          </>
        )}
        <Flex gap={8} wrap>
          <Button type="primary" htmlType="submit" disabled={invalidRange}>
            {t("logs.search")}
          </Button>
          {!runtime && (
            <Button htmlType="submit" value="summary" disabled={invalidRange}>
              {t("logs.summarize")}
            </Button>
          )}
          <Button htmlType="reset">{t("logs.reset")}</Button>
        </Flex>
      </Flex>
      {invalidRange && (
        <Typography.Text role="status" type="danger">
          {t("logs.invalidRange")}
        </Typography.Text>
      )}
    </form>
  );
}
