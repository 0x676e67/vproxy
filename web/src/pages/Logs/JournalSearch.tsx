import { Button, Flex, Input, Select, Typography } from "antd";
import { useState } from "react";
import { enums, type Query, type Schema } from "../../api/contract";
import { useMessages } from "../../hooks/useMessages";

export type JournalFilter = {
  query: Query<"/logs/access"> | Query<"/logs/runtime">;
  minutes: number;
  editing?: boolean;
};

// Bind the exact rolling start to each read so an export can reuse it.
export function journalQuery(query: JournalFilter["query"], minutes: number) {
  return minutes
    ? { ...query, since_unix_ms: String(Date.now() - minutes * 60_000) }
    : query;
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
  const [source, setSource] = useState("");
  const [period, setPeriod] = useState<number | "custom">(0);
  const [outcome, setOutcome] = useState<Schema<"AccessOutcome"> | "">("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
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
        update({
          query: runtime
            ? { ...times, level: level || undefined }
            : {
                ...times,
                source_ip: source.trim() || undefined,
                outcome: outcome || undefined,
              },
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
        <Flex gap={8}>
          <Button type="primary" htmlType="submit" disabled={invalidRange}>
            {t("logs.search")}
          </Button>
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
