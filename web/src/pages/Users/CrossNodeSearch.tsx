import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Form,
  Modal,
  Space,
  Tag,
  Typography,
} from "antd";
import { useEffect, useRef, useState, type SetStateAction } from "react";
import Table from "../../components/DataTable";
import { ApiError, apiError } from "../../api/client";
import { queries } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import {
  trimSearch,
  type Page,
  type ProxyUser,
  type UserSearchInput,
  type UserSearchOptions,
} from "../../api/proxy";
import {
  MAX_TARGETS,
  TARGET_PAGE_SIZE,
  type Target,
  type TargetPage,
} from "../../api/targets";
import { useManagement } from "../../auth/context";
import type { SessionWork } from "../../auth/session";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import { UserSearchFields } from "./UserSearch";

export type UserLocation = {
  targetId: string | null;
  userId: string;
  includeDeleted: boolean;
};

const LOCAL = "local";
type ReadKind = "directory" | "search";
type Group = {
  target: Target | null;
  status: "unread" | "reading" | "ready" | "cancelled" | "failed";
  cursors: (string | undefined)[];
  page: Page<ProxyUser> | null;
  error: ApiError | null;
};
const statusKeys = {
  unread: "users.crossUnread",
  reading: "users.crossReading",
  ready: "users.crossReady",
  cancelled: "users.crossCancelled",
  failed: "users.crossFailed",
} as const satisfies Record<Group["status"], MessageKey>;

/** Explicit, read-only searches. Each group owns its cursor and observation;
 * locating a result passes only IDs so the destination must read it afresh. */
export default function CrossNodeSearch({
  onClose,
  onLocate,
}: {
  onClose: () => void;
  onLocate: (location: UserLocation) => void;
}) {
  const { t } = useMessages();
  const caption = (target: Target | null) =>
    target ? `${target.name} · ${target.node_id}` : t("control.localScope");
  const { controller, state } = useManagement();
  const [generation] = useState(controller.generation);
  const [session] = useState(state.session);
  const mounted = useRef(true);
  const active = useRef<AbortController | null>(null);
  const serial = useRef(0);
  const submittedSerial = useRef<number | null>(null);
  const [known, setKnown] = useState(() => new Map<string, Target>());
  const applied = useRef<UserSearchOptions | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [working, setWorking] = useState<ReadKind | null>(null);
  const [directory, setDirectory] = useState<TargetPage | null>(null);
  const [directoryCursors, setDirectoryCursors] = useState<
    (string | undefined)[]
  >([undefined]);
  const [directoryError, setDirectoryError] = useState<ApiError | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [includeDeleted, setIncludeDeleted] = useState(false);
  const [searchError, setSearchError] = useState<ApiError | null>(null);
  const sameSession = (snapshot: typeof state) =>
    session !== null &&
    snapshot.session === session &&
    !snapshot.busy &&
    controller.generation() === generation;
  const available = sameSession(state);
  const usable = () => mounted.current && sameSession(controller.snapshot());
  const current = (read: AbortController) =>
    usable() && active.current === read && !read.signal.aborted;
  const begin = (kind: ReadKind) => {
    if (!usable() || active.current) return null;
    ++serial.current;
    const read = new AbortController();
    active.current = read;
    setWorking(kind);
    return read;
  };
  const finish = (read: AbortController) => {
    if (active.current === read) {
      active.current = null;
      if (mounted.current) setWorking(null);
    }
  };
  const one = <T,>(read: AbortController, work: SessionWork<T>) => {
    if (!session || !current(read))
      throw new DOMException("Aborted", "AbortError");
    return controller.resource(session, work, read.signal);
  };
  // Editing the search criteria cannot invalidate the node directory.
  const reset = (scope: "search" | "all") => {
    ++serial.current;
    if (scope === "all" || working === "search") active.current?.abort();
    applied.current = null;
    setGroups([]);
    setSearchError(null);
  };
  const cancel = () => {
    ++serial.current;
    active.current?.abort();
    setGroups((previous) =>
      previous.map((group) =>
        group.status === "reading" || group.status === "unread"
          ? { ...group, status: "cancelled", page: null, error: null }
          : group,
      ),
    );
  };
  const close = () => {
    reset("all");
    onClose();
  };

  const readDirectory = async (
    cursors: (string | undefined)[],
  ): Promise<void> => {
    const read = begin("directory");
    if (!read) return;
    setDirectory(null);
    setDirectoryCursors(cursors);
    setDirectoryError(null);
    try {
      const page = await one(read, (client, _csrf, signal) =>
        client.targets(
          { after: cursors.at(-1), limit: TARGET_PAGE_SIZE },
          signal,
        ),
      );
      if (!current(read)) return;
      const next = new Map(known);
      for (const target of page.items) next.set(target.node_id, target);
      if (next.size > MAX_TARGETS) throw new ApiError("format");
      setKnown(next);
      setDirectory(page);
    } catch (failure) {
      if (current(read)) setDirectoryError(apiError(failure));
    } finally {
      finish(read);
    }
  };

  const readGroup = async (
    read: AbortController,
    group: Group,
    options: UserSearchOptions,
    cursors: (string | undefined)[],
    expectedRevision?: string,
  ): Promise<boolean> => {
    if (!current(read)) return false;
    const update = (next: Group) =>
      setGroups((previous) =>
        previous.map((entry) =>
          entry.target?.node_id === next.target?.node_id ? next : entry,
        ),
      );
    update({ ...group, status: "reading", page: null, error: null });
    try {
      const query = { ...options, after: cursors.at(-1) };
      const page = await one(read, (client, _csrf, signal) =>
        client.userSearch(group.target?.node_id ?? null, query, signal),
      );
      if (!current(read)) return false;
      // Returning to page one is still part of this observation. Only an
      // explicit restart may adopt a new revision for this particular node.
      if (expectedRevision !== undefined && page.revision !== expectedRevision)
        throw new ApiError("server", "user_search_changed", 409);
      if (page.next_cursor !== null && cursors.includes(page.next_cursor))
        throw new ApiError("format");
      update({ ...group, status: "ready", page, cursors, error: null });
    } catch (failure) {
      // resource already invalidates the session for authentication_required.
      // Peer denial and busy remain failures of this group, never local fallback.
      if (!current(read)) return false;
      update({
        ...group,
        status: "failed",
        page: null,
        cursors: [undefined],
        error: apiError(failure),
      });
    }
    return current(read);
  };

  const search = async (fields: UserSearchInput): Promise<void> => {
    if (!usable() || active.current || selected.length === 0) return;
    const options: UserSearchOptions = {
      mode: fields.mode,
      q: trimSearch(fields.q),
      limit: queries["/proxy/users/search"].limit.default,
      include_deleted: includeDeleted,
    };
    let initial: Group[];
    try {
      initial = selected.map((key): Group => {
        const target = known.get(key);
        if (key !== LOCAL && !target) throw new ApiError("format");
        return {
          target: target ?? null,
          status: "unread",
          cursors: [undefined],
          page: null,
          error: null,
        };
      });
    } catch (failure) {
      setSearchError(apiError(failure));
      return;
    }
    const read = begin("search");
    if (!read) return;
    applied.current = options;
    setSearchError(null);
    setGroups(initial);
    try {
      for (const group of initial) {
        if (!(await readGroup(read, group, options, [undefined]))) break;
      }
    } finally {
      finish(read);
    }
  };
  const groupPage = async (
    group: Group,
    direction: "restart" | "previous" | "next",
  ): Promise<void> => {
    const options = applied.current;
    if (!options) return;
    const expectedRevision =
      direction === "restart" ? undefined : group.page?.revision;
    if (direction !== "restart" && expectedRevision === undefined) return;
    let cursors: (string | undefined)[];
    if (direction === "restart") cursors = [undefined];
    else if (direction === "previous" && group.cursors.length > 1)
      cursors = group.cursors.slice(0, -1);
    else if (direction === "next" && group.page?.next_cursor)
      cursors = [...group.cursors, group.page.next_cursor];
    else return;
    const read = begin("search");
    if (!read) return;
    try {
      await readGroup(read, group, options, cursors, expectedRevision);
    } finally {
      finish(read);
    }
  };
  const choose = (values: SetStateAction<string[]>) => {
    if (!usable()) return;
    reset("search");
    setSelected(values);
  };
  const toggle = (key: string) =>
    choose((previous) =>
      previous.includes(key)
        ? previous.filter((value) => value !== key)
        : [...previous, key],
    );
  const locate = (group: Group, user: ProxyUser) => {
    if (!usable() || active.current || !applied.current) return;
    onLocate({
      targetId: group.target?.node_id ?? null,
      userId: user.id,
      includeDeleted: applied.current.include_deleted === true,
    });
  };

  useEffect(() => {
    mounted.current = true;
    void readDirectory([undefined]);
    return () => {
      mounted.current = false;
      ++serial.current;
      active.current?.abort();
      active.current = null;
    };
  }, [controller]);
  useEffect(() => {
    if (!available) {
      reset("all");
      setSelected([]);
      setDirectory(null);
      setDirectoryError(null);
    }
  }, [available]);

  const completed = groups.filter((group) =>
    ["ready", "failed"].includes(group.status),
  ).length;
  const blocked = working !== null || !available;
  return (
    <Modal
      open={available}
      title={t("users.crossNodeSearch")}
      footer={null}
      onCancel={close}
      mask={{ closable: false }}
      width={960}
      style={{ maxWidth: "calc(100% - 32px)" }}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} className="full-width">
        <Typography.Paragraph type="secondary">
          {t("users.crossHint")}
        </Typography.Paragraph>
        <section aria-label={t("users.crossDirectory")}>
          <Space orientation="vertical" className="full-width">
            <Typography.Text strong>
              {t("users.crossDirectory")}
            </Typography.Text>
            <Typography.Text type="secondary">
              {t("users.crossSelected", {
                count: selected.length,
                loaded: known.size,
              })}
            </Typography.Text>
            <Space wrap>
              <Button
                disabled={!available}
                onClick={() => choose([LOCAL, ...known.keys()])}
              >
                {t("users.crossSelectLoaded")}
              </Button>
              <Button
                disabled={!available || selected.length === 0}
                onClick={() => choose([])}
              >
                {t("users.crossClearSelection")}
              </Button>
            </Space>
            <div style={{ maxHeight: 240, overflowY: "auto" }}>
              <Space orientation="vertical" className="full-width">
                <Checkbox
                  checked={selected.includes(LOCAL)}
                  disabled={!available}
                  onChange={() => toggle(LOCAL)}
                >
                  {caption(null)}
                </Checkbox>
                {directory?.items.map((target) => (
                  <Checkbox
                    key={target.node_id}
                    checked={selected.includes(target.node_id)}
                    disabled={!available}
                    onChange={() => toggle(target.node_id)}
                  >
                    <span className="managed-identifier">
                      {caption(target)}
                    </span>
                  </Checkbox>
                ))}
              </Space>
            </div>
            {directory && directory.items.length === 0 && (
              <Typography.Text>
                {t("users.crossDirectoryEmpty")}
              </Typography.Text>
            )}
            {directory?.controller_available === false && (
              <Alert
                type="warning"
                showIcon
                title={t("users.crossControllerUnavailable")}
              />
            )}
            {directoryError && (
              <Alert
                type="error"
                showIcon
                title={t(errorMessage(directoryError))}
              />
            )}
            <Space wrap>
              <Button
                disabled={blocked || directoryCursors.length <= 1}
                onClick={() =>
                  void readDirectory(directoryCursors.slice(0, -1))
                }
              >
                {t("users.crossDirectoryPrevious")}
              </Button>
              <Button
                disabled={blocked || !directory?.next_cursor}
                onClick={() => {
                  if (directory?.next_cursor)
                    void readDirectory([
                      ...directoryCursors,
                      directory.next_cursor,
                    ]);
                }}
              >
                {t("users.crossDirectoryNext")}
              </Button>
              <Button
                disabled={blocked}
                onClick={() => void readDirectory(directoryCursors)}
              >
                {t("users.crossDirectoryRefresh")}
              </Button>
              <Typography.Text>
                {t("users.page", { page: directoryCursors.length })}
              </Typography.Text>
            </Space>
          </Space>
        </section>
        <Form<UserSearchInput>
          name="cross-node-user-search"
          disabled={!available}
          layout="vertical"
          initialValues={{ mode: "name", q: "" }}
          aria-label={t("users.crossSearchForm")}
          onSubmitCapture={(event) => {
            if (submittedSerial.current !== null) {
              event.preventDefault();
              event.stopPropagation();
              return;
            }
            // Form validates asynchronously. Selection and include-deleted
            // changes must invalidate this intent, not silently change its GET.
            submittedSerial.current = serial.current;
          }}
          onFinish={(fields) => {
            const submitted = submittedSerial.current;
            submittedSerial.current = null;
            if (submitted === serial.current) void search(fields);
          }}
          onFinishFailed={() => {
            submittedSerial.current = null;
          }}
          onValuesChange={() => reset("search")}
        >
          <div style={{ display: "flex", flexWrap: "wrap", gap: 16 }}>
            <UserSearchFields crossNode />
          </div>
          <Space orientation="vertical" className="full-width">
            <Checkbox
              disabled={!available}
              checked={includeDeleted}
              onChange={(event) => {
                reset("search");
                setIncludeDeleted(event.target.checked);
              }}
            >
              {t("users.includeDeleted")}
            </Checkbox>
            <Space wrap>
              <Button
                type="primary"
                htmlType="submit"
                disabled={blocked || selected.length === 0}
              >
                {t("users.searchSubmit")}
              </Button>
              <Button disabled={working !== "search"} onClick={cancel}>
                {t("users.crossCancel")}
              </Button>
              <Button onClick={close}>{t("users.crossClose")}</Button>
            </Space>
          </Space>
        </Form>
        {searchError && (
          <Alert type="error" showIcon title={t(errorMessage(searchError))} />
        )}
        {groups.length > 0 && (
          <>
            <Typography.Text role="status" aria-live="polite">
              {t("users.crossProgress", { completed, total: groups.length })}
            </Typography.Text>
            <Collapse
              items={groups.map((group) => ({
                key: group.target?.node_id ?? LOCAL,
                label: (
                  <Space wrap>
                    <span className="managed-identifier">
                      {caption(group.target)}
                    </span>
                    <Tag>{t(statusKeys[group.status])}</Tag>
                  </Space>
                ),
                children: (
                  <section aria-label={caption(group.target)}>
                    <Space orientation="vertical" className="full-width">
                      {group.error && (
                        <Alert
                          type="warning"
                          showIcon
                          title={t(errorMessage(group.error))}
                          description={
                            group.error.status === 409 &&
                            group.error.code === "user_search_changed"
                              ? t("users.searchChangedHint")
                              : undefined
                          }
                        />
                      )}
                      {group.page && (
                        <>
                          <Typography.Text>
                            {t("users.crossRevision", {
                              revision: group.page.revision,
                            })}
                          </Typography.Text>
                          <Table<ProxyUser>
                            size="small"
                            rowKey="id"
                            pagination={false}
                            dataSource={group.page.items}
                            scroll={{ x: 560 }}
                            locale={{ emptyText: t("users.crossEmpty") }}
                            columns={[
                              {
                                title: t("users.name"),
                                dataIndex: "name",
                                render: (name: string) => (
                                  <span className="managed-identifier">
                                    {name}
                                  </span>
                                ),
                              },
                              {
                                title: t("users.historyUser"),
                                dataIndex: "id",
                                render: (id: string) => (
                                  <span className="managed-identifier">
                                    {id}
                                  </span>
                                ),
                              },
                              {
                                title: t("users.state"),
                                render: (_: unknown, user: ProxyUser) =>
                                  t(
                                    user.deleted
                                      ? "users.deleted"
                                      : user.active
                                        ? "users.enabled"
                                        : "users.disabled",
                                  ),
                              },
                              {
                                title: t("users.actions"),
                                render: (_: unknown, user: ProxyUser) => (
                                  <Button
                                    size="small"
                                    disabled={blocked}
                                    onClick={() => locate(group, user)}
                                  >
                                    {t("users.crossLocate")}
                                  </Button>
                                ),
                              },
                            ]}
                          />
                          {group.page.next_cursor && (
                            <Typography.Text type="secondary">
                              {t("users.crossMore")}
                            </Typography.Text>
                          )}
                        </>
                      )}
                      <Space wrap>
                        <Button
                          disabled={blocked}
                          onClick={() => void groupPage(group, "restart")}
                        >
                          {t("users.crossReadAgain")}
                        </Button>
                        <Button
                          disabled={
                            blocked ||
                            group.status !== "ready" ||
                            group.cursors.length <= 1
                          }
                          onClick={() => void groupPage(group, "previous")}
                        >
                          {t("users.crossPrevious")}
                        </Button>
                        <Button
                          disabled={
                            blocked ||
                            group.status !== "ready" ||
                            !group.page?.next_cursor
                          }
                          onClick={() => void groupPage(group, "next")}
                        >
                          {t("users.crossNext")}
                        </Button>
                      </Space>
                    </Space>
                  </section>
                ),
              }))}
            />
          </>
        )}
      </Space>
    </Modal>
  );
}
