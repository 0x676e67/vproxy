import { PageContainer, ProCard } from "@ant-design/pro-components";
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Descriptions,
  Empty,
  Space,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useCallback, useEffect, useRef, useState } from "react";
import { history, Link, useLocation } from "@umijs/max";
import { apiError, type ApiError } from "../../api/client";
import { queries } from "../../api/contract";
import { changeUnknown } from "../../api/error";
import { errorMessage, policyState } from "../../api/messages";
import {
  issuesSecret,
  type IdentityChange,
  type ProxyCredential,
  type ProxyUser,
  type UserSearchInput,
} from "../../api/proxy";
import { policyWritable, type Saved } from "../../api/scope";
import { useManagement } from "../../auth/context";
import Table from "../../components/DataTable";
import CursorPager, { useCursorPages } from "../../components/CursorPager";
import { useSessionRead } from "../../hooks/useSessionRead";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import Credentials from "./Credentials";
import ReviewDialog, { type Confirmation, type Review } from "./Review";
import UserForm from "./UserForm";
import UserActions from "./UserActions";
import UserSearch from "./UserSearch";
import ScopePicker from "../../components/ScopePicker";
import RoutingPermission from "./RoutingPermission";
import PresetEditor from "../../components/Presets/Editor";
import ConnectionModal from "../../components/Connections/ConnectionModal";
import ScopeError from "../../components/ScopeError";
import { scopeHref, scopeLocation } from "../../routing/scope";
import { useScopeNavigation } from "../../routing/ScopeNavigation";
import { readUserView, type UserView } from "./userView";
import LocalOperations from "./LocalOperations";
import CrossNodeSearch, { type UserLocation } from "./CrossNodeSearch";
import "./users.css";

type CrossSearchPhase = "closed" | "open" | "locating" | "navigating";
interface Listing {
  search: UserSearchInput | null;
  includeDeleted: boolean;
  located: boolean;
}
interface UserHandoff {
  value: UserLocation;
  epoch: number;
  sourceKey: string;
  href: string;
}

type Editor =
  | {
      kind: "form";
      view: UserView;
      user: ProxyUser | null;
      trigger: HTMLElement;
    }
  | { kind: "routing" | "preset"; user: ProxyUser; trigger: HTMLElement }
  | {
      kind: "credentials";
      user: ProxyUser;
      trigger?: HTMLElement;
      created?: { revision: string; authority: Authority };
    }
  | {
      kind: "secret";
      user: ProxyUser;
      credential: ProxyCredential;
      value: string;
      trigger?: HTMLElement;
      returnToCredentials: boolean;
    };

interface Authority {
  epoch: string;
  targetRevision?: string;
}

function authority({ policy, target }: UserView): Authority {
  return { epoch: policy.controller_epoch, targetRevision: target?.revision };
}

function sameAuthority(before: Authority, view: UserView) {
  const current = authority(view);
  return (
    before.epoch === current.epoch &&
    before.targetRevision === current.targetRevision
  );
}

type Feedback =
  | { kind: "saved"; applied: boolean | null }
  | { kind: "failed"; error: ApiError }
  | {
      kind: "unknown";
      title: MessageKey;
      authority: Authority;
      checked: boolean;
      subject: string;
      issuesSecret: boolean;
    };

interface CancelFocus {
  region: "users" | "credentials";
  trigger: HTMLElement;
}
function Users({
  targetId,
  changeScope,
  initialLocation = null,
  locateElsewhere,
}: {
  targetId: string | null;
  changeScope: (id: string | null) => void;
  initialLocation?: UserLocation | null;
  locateElsewhere: (value: UserLocation) => Promise<void>;
}) {
  const { t } = useMessages();
  const { controller, state } = useManagement();
  const session = state.session;
  const epoch = controller.generation();
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [busy, setBusy] = useState(false);
  const [connectionBusy, setConnectionBusy] = useState(false);
  const write = useRef<AbortController | null>(null);
  const usersRegion = useRef<HTMLElement | null>(null);
  const credentialsRegion = useRef<HTMLElement | null>(null);
  const [pendingFocus, setPendingFocus] = useState<CancelFocus | null>(null);
  const [localOperationsOpen, setLocalOperationsOpen] = useState(false);
  const localOperationsTrigger = useRef<HTMLButtonElement | null>(null);
  const pages = useCursorPages();
  const { cursor } = pages;
  const [listing, setListing] = useState<Listing>(() => ({
    search: initialLocation ? { mode: "id", q: initialLocation.userId } : null,
    includeDeleted: initialLocation?.includeDeleted ?? false,
    located: initialLocation !== null,
  }));
  const { search, includeDeleted, located } = listing;
  const locateUserId = located ? search?.q : null;
  const [crossPhase, setCrossPhaseState] = useState<CrossSearchPhase>(
    initialLocation ? "locating" : "closed",
  );
  const crossPhaseRef = useRef(crossPhase);
  const setCrossPhase = useCallback((value: CrossSearchPhase) => {
    crossPhaseRef.current = value;
    setCrossPhaseState(value);
  }, []);
  const crossTrigger = useRef<HTMLButtonElement | null>(null);
  const overlayOpening = useRef(false);
  const locateNotice = useRef<HTMLDivElement | null>(null);
  const locateFocus = useRef(initialLocation !== null);
  const {
    value: view,
    loading,
    error,
    cancelled: locationCancelled,
    isPending,
    cancel,
    refresh: load,
  } = useSessionRead(
    useCallback(
      (client, signal) =>
        readUserView(
          client,
          targetId,
          {
            after: cursor,
            limit: listing.located ? 1 : queries["/proxy/users"].limit.default,
            include_deleted: listing.includeDeleted,
          },
          listing.search,
          signal,
        ),
      [targetId, cursor, listing],
    ),
    { retain: "loading" },
  );
  const searchNeedsRestart =
    error?.code === "user_search_changed" ||
    error?.code === "invalid_user_search_cursor";
  // An exact search can only return the requested ID or an empty page.
  const foundLocation = located && view?.page.items.length === 1;
  const target = view?.target ?? null;
  const runtime = view ? policyState(view.policy) : "users.apiOnly";
  const selected = editor?.kind === "credentials" ? editor : null;
  const credentialPages = useCursorPages();
  const { cursor: credentialCursor, reset: resetCredentials } = credentialPages;
  const credentialUser = selected?.user.id;
  const drawerOpen = !!selected && !!view && !loading && !state.busy;
  const credentialView = useSessionRead(
    useCallback(
      (client, signal) =>
        client.credentials(
          targetId,
          {
            user_id: credentialUser,
            after: credentialCursor,
            limit: queries["/proxy/credentials"].limit.default,
          },
          signal,
        ),
      [targetId, credentialUser, credentialCursor],
    ),
    { enabled: drawerOpen, retain: "loading" },
  );
  useEffect(() => {
    if (!drawerOpen && credentialCursor) resetCredentials();
  }, [drawerOpen, credentialCursor, resetCredentials]);
  // The drawer can display the previous page during refresh. Only the
  // completed read may authorize a confirmation, even at the same revision.
  const credentials = credentialView.loading ? null : credentialView.value;
  const policyEditor =
    editor?.kind === "routing" || editor?.kind === "preset" ? editor : null;
  const created = selected?.created;
  const credentialConflict =
    !!credentialView.value &&
    credentialView.value.revision !== view?.page.revision;
  const listed =
    selected && view?.page.items.find((user) => user.id === selected.user.id);
  const unavailable =
    busy ||
    connectionBusy ||
    state.busy ||
    crossPhase !== "closed" ||
    !!policyEditor;
  const readDisabled = unavailable || loading || !view;
  const unknown = feedback?.kind === "unknown";
  const writable = policyWritable(view);
  const writeBlocked = !writable || unknown;
  const disabled = readDisabled || writeBlocked;
  // A newly created user may be outside the current page. Its exact response
  // remains usable only under the authority and revision that created it.
  const changed =
    !!selected &&
    !!view &&
    (created
      ? created.revision !== view.page.revision ||
        !sameAuthority(created.authority, view)
      : !listed);
  const firstCredential = created && !credentialView.value?.items.length;
  const credentialWriteBlocked = disabled || changed || credentialConflict;
  const requestInProgress = () =>
    isPending() || !!write.current || crossPhaseRef.current !== "closed";

  useEffect(() => {
    overlayOpening.current = false;
  });

  // A conditionally mounted drawer cannot restore focus when its trigger
  // disappears. Prefer the original button, otherwise its current region.
  useEffect(() => {
    if (!pendingFocus) return;
    setPendingFocus(null);
    const { trigger, region } = pendingFocus;
    const area =
      region === "credentials"
        ? credentialsRegion.current
        : usersRegion.current;
    if (
      !area ||
      review ||
      (editor && region === "users") ||
      unavailable ||
      loading
    )
      return;
    const active = area.ownerDocument.activeElement;
    if (
      active &&
      active !== area.ownerDocument.body &&
      active !== trigger &&
      !area.contains(active)
    )
      return;
    if (
      area.contains(trigger) &&
      !trigger.matches(":disabled, [aria-disabled=true]")
    )
      trigger.focus();
    else area.focus();
  }, [pendingFocus, review, editor, unavailable, loading]);

  const closeEditor = () => {
    if (busy || connectionBusy || write.current || review) return;
    if (editor && "trigger" in editor && editor.trigger)
      setPendingFocus({ region: "users", trigger: editor.trigger });
    setEditor(null);
  };

  useEffect(() => () => write.current?.abort(), []);

  useEffect(() => {
    if (crossPhase === "locating" && !loading && (view || error))
      setCrossPhase("closed");
    if (
      crossPhase === "closed" &&
      locateFocus.current &&
      locateUserId &&
      view &&
      !loading
    ) {
      locateFocus.current = false;
      locateNotice.current?.focus();
    }
  }, [crossPhase, loading, view, error, locateUserId, setCrossPhase]);

  const reviewLatest = async () => {
    if (unavailable || requestInProgress()) return;
    if (searchNeedsRestart && search) {
      if (cursor) pages.reset();
      else await load();
      return;
    }
    const latest = await load();
    if (!latest) return;
    if (feedback?.kind === "unknown") {
      setFeedback({
        ...feedback,
        checked: sameAuthority(feedback.authority, latest),
      });
    } else if (feedback?.kind === "failed") setFeedback(null);
  };

  const saved = (result: Saved) => {
    setFeedback({ kind: "saved", applied: result.applied });
    void load();
  };
  const policyProps = {
    peer: targetId,
    writeBlocked: writeBlocked || !!policyEditor?.user.deleted,
    close: closeEditor,
    saved: (result: Saved) => {
      setEditor(null);
      saved(result);
    },
  };

  const mutate = async (
    change: IdentityChange,
    title: MessageKey,
    subject: string,
  ): Promise<boolean> => {
    if (!session || !view || disabled || requestInProgress()) return false;
    const request = new AbortController();
    write.current = request;
    setBusy(true);
    setFeedback(null);
    try {
      const receipt = await controller.resource(
        session,
        (client, csrf, signal) =>
          client.saveIdentity(view, change, csrf, signal),
        request.signal,
      );
      if (request.signal.aborted || controller.generation() !== epoch)
        return false;
      setReview(null);
      const result = receipt.value;
      if (result.secret && result.credential) {
        // Only the connection form owns the returned password. Unmount the
        // credential drawer before reading the target's connection settings.
        setEditor({
          kind: "secret",
          value: result.secret,
          credential: result.credential,
          user: result.user,
          trigger: selected?.trigger,
          returnToCredentials: !!selected && !selected.created,
        });
      } else if (change.data.action === "create_user") {
        // Use the exact saved user even if it falls outside the current filter.
        setEditor({
          kind: "credentials",
          user: result.user,
          trigger: editor?.kind === "form" ? editor.trigger : undefined,
          created: { revision: receipt.revision, authority: authority(view) },
        });
      } else if (!selected) setEditor(null);
      saved(receipt);
      return true;
    } catch (failure) {
      if (!request.signal.aborted && controller.generation() === epoch) {
        setReview(null);
        if (!selected) setEditor(null);
        setFeedback(
          changeUnknown(failure)
            ? {
                kind: "unknown",
                title,
                subject,
                issuesSecret: issuesSecret(change),
                checked: false,
                authority: authority(view),
              }
            : { kind: "failed", error: apiError(failure) },
        );
      }
      return false;
    } finally {
      write.current = null;
      setBusy(false);
    }
  };

  const confirm = (operation: Confirmation, trigger: HTMLElement) => {
    if (
      !view ||
      disabled ||
      changed ||
      requestInProgress() ||
      review ||
      (selected && (!credentials || credentialView.isPending()))
    )
      return;
    overlayOpening.current = true;
    setReview({ ...operation, view, credentials, trigger });
  };

  const reviewChanged =
    !!review &&
    (review.view !== view ||
      review.credentials !== credentials ||
      disabled ||
      changed);
  const submitReview = () => {
    if (!review || reviewChanged || credentialView.isPending()) return;
    void mutate(
      review.change,
      review.title,
      review.credential?.id ?? review.user.id,
    );
  };
  const cancelReview = () => {
    if (!review || write.current) return;
    setReview(null);
    setPendingFocus({
      trigger: review.trigger,
      region: review.credentials ? "credentials" : "users",
    });
  };

  const returnLocalOperationsFocus = (
    closedRegion: HTMLElement | null = null,
  ) => {
    if (localOperationsOpen) return;
    const trigger = localOperationsTrigger.current;
    localOperationsTrigger.current = null;
    if (!trigger?.isConnected || trigger.disabled || state.busy) return;
    const active = trigger.ownerDocument.activeElement;
    if (
      active === trigger.ownerDocument.body ||
      (active && closedRegion?.contains(active))
    )
      trigger.focus();
  };

  const invalidateListing = () => {
    cancel();
    setEditor(null);
    setReview(null);
    setPendingFocus(null);
    if (!unknown) setFeedback(null);
  };
  const installListing = (
    query: UserSearchInput | null,
    deleted: boolean,
    located = false,
  ) => {
    invalidateListing();
    pages.reset();
    setListing({ search: query, includeDeleted: deleted, located });
  };
  const changeListing = (
    query: UserSearchInput | null,
    deleted = includeDeleted,
  ) => {
    if (unavailable || crossPhaseRef.current !== "closed" || write.current)
      return;
    installListing(query, deleted);
  };

  const openCrossSearch = (element: HTMLButtonElement) => {
    if (
      unavailable ||
      requestInProgress() ||
      overlayOpening.current ||
      unknown ||
      editor ||
      review ||
      localOperationsTrigger.current
    )
      return;
    crossTrigger.current = element;
    setCrossPhase("open");
  };
  const closeCrossSearch = () => {
    if (crossTrigger.current)
      setPendingFocus({ region: "users", trigger: crossTrigger.current });
    setCrossPhase("closed");
  };
  const locateUser = (value: UserLocation) => {
    if (crossPhaseRef.current !== "open" || epoch !== controller.generation())
      return;
    if (value.targetId === targetId) {
      setCrossPhase("locating");
      locateFocus.current = true;
      installListing(
        { mode: "id", q: value.userId },
        value.includeDeleted,
        true,
      );
    } else {
      // The old page remains locked until navigation actually unmounts it.
      // React batching and a void navigate result are not commit confirmation.
      setCrossPhase("navigating");
      void locateElsewhere(value).catch((failure: unknown) => {
        if (
          controller.generation() === epoch &&
          crossPhaseRef.current === "navigating"
        ) {
          setFeedback({ kind: "failed", error: apiError(failure) });
          closeCrossSearch();
        }
      });
    }
  };
  const cancelLocating = () => {
    if (crossPhaseRef.current !== "locating") return;
    cancel();
    locateFocus.current = false;
    setCrossPhase("closed");
  };
  const reviewDisabled = unavailable || loading;
  const workflowNotice = (
    <>
      {feedback?.kind === "saved" && (
        <Alert
          showIcon
          type={feedback.applied === false ? "info" : "success"}
          title={t(feedback.applied ? "change.applied" : "change.saved")}
          closable
          onClose={() => setFeedback(null)}
        />
      )}
      {feedback?.kind === "failed" && (
        <Alert
          type="error"
          showIcon
          title={t(errorMessage(feedback.error))}
          action={
            feedback.error.code === "invalid_csrf" ? (
              <Button
                disabled={state.busy}
                onClick={() => void controller.check()}
              >
                {t("users.checkSession")}
              </Button>
            ) : (
              <Button disabled={reviewDisabled} onClick={reviewLatest}>
                {t("users.readLatest")}
              </Button>
            )
          }
        />
      )}
      {feedback?.kind === "unknown" && (
        <Alert
          type="warning"
          showIcon
          title={t("change.unknown")}
          description={
            <Space orientation="vertical" size={8}>
              <Typography.Text className="managed-identifier">
                {t(feedback.title)} {feedback.subject}
              </Typography.Text>
              {feedback.issuesSecret && (
                <Typography.Text>
                  {t("users.operationSecretMissing")}
                </Typography.Text>
              )}
              {view && !sameAuthority(feedback.authority, view) && (
                <Typography.Text>
                  {t("users.operationScopeChanged")}
                </Typography.Text>
              )}
              <Space wrap>
                <Button disabled={reviewDisabled} onClick={reviewLatest}>
                  {t("users.readLatest")}
                </Button>
                {feedback.checked &&
                  view &&
                  (!selected || credentials?.revision === view.page.revision) &&
                  sameAuthority(feedback.authority, view) && (
                    <Button
                      disabled={reviewDisabled}
                      onClick={() => setFeedback(null)}
                    >
                      {t("users.reviewNewOperation")}
                    </Button>
                  )}
              </Space>
            </Space>
          }
        />
      )}
      {error && (
        <Alert
          type="error"
          showIcon
          title={t(errorMessage(error))}
          description={
            searchNeedsRestart
              ? t("users.searchChangedHint")
              : feedback?.kind === "unknown" && t("users.readFailedHint")
          }
          action={
            <Button disabled={reviewDisabled} onClick={reviewLatest}>
              {t("users.readAgain")}
            </Button>
          }
        />
      )}
    </>
  );
  const credentialNotice = !review && (
    <>
      {workflowNotice}
      {credentialView.error && (
        <Alert
          type="error"
          showIcon
          title={t(errorMessage(credentialView.error))}
          action={
            <Button onClick={credentialView.refresh}>
              {t("users.readAgain")}
            </Button>
          }
        />
      )}
      {credentialConflict && (
        <Alert
          type="warning"
          showIcon
          title={t("users.conflict")}
          action={
            <Button onClick={reviewLatest}>{t("users.readLatest")}</Button>
          }
        />
      )}
      {changed && !firstCredential && (
        <Alert
          type="warning"
          showIcon
          title={t("users.reviewChanged")}
          description={t("users.reviewChangedHint")}
        />
      )}
    </>
  );
  const columns: ColumnsType<ProxyUser> = [
    {
      title: t("users.name"),
      width: "32%",
      dataIndex: "name",
      render: (name: string, user) => (
        <Space orientation="vertical" size={4}>
          <Space wrap>
            <Typography.Text strong className="managed-identifier">
              {name}
            </Typography.Text>
            <Tag
              color={user.deleted ? "red" : user.active ? "green" : "default"}
            >
              {t(
                user.deleted
                  ? "users.deleted"
                  : user.active
                    ? "users.enabled"
                    : "users.disabled",
              )}
            </Tag>
            <Typography.Text type="secondary">
              {t("users.userRevision")} {user.revision}
            </Typography.Text>
          </Space>
          <Typography.Text
            type="secondary"
            className="managed-identifier"
            copyable
          >
            {user.id}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t("users.protocols"),
      render: (_, user) =>
        user.protocols.length ? (
          <Space wrap size={4}>
            {user.protocols
              .flatMap((protocol) =>
                protocol === "http" ? ["http", "https"] : [protocol],
              )
              .map((protocol) => (
                <Tag key={protocol}>{protocol.toUpperCase()}</Tag>
              ))}
          </Space>
        ) : (
          t("users.noProtocols")
        ),
    },
    { title: t("users.concurrency"), dataIndex: "concurrent_limit" },
    {
      title: t("users.actions"),
      width: "28%",
      render: (_, user) => (
        <UserActions
          user={user}
          targetId={targetId}
          readDisabled={readDisabled}
          writeDisabled={disabled}
          onAction={(action, trigger) => {
            if (!view || requestInProgress() || review || readDisabled) return;
            if (
              action === "credentials" ||
              action === "routing" ||
              action === "preset"
            ) {
              overlayOpening.current = true;
              if (action === "credentials") resetCredentials();
              setEditor({ kind: action, user, trigger });
              if (feedback?.kind === "saved") setFeedback(null);
              return;
            }
            if (disabled || user.deleted) return;
            if (action === "edit") {
              overlayOpening.current = true;
              setEditor({ kind: "form", view, user, trigger });
            } else if (action === "state") {
              confirm(
                {
                  title: user.active ? "users.disable" : "users.enable",
                  detail: "users.disableHint",
                  user,
                  change: {
                    kind: "user",
                    data: {
                      action: "set_user_active",
                      id: user.id,
                      active: !user.active,
                    },
                  },
                },
                trigger,
              );
            } else if (action === "delete") {
              confirm(
                {
                  title: "users.delete",
                  detail: "users.deleteHint",
                  user,
                  danger: true,
                  change: {
                    kind: "user",
                    data: { action: "delete_user", id: user.id },
                  },
                },
                trigger,
              );
            }
          }}
        />
      ),
    },
  ];
  return (
    <PageContainer className="management-page" title={t("users.title")}>
      <section ref={usersRegion} tabIndex={-1} aria-label={t("users.title")}>
        <Space orientation="vertical" size={16} className="full-width">
          <ScopePicker
            value={targetId}
            onChange={(value) => {
              if (crossPhaseRef.current === "closed") changeScope(value);
            }}
            disabled={unavailable}
            selected={target}
          />
          {crossPhase === "navigating" && (
            <Alert type="info" showIcon title={t("users.crossLocating")} />
          )}
          {crossPhase === "locating" && (
            <Alert
              type="info"
              showIcon
              title={t("users.crossLocating")}
              action={
                <Button onClick={cancelLocating}>
                  {t("users.crossLocateCancel")}
                </Button>
              }
            />
          )}
          {!targetId && view?.policy.controller_node_id && (
            <Alert
              type="warning"
              showIcon
              title={t("control.locallyManaged")}
              description={t("control.ownerHint")}
            />
          )}
          {target && !writable && (
            <Alert
              type="warning"
              showIcon
              title={t("control.denied")}
              description={t("control.grantRequired")}
            />
          )}
          {(!selected || !view) &&
            editor?.kind !== "form" &&
            !review &&
            workflowNotice}
          <section aria-label={t("users.proxyState")} aria-busy={loading}>
            {view ? (
              <div className="management-policy-summary user-policy-summary">
                <Space wrap>
                  <Tag
                    color={
                      {
                        "users.apiOnly": "warning",
                        "users.degraded": "error",
                        "users.pending": "warning",
                        "users.running": "green",
                      }[runtime]
                    }
                  >
                    {t(
                      view.policy.proxy_running
                        ? runtime
                        : "users.proxyNotStarted",
                    )}
                  </Tag>
                  {!targetId && !view.policy.proxy_running && (
                    <Link to="/service">{t("service.start")}</Link>
                  )}
                </Space>
                <Collapse
                  size="small"
                  items={[
                    {
                      key: "policy",
                      label: t("users.policy"),
                      children: (
                        <>
                          {!view.policy.proxy_running && (
                            <Typography.Paragraph>
                              {t("users.proxyNotStartedHint")}
                            </Typography.Paragraph>
                          )}
                          <Typography.Paragraph type="secondary">
                            {t("users.description")}
                          </Typography.Paragraph>
                          <Descriptions
                            column={{ xs: 1, sm: 2, lg: 3 }}
                            items={[
                              {
                                key: "saved",
                                label: t("users.savedRevision"),
                                children: view.policy.saved_revision,
                              },
                              {
                                key: "applied",
                                label: t("users.appliedRevision"),
                                children: view.policy.applied_revision ?? "—",
                              },
                              {
                                key: "durable",
                                label: t("users.durableRevision"),
                                children:
                                  view.policy.durable_applied_revision ?? "—",
                              },
                              {
                                key: "users",
                                label: t("users.userCount"),
                                children: view.policy.user_count,
                              },
                              {
                                key: "credentials",
                                label: t("users.credentialCount"),
                                children: view.policy.credential_count,
                              },
                            ]}
                          />
                          <Typography.Paragraph type="secondary">
                            {t("users.revisionHint")}
                          </Typography.Paragraph>
                        </>
                      ),
                    },
                  ]}
                />
              </div>
            ) : (
              <Typography.Text type="secondary">—</Typography.Text>
            )}
          </section>
          <ProCard variant="outlined">
            <div className="management-list-toolbar">
              <Space wrap>
                <Button
                  aria-label={t("users.refresh")}
                  aria-busy={loading}
                  loading={loading}
                  disabled={unavailable}
                  onClick={reviewLatest}
                >
                  {t("users.refresh")}
                </Button>
                <Button
                  type="primary"
                  disabled={disabled}
                  onClick={(event) => {
                    if (!view || requestInProgress()) return;
                    overlayOpening.current = true;
                    setEditor({
                      kind: "form",
                      user: null,
                      view,
                      trigger: event.currentTarget,
                    });
                    setFeedback(null);
                  }}
                >
                  {t("users.create")}
                </Button>
                <Button
                  type="text"
                  disabled={
                    unavailable ||
                    loading ||
                    unknown ||
                    !!editor ||
                    !!review ||
                    localOperationsOpen
                  }
                  onClick={(event) => {
                    if (event.currentTarget instanceof HTMLButtonElement)
                      openCrossSearch(event.currentTarget);
                  }}
                >
                  {t("users.crossOpen")}
                </Button>
              </Space>
              <Space wrap>
                <Checkbox
                  checked={includeDeleted}
                  disabled={unavailable}
                  onChange={(event) => {
                    changeListing(search, event.target.checked);
                  }}
                >
                  {t("users.includeDeleted")}
                </Checkbox>
                {targetId === null && (
                  <Button
                    type="text"
                    disabled={unavailable || !!editor || !!review}
                    onClick={(event) => {
                      if (crossPhaseRef.current !== "closed") return;
                      if (!(event.currentTarget instanceof HTMLButtonElement))
                        return;
                      localOperationsTrigger.current = event.currentTarget;
                      setLocalOperationsOpen(true);
                    }}
                  >
                    {t("users.localOperations")}
                  </Button>
                )}
              </Space>
            </div>
            {locateUserId &&
              !loading &&
              (view !== null || locationCancelled) && (
                <div ref={locateNotice} tabIndex={-1}>
                  <Alert
                    showIcon
                    type={foundLocation ? "success" : "info"}
                    title={t(
                      locationCancelled
                        ? "users.crossLocationCancelled"
                        : foundLocation
                          ? "users.crossLocated"
                          : "users.crossMissing",
                    )}
                    description={
                      locationCancelled
                        ? undefined
                        : t("users.crossLocationHint")
                    }
                  />
                </div>
              )}
            <UserSearch
              value={search}
              disabled={unavailable}
              submit={(query) => changeListing(query)}
              clear={() => changeListing(null)}
            />
            {search && (
              <Typography.Paragraph className="managed-identifier">
                {t("users.searchResults")}:{" "}
                {t(
                  search.mode === "name"
                    ? "users.searchName"
                    : "users.searchId",
                )}{" "}
                · {search.q}
              </Typography.Paragraph>
            )}
            <Table<ProxyUser>
              className="user-directory"
              rowKey="id"
              columns={columns}
              dataSource={view?.page.items ?? []}
              loading={loading || state.busy}
              pagination={false}
              locale={{
                emptyText: view ? (
                  <Empty
                    description={t(
                      search ? "users.searchEmpty" : "users.empty",
                    )}
                  />
                ) : (
                  "—"
                ),
              }}
            />
            <Typography.Paragraph
              type="secondary"
              className="management-admission-note"
            >
              {t("users.admissionHint")}
            </Typography.Paragraph>
            {(pages.cursor || view?.page.next_cursor) && (
              <CursorPager
                pages={pages}
                next={view?.page.next_cursor}
                disabled={readDisabled || searchNeedsRestart}
                beforeChange={() => {
                  if (requestInProgress() || !view || error) return false;
                  invalidateListing();
                  return true;
                }}
              />
            )}
          </ProCard>
        </Space>
      </section>
      {crossPhase === "open" && !state.busy && (
        <CrossNodeSearch onClose={closeCrossSearch} onLocate={locateUser} />
      )}
      {drawerOpen && firstCredential ? (
        <ReviewDialog
          review={{
            title: "users.createCredentialAndConnect",
            detail: "users.deliveryNext",
            user: selected.user,
            view,
          }}
          notice={credentialNotice}
          busy={busy}
          changed={changed}
          disabled={credentialWriteBlocked || !credentials}
          cancel={closeEditor}
          submit={() => {
            if (
              credentialWriteBlocked ||
              !credentials ||
              credentialView.isPending()
            )
              return;
            void mutate(
              {
                kind: "credential",
                data: {
                  action: "create_credential",
                  user_id: selected.user.id,
                },
              },
              "users.createCredential",
              selected.user.id,
            );
          }}
        />
      ) : (
        drawerOpen && (
          <Credentials
            key={selected.user.id}
            user={listed ?? selected.user}
            busy={credentialWriteBlocked}
            readBlocked={readDisabled}
            close={closeEditor}
            confirm={confirm}
            notice={credentialNotice}
            peer={targetId}
            onReadBusy={setConnectionBusy}
            pages={credentialPages}
            view={credentialView}
            focusRegion={credentialsRegion}
          />
        )
      )}
      {policyEditor?.kind === "routing" && !state.busy && (
        <RoutingPermission
          key={policyEditor.user.id}
          user={policyEditor.user}
          {...policyProps}
        />
      )}
      {policyEditor?.kind === "preset" && !state.busy && (
        <PresetEditor
          key={policyEditor.user.id}
          entity={{
            kind: "user",
            id: policyEditor.user.id,
            name: policyEditor.user.name,
          }}
          {...policyProps}
        />
      )}
      {editor?.kind === "form" && !state.busy && (
        <UserForm
          user={editor.user}
          busy={busy}
          changed={editor.view !== view}
          close={closeEditor}
          submit={(change) =>
            mutate(
              { kind: "user", data: change },
              change.action === "update_user" ? "users.edit" : "users.create",
              "id" in change ? change.id : change.name,
            )
          }
        />
      )}
      {targetId === null && (
        <LocalOperations
          open={localOperationsOpen}
          onClose={() => setLocalOperationsOpen(false)}
          onClosed={returnLocalOperationsFocus}
          disabled={busy || state.busy}
        />
      )}
      {review && !state.busy && (
        <ReviewDialog
          review={review}
          busy={busy}
          changed={reviewChanged}
          cancel={cancelReview}
          submit={submitReview}
        />
      )}
      {editor?.kind === "secret" && !state.busy && (
        <ConnectionModal
          user={editor.user}
          credential={editor.credential}
          peer={targetId}
          initialSecret={editor.value}
          close={() => {
            if (editor.returnToCredentials) {
              setEditor({
                kind: "credentials",
                user: editor.user,
                trigger: editor.trigger,
              });
            } else closeEditor();
          }}
          onBusy={setConnectionBusy}
          readBlocked={loading}
        />
      )}
    </PageContainer>
  );
}

function ScopedUsersPage({ targetId }: { targetId: string | null }) {
  const { controller } = useManagement();
  const location = useLocation();
  // Umi's Router omits navigationType, so Router's hook reports POP on pushes.
  const navigationType = history.action;
  const selectScope = useScopeNavigation();
  const epoch = controller.generation();
  const [handoff, setHandoff] = useState<UserHandoff | null>(null);
  // Consume only after a location commits. POP and unrelated navigation cannot
  // carry a user selection into another scope, and history cannot replay it.
  useEffect(() => {
    if (
      handoff &&
      (handoff.epoch !== epoch || location.key !== handoff.sourceKey)
    )
      setHandoff((current) => (current === handoff ? null : current));
  }, [handoff, epoch, location.key]);
  const initialLocation =
    handoff &&
    handoff.epoch === epoch &&
    handoff.value.targetId === targetId &&
    location.key !== handoff.sourceKey &&
    location.pathname + location.search === handoff.href &&
    navigationType === "PUSH"
      ? handoff.value
      : null;
  return (
    <Users
      key={`${epoch}:${targetId ?? "local"}`}
      targetId={targetId}
      initialLocation={initialLocation}
      changeScope={(target) => selectScope(scopeHref("/users", target))}
      locateElsewhere={async (value) => {
        const href = scopeHref("/users", value.targetId);
        const intent = {
          value,
          epoch: controller.generation(),
          sourceKey: location.key,
          href,
        };
        setHandoff(intent);
        try {
          await selectScope(href);
        } catch (failure) {
          setHandoff((current) => (current === intent ? null : current));
          throw failure;
        }
      }}
    />
  );
}

export default function UsersPage() {
  const location = useLocation();
  let targetId: string | null;
  try {
    targetId = scopeLocation(location);
  } catch {
    return <ScopeError />;
  }
  return <ScopedUsersPage targetId={targetId} />;
}
