import { scopeHref } from "../../routing/scope";
import { Link } from "@umijs/max";
import {
  Alert,
  Button,
  Card,
  Collapse,
  Descriptions,
  Form,
  Grid,
  Modal,
  Radio,
  Select,
  Space,
  Steps,
  Typography,
} from "antd";
import { useCallback, useEffect, useRef, useState } from "react";
import { apiError, type ApiError, type NodeView } from "../../api/client";
import { errorMessage } from "../../api/messages";
import {
  targetEligible,
  type Target,
  type TargetInput,
} from "../../api/targets";
import { useManagement } from "../../auth/context";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import { TargetFields } from "./TargetForm";
import { SetupIssue, setupCommands, verifySetup } from "./setup";

/** Instructions are not enrollment evidence. Only an explicit, owner-scoped
 * read can produce a verification result, scoped to this session and registry. */
export default function NodeSetupGuide({
  node,
  target,
  controllerAvailable,
  register,
  close,
  registered,
}: {
  node: NodeView;
  target: Target | null;
  controllerAvailable: boolean;
  register: (
    value: TargetInput,
    signal: AbortSignal,
  ) => Promise<Target | undefined>;
  close: () => void;
  registered: () => void;
}) {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  const screens = Grid.useBreakpoint();
  const generation = controller.generation();
  const [form] = Form.useForm<TargetInput>();
  const [step, setStep] = useState(target ? 4 : 0);
  const [saved, setSaved] = useState(target);
  const [saving, setSaving] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [preparation, setPreparation] = useState<"new" | "existing">(
    target ? "existing" : "new",
  );
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const pending = useRef<AbortController | null>(null);
  const [verificationRequested, setVerificationRequested] = useState(false);
  const verificationBlocked = !saved || !targetEligible(saved);
  const verification = useSessionRead(
    useCallback(
      (client, signal) => verifySetup(client, saved!, node.node_id, signal),
      [saved, node.node_id],
    ),
    { enabled: verificationRequested && !!saved },
  );
  const error = saveError ?? verification.error;
  const proof =
    controllerAvailable && !verificationBlocked ? verification.value : null;
  const heading = useRef<HTMLDivElement | null>(null);
  const commands = setupCommands(node.node_id, saved?.node_id);
  // An instruction choice never clears a saved or unconfirmed registration.
  // In either state, hide commands that would create another node identity.
  const existingPreparation =
    !!saved || uncertain || preparation === "existing";
  const titles = [
    t("setup.prepare"),
    t("setup.enroll"),
    t("setup.grant"),
    t("setup.save"),
    t("setup.verify"),
  ];
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => heading.current?.focus(), [step]);
  const dismiss = () => {
    if (pending.current) return;
    verification.cancel();
    close();
  };
  const selectStep = (next: number) => {
    if (pending.current || (next === 4 && !saved)) return;
    verification.cancel();
    setVerificationRequested(false);
    setSaveError(null);
    setStep(next);
  };
  const save = async (value: TargetInput) => {
    const session = state.session;
    if (!session || state.busy || pending.current || saved || uncertain) return;
    if (value.node_id === node.node_id) {
      setSaveError(new SetupIssue("setup.changed"));
      return;
    }
    const request = new AbortController();
    pending.current = request;
    setSaving(true);
    setSaveError(null);
    const current = () =>
      !request.signal.aborted && generation === controller.generation();
    try {
      // The page owns registration admission and its uncertain result. Closing
      // this guide must not discard that note or admit a second registration.
      const result = await register(value, request.signal);
      if (!current()) return;
      if (!result) {
        setUncertain(true);
        return;
      }
      setSaved(result);
      setStep(4);
      registered();
    } catch (failure) {
      if (current()) {
        // Even a malformed/lost response may follow a committed registration.
        // This mounted guide cannot issue another POST; recover from the list.
        setUncertain(true);
        setSaveError(apiError(failure));
      }
    } finally {
      pending.current = null;
      if (current()) setSaving(false);
    }
  };
  const details = (text: string, title = t("setup.commands")) => (
    <Collapse
      items={[
        {
          key: "commands",
          label: title,
          children: (
            <>
              <Typography.Paragraph type="secondary">
                {t("setup.placeholderHint")}
              </Typography.Paragraph>
              <pre
                className="connection-example"
                role="region"
                aria-label={title}
                tabIndex={0}
              >
                <code>{text}</code>
              </pre>
            </>
          ),
        },
      ]}
    />
  );
  if (state.busy || !state.session) return null;
  return (
    <Modal
      open
      title={t("setup.title")}
      width={880}
      style={{ top: 16 }}
      maskClosable={false}
      closable={!saving}
      keyboard={!saving}
      onCancel={dismiss}
      destroyOnHidden
      styles={{
        body: {
          maxHeight: "min(70vh, calc(100dvh - 220px))",
          overflowY: "auto",
        },
      }}
      footer={
        <Space wrap>
          <Button onClick={dismiss} disabled={saving}>
            {t("setup.close")}
          </Button>
          {step > 0 && (
            <Button disabled={saving} onClick={() => selectStep(step - 1)}>
              {t("setup.previous")}
            </Button>
          )}
          {step < 3 && (
            <Button type="primary" onClick={() => selectStep(step + 1)}>
              {t("setup.next")}
            </Button>
          )}
          {step === 3 && !saved && (
            <Button
              type="primary"
              loading={saving}
              disabled={uncertain || state.busy}
              onClick={() => form.submit()}
            >
              {t("setup.saveAction")}
            </Button>
          )}
          {step === 3 && saved && (
            <Button type="primary" onClick={() => selectStep(4)}>
              {t("setup.next")}
            </Button>
          )}
          {step === 4 && (
            <Button
              type="primary"
              loading={verification.loading}
              disabled={verificationBlocked || !controllerAvailable}
              onClick={() => {
                if (!verificationRequested) setVerificationRequested(true);
                else if (!verification.isPending()) void verification.refresh();
              }}
            >
              {t("setup.verifyAction")}
            </Button>
          )}
        </Space>
      }
    >
      <Space
        orientation="vertical"
        size={12}
        className="full-width node-setup-guide"
      >
        <Typography.Paragraph type="secondary">
          {t("setup.progressHint")}
        </Typography.Paragraph>
        {screens.sm ? (
          <Steps
            size="small"
            current={step}
            onChange={selectStep}
            items={titles.map((title, index) => ({
              title,
              status: index === step ? "process" : "wait",
              disabled: saving || (index === 4 && !saved),
            }))}
          />
        ) : (
          <Select
            aria-label={t("setup.stepNavigation")}
            className="full-width"
            value={step}
            disabled={saving}
            onChange={selectStep}
            options={titles.map((title, index) => ({
              value: index,
              label: t("setup.stepLabel", {
                current: index + 1,
                total: titles.length,
                title,
              }),
              disabled: index === 4 && !saved,
            }))}
          />
        )}
        <div
          ref={heading}
          tabIndex={-1}
          role="heading"
          aria-level={3}
          className="node-setup-heading"
        >
          {titles[step]}
        </div>
        {error && (
          <Alert
            type="error"
            showIcon
            title={t(
              error instanceof SetupIssue
                ? error.messageKey
                : errorMessage(error),
            )}
            description={t(
              uncertain ? "setup.saveUncertain" : "setup.failureHint",
            )}
          />
        )}
        {uncertain && (
          <Button
            onClick={() => {
              registered();
              dismiss();
            }}
          >
            {t("setup.recoverRegistry")}
          </Button>
        )}
        {step === 0 && (
          <>
            {!saved && !uncertain ? (
              <Radio.Group
                aria-label={t("setup.preparationMode")}
                value={preparation}
                onChange={(event) => setPreparation(event.target.value)}
              >
                <Space wrap>
                  <Radio value="new">{t("setup.newChild")}</Radio>
                  <Radio value="existing">{t("setup.existingChild")}</Radio>
                </Space>
              </Radio.Group>
            ) : (
              <Typography.Paragraph>
                {t("setup.existingLocked")}
              </Typography.Paragraph>
            )}
            <Typography.Paragraph type="secondary">
              {t("setup.pkiRequired")}
            </Typography.Paragraph>
            {existingPreparation ? (
              <>
                <Typography.Paragraph>
                  {t("setup.prepareHint")}
                </Typography.Paragraph>
                {details(commands.prepare)}
              </>
            ) : (
              <>
                {[
                  {
                    title: t("setup.offlinePrepare"),
                    hint: t("setup.offlinePrepareHint"),
                    command: commands.prepareChild,
                  },
                  {
                    title: t("setup.offlineSign"),
                    hint: t("setup.offlineSignHint"),
                    command: commands.signChild,
                  },
                  {
                    title: t("setup.offlinePlan"),
                    hint: t("setup.offlinePlanHint"),
                    command: commands.planChild,
                  },
                ].map((item, index) => (
                  <Card
                    key={item.title}
                    size="small"
                    title={item.title}
                    styles={{
                      title: { whiteSpace: "normal", overflowWrap: "anywhere" },
                    }}
                  >
                    {index === 0 && (
                      <Alert
                        type="warning"
                        showIcon
                        style={{ marginBottom: 12 }}
                        title={t("setup.offlineAuthority")}
                        description={t("setup.newOutputs")}
                      />
                    )}
                    <Typography.Paragraph>{item.hint}</Typography.Paragraph>
                    {details(item.command)}
                    {index === 2 && (
                      <>
                        <Typography.Paragraph>
                          {t("setup.startHint")}
                        </Typography.Paragraph>
                        {details(commands.startChild, t("setup.startPosix"))}
                        {details(
                          commands.startChildWindows,
                          t("setup.startWindows"),
                        )}
                      </>
                    )}
                  </Card>
                ))}
                <Typography.Paragraph>
                  {t("setup.offlinePathsHint")}
                </Typography.Paragraph>
                <Descriptions
                  column={1}
                  items={[
                    {
                      key: "state",
                      label: t("setup.childStatePath"),
                      value: "<CHILD_PREPARED_DIR>/state",
                    },
                    {
                      key: "certificate",
                      label: t("setup.childCertificatePath"),
                      value: "<CHILD_LAUNCH_DIR>/node.pem",
                    },
                    {
                      key: "key",
                      label: t("setup.childKeyPath"),
                      value: "<CHILD_PREPARED_DIR>/node.key",
                    },
                    {
                      key: "ca",
                      label: t("setup.childCaPath"),
                      value: "<CHILD_LAUNCH_DIR>/node-ca.pem",
                    },
                  ].map(({ key, label, value }) => ({
                    key,
                    label,
                    children: (
                      <Typography.Text code className="managed-identifier">
                        {value}
                      </Typography.Text>
                    ),
                  }))}
                />
                <Collapse
                  items={[
                    {
                      key: "proxy",
                      label: t("setup.optionalProxy"),
                      children: (
                        <>
                          <Typography.Paragraph>
                            {t("setup.optionalProxyHint")}
                          </Typography.Paragraph>
                          {details(commands.proxyChild)}
                        </>
                      ),
                    },
                    {
                      key: "service",
                      label: t("setup.optionalService"),
                      children: (
                        <>
                          <Typography.Paragraph>
                            {t("setup.optionalServiceHint")}
                          </Typography.Paragraph>
                          {details(commands.serviceChild)}
                        </>
                      ),
                    },
                  ]}
                />
              </>
            )}
            <Collapse
              items={[
                {
                  key: "addresses",
                  label: t("setup.addressDetails"),
                  children: (
                    <>
                      <Typography.Paragraph>
                        {t("setup.independent")}
                      </Typography.Paragraph>
                      <Descriptions
                        column={1}
                        items={[
                          {
                            key: "controller",
                            label: t("setup.controllerId"),
                            children: (
                              <Typography.Text
                                code
                                className="managed-identifier"
                              >
                                {node.node_id}
                              </Typography.Text>
                            ),
                          },
                          {
                            key: "admin",
                            label: t("setup.adminOrigin"),
                            children: t("setup.adminOriginHint"),
                          },
                          {
                            key: "node",
                            label: t("control.origin"),
                            children: t("setup.nodeOriginHint"),
                          },
                          {
                            key: "proxy",
                            label: "public_address",
                            children: t("setup.proxyAddressHint"),
                          },
                        ]}
                      />
                    </>
                  ),
                },
              ]}
            />
          </>
        )}
        {step === 1 && (
          <>
            <Alert
              type="warning"
              showIcon
              title={t("setup.enrollHint")}
              description={t("setup.privateKeysStayLocal")}
            />
            <Typography.Paragraph>
              {t("setup.registrationHint")}
            </Typography.Paragraph>
            {details(commands.registerMain + "\n\n" + commands.registerChild)}
            <Typography.Paragraph>{t("setup.probeHint")}</Typography.Paragraph>
            {details(commands.probeMain + "\n\n" + commands.probeChild)}
          </>
        )}
        {step === 2 && (
          <>
            <Alert
              type="warning"
              showIcon
              title={t("setup.offlineGrant")}
              description={t("setup.stopHint")}
            />
            <Descriptions
              column={1}
              items={[
                {
                  key: "controller",
                  label: t("setup.controllerId"),
                  children: (
                    <Typography.Text code className="managed-identifier">
                      {node.node_id}
                    </Typography.Text>
                  ),
                },
              ]}
            />
            <Typography.Paragraph>{t("setup.epochHint")}</Typography.Paragraph>
            {details(commands.grant)}
            <Typography.Paragraph>
              {t("setup.restartHint")}
            </Typography.Paragraph>
          </>
        )}
        {step === 3 && (
          <>
            <Alert
              type="info"
              showIcon
              title={t(saved ? "setup.saved" : "control.enrollmentRequired")}
              description={t("setup.savedHint")}
            />
            {saved && (
              <Descriptions
                column={1}
                items={[
                  {
                    key: "id",
                    label: t("control.nodeId"),
                    children: (
                      <Typography.Text className="managed-identifier">
                        {saved.node_id}
                      </Typography.Text>
                    ),
                  },
                  {
                    key: "origin",
                    label: t("control.origin"),
                    children: (
                      <Typography.Text className="managed-identifier">
                        {saved.origin}
                      </Typography.Text>
                    ),
                  },
                ]}
              />
            )}
          </>
        )}
        {!saved && (
          <div hidden={step !== 3}>
            <TargetFields
              form={form}
              disabled={saving || uncertain}
              submit={save}
            />
          </div>
        )}
        {step === 4 && saved && (
          <>
            <Alert
              type={proof ? "success" : "info"}
              showIcon
              title={t(proof ? "setup.verified" : "setup.saved")}
              description={t(proof ? "setup.verifiedHint" : "setup.savedHint")}
            />
            <Descriptions
              column={1}
              items={[
                {
                  key: "id",
                  label: t("control.nodeId"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {saved.node_id}
                    </Typography.Text>
                  ),
                },
                {
                  key: "origin",
                  label: t("control.origin"),
                  children: (
                    <Typography.Text className="managed-identifier">
                      {saved.origin}
                    </Typography.Text>
                  ),
                },
                ...(proof
                  ? [
                      {
                        key: "owner",
                        label: t("setup.controllerId"),
                        children: (
                          <Typography.Text className="managed-identifier">
                            {proof.controller_node_id}
                          </Typography.Text>
                        ),
                      },
                      {
                        key: "epoch",
                        label: t("control.epoch"),
                        children: proof.controller_epoch,
                      },
                      {
                        key: "revision",
                        label: t("users.savedRevision"),
                        children: proof.saved_revision,
                      },
                      {
                        key: "proxy",
                        label: t("users.proxyState"),
                        children: t(
                          proof.proxy_running
                            ? "setup.runtimeObserved"
                            : "users.apiOnly",
                        ),
                      },
                    ]
                  : []),
              ]}
            />
            {!controllerAvailable && (
              <Alert
                type="warning"
                showIcon
                title={t("control.tlsUnavailable")}
              />
            )}
            {verificationBlocked && (
              <Alert type="warning" showIcon title={t("setup.inactive")} />
            )}
            {proof && (
              <Link to={scopeHref("/users", saved.node_id)}>
                {t("control.manageUsers")}
              </Link>
            )}
            <Collapse
              items={[
                {
                  key: "troubleshoot",
                  label: t("setup.troubleshoot"),
                  children: (
                    <Typography.Paragraph>
                      {t("setup.failureHint")}
                    </Typography.Paragraph>
                  ),
                },
              ]}
            />
          </>
        )}
      </Space>
    </Modal>
  );
}
