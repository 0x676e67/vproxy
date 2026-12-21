import { scopeHref } from "../../routing/scope";
import { Link } from "@umijs/max";
import {
  Alert,
  Button,
  Card,
  Collapse,
  Descriptions,
  Flex,
  Form,
  Grid,
  Modal,
  Radio,
  Select,
  Space,
  Steps,
  Typography,
} from "antd";
import {
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import type { NodeView } from "../../api/client";
import { errorMessage, policyState } from "../../api/messages";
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
  notice,
  showInstructions,
  register,
  close,
  registered,
}: {
  node: NodeView;
  target: Target | null;
  controllerAvailable: boolean;
  notice: ReactNode;
  showInstructions: boolean;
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
  const [step, setStep] = useState<number | null>(showInstructions ? 0 : null);
  const [saved, setSaved] = useState(target);
  const [registration, setRegistration] = useState<
    "ready" | "saving" | "unknown"
  >("ready");
  const saving = registration === "saving";
  const uncertain = registration === "unknown";
  const [preparation, setPreparation] = useState<"new" | "existing">(
    target ? "existing" : "new",
  );
  const [saveError, setSaveError] = useState<SetupIssue | null>(null);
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
  const commands =
    step === null ? null : setupCommands(node.node_id, saved?.node_id);
  // An instruction choice never clears a saved or unconfirmed registration.
  // In either state, hide commands that would create another node identity.
  const existingPreparation =
    !!saved || uncertain || preparation === "existing";
  const titles = [t("setup.prepare"), t("setup.enroll"), t("setup.grant")];
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(
    () => heading.current?.focus(),
    [step, saved, uncertain, proof, error],
  );
  const dismiss = () => {
    if (pending.current) return;
    verification.cancel();
    close();
  };
  const selectStep = (next: number | null) => {
    if (pending.current) return;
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
    setRegistration("saving");
    setSaveError(null);
    // LiveNodes records failed or interrupted submissions in the journal.
    // Only a returned target allows verification of this registration.
    const result = await register(value, request.signal);
    pending.current = null;
    if (request.signal.aborted || generation !== controller.generation())
      return;
    setRegistration(result ? "ready" : "unknown");
    if (result) {
      setSaved(result);
      registered();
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
      title={t(target ? "setup.continue" : "setup.title")}
      width={step === null ? 580 : 880}
      style={{ top: 16 }}
      mask={{ closable: false }}
      closable={!saving}
      keyboard={!saving}
      onCancel={dismiss}
      destroyOnHidden
      styles={{ body: { maxHeight: "70dvh", overflowY: "auto" } }}
      footer={
        <Flex gap={8} wrap justify="end">
          {step !== null ? (
            <>
              <Button onClick={() => selectStep(null)}>
                {t(saved ? "setup.toVerification" : "setup.toForm")}
              </Button>
              {step > 0 && (
                <Button onClick={() => selectStep(step - 1)}>
                  {t("setup.previous")}
                </Button>
              )}
              {step < titles.length - 1 && (
                <Button type="primary" onClick={() => selectStep(step + 1)}>
                  {t("setup.next")}
                </Button>
              )}
            </>
          ) : uncertain ? (
            <Button
              onClick={() => {
                registered();
                dismiss();
              }}
            >
              {t("setup.recoverRegistry")}
            </Button>
          ) : (
            <>
              <Button onClick={dismiss} disabled={saving}>
                {t("setup.close")}
              </Button>
              {saved ? (
                <Button
                  type={proof ? "default" : "primary"}
                  loading={verification.loading}
                  disabled={verificationBlocked || !controllerAvailable}
                  onClick={() => {
                    if (!verificationRequested) setVerificationRequested(true);
                    else if (!verification.isPending())
                      void verification.refresh();
                  }}
                >
                  {t(proof ? "setup.recheck" : "setup.verifyAction")}
                </Button>
              ) : (
                <Button
                  type="primary"
                  loading={saving}
                  onClick={() => form.submit()}
                >
                  {t("setup.saveAction")}
                </Button>
              )}
            </>
          )}
        </Flex>
      }
    >
      <Space
        orientation="vertical"
        size={12}
        className="full-width node-setup-guide"
      >
        <div
          ref={heading}
          tabIndex={-1}
          role="heading"
          aria-level={3}
          className="node-setup-heading"
        >
          {step !== null ? titles[step] : (saved?.name ?? t("setup.save"))}
        </div>
        {step !== null && (
          <>
            {screens.sm ? (
              <Steps
                size="small"
                current={step}
                onChange={selectStep}
                items={titles.map((title, index) => ({
                  title,
                  status: index === step ? "process" : "wait",
                }))}
              />
            ) : (
              <Select
                aria-label={t("setup.stepNavigation")}
                className="full-width"
                value={step}
                onChange={selectStep}
                options={titles.map((title, index) => ({
                  value: index,
                  label: t("setup.stepLabel", {
                    current: index + 1,
                    total: titles.length,
                    title,
                  }),
                }))}
              />
            )}
            <Typography.Text type="secondary">
              {t("setup.progressHint")}
            </Typography.Text>
          </>
        )}
        {commands && step === 0 && (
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
        {commands && step === 1 && (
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
        {commands && step === 2 && (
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
        {error && (
          <Alert
            type="error"
            showIcon
            title={t(
              error instanceof SetupIssue
                ? error.messageKey
                : errorMessage(error),
            )}
          />
        )}
        {uncertain &&
          (notice ?? (
            <Alert type="warning" showIcon title={t("setup.saveUncertain")} />
          ))}
        {/* Space flattens the instruction fragments. Keep the form mounted
            at a stable key so opening the guide preserves the draft. */}
        {!saved && (
          <div key="registration" hidden={step !== null}>
            <Typography.Text>{t("control.enrollmentRequired")}</Typography.Text>
            <div>
              <Button
                type="link"
                style={{ paddingInline: 0 }}
                disabled={saving || uncertain}
                onClick={() => selectStep(0)}
              >
                {t("setup.instructions")}
              </Button>
            </div>
            <TargetFields
              form={form}
              disabled={saving || uncertain}
              submit={save}
            />
          </div>
        )}
        {step === null && saved && (
          <>
            <Alert
              type={proof ? "success" : "info"}
              showIcon
              title={t(proof ? "setup.verified" : "setup.saved")}
              description={t(proof ? "setup.verifiedHint" : "setup.savedHint")}
            />
            {proof && (
              <Flex align="center" wrap gap={12}>
                <Link to={scopeHref("/users", saved.node_id)}>
                  {t("control.manageUsers")}
                </Link>
                <Typography.Text>
                  {t("users.proxyState")} · {t(policyState(proof))}
                </Typography.Text>
              </Flex>
            )}
            <Descriptions
              size="small"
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
            {proof ? (
              <Collapse
                size="small"
                items={[
                  {
                    key: "proof",
                    label: t("setup.readDetails"),
                    children: (
                      <Descriptions
                        size="small"
                        column={1}
                        items={[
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
                            key: "applied",
                            label: t("users.appliedRevision"),
                            children: proof.applied_revision ?? "—",
                          },
                        ]}
                      />
                    ),
                  },
                ]}
              />
            ) : (
              <>
                <Collapse
                  key={error ? "failed" : "ready"}
                  size="small"
                  defaultActiveKey={error ? ["troubleshoot"] : []}
                  items={[
                    {
                      key: "troubleshoot",
                      label: t("setup.troubleshoot"),
                      children: t("setup.failureHint"),
                    },
                  ]}
                />
                <Button
                  disabled={verification.loading}
                  onClick={() => selectStep(0)}
                >
                  {t("setup.instructions")}
                </Button>
              </>
            )}
          </>
        )}
      </Space>
    </Modal>
  );
}
