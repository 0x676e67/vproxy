// Run through management_runtime_ui.py. Fixture credentials arrive only on stdin.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { chromium } = require("playwright");

async function exercise(page, { port, password, child, origin }) {
  const url = `https://127.0.0.1:${port}`;
  const target = `/api/v1/targets/${child}`;
  const changes = target + "/proxy/changes";
  const alerts = target + "/operations-alerts";
  let alertReads = 0;
  let searches = 0;
  const writes = [];
  const errors = [];
  const button = (name, scope = page) =>
    scope.getByRole("button", { name, exact: true });
  const link = (name, scope = page) =>
    scope.getByRole("link", { name, exact: true });
  const dialog = (name) => page.getByRole("dialog", { name, exact: true });
  const text = (value) =>
    page.getByText(value, { exact: true }).first().waitFor();
  page.on("pageerror", (error) => errors.push(error.name));
  await page.route("**/*", (route) => {
    const request = route.request();
    const { pathname, origin } = new URL(request.url());
    if (origin !== url) return route.abort();
    if (request.method() !== "GET") writes.push(pathname);
    if (pathname === alerts) alertReads++;
    if (pathname.endsWith("/users/search")) searches++;
    return route.continue();
  });
  // Keep the real system clipboard untouched.
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        async writeText(value) {
          window.copied = value;
        },
      },
    });
  });
  await page.goto(url + "/#/nodes");
  await page.locator("input[autocomplete=username]").fill("runtime-admin");
  await page.locator("input[autocomplete=current-password]").fill(password);
  await page.getByRole("button", { name: /登\s*录/ }).click();

  console.log(
    "Check narrow navigation and a draft across theme and language changes",
  );
  const search = page.getByRole("searchbox");
  await search.fill("draft");
  await button("工具").click();
  await page.getByRole("menuitem", { name: "深色" }).click();
  await button("工具").click();
  await page.getByRole("menuitem", { name: "English" }).click();
  await button("Open navigation").click();
  const navigation = page.locator(".ant-drawer");
  await link("IP resources", navigation).waitFor();
  await page.keyboard.press("Escape");
  await link("IP resources", navigation).waitFor({ state: "hidden" });
  await page.locator('html[lang="en-US"][data-console-theme=dark]').waitFor();
  assert.equal(await search.inputValue(), "draft");
  const guide = page.getByRole("region", { name: "Get started" });
  await guide.getByText("Not started", { exact: true }).waitFor();
  assert.match(
    await link("Proxy service", guide).getAttribute("href"),
    /#\/service$/,
  );
  await link("Open local users", guide).press("Enter");
  await link("Enable proxy").waitFor();
  await page.goBack();
  await page.reload();
  await page.locator("html[data-console-theme=dark]").waitFor();

  console.log("Register the enrolled child and verify its delegated policy");
  await button("Connect a node").click();
  const wizard = dialog("Connect a node");
  const nodeId = wizard.getByLabel("Enrolled node ID");
  const nodeOrigin = wizard.getByLabel("Node mTLS origin");
  await nodeId.fill(child);
  await nodeOrigin.fill(origin);
  await button("Installation, certificates and control", wizard).press("Enter");
  await button("Go to registration", wizard).click();
  assert.equal(await nodeId.inputValue(), child);
  assert.equal(await nodeOrigin.inputValue(), origin);
  assert.deepEqual(writes, ["/api/v1/auth/login"]);
  await button("Save registration", wizard).click();
  await text("Registered · control unchecked");
  assert.equal(await link("Manage proxy users", wizard).count(), 0);
  await button("Read and verify", wizard).click();
  await text("This control read was verified");
  await link("Manage proxy users", wizard).click();
  await page.waitForURL(url + "/#/users?target=" + child);
  await page.setViewportSize({ width: 1440, height: 960 });
  await text("Proxy service is not running");
  assert.equal(await link("Enable proxy").count(), 0);
  const draft = page.getByLabel("Name or full user ID");
  await draft.fill("unsent");
  await button("Collapse sidebar").click();
  await button("Expand sidebar").click();
  assert.equal(await draft.inputValue(), "unsent");
  const project = link("GitHub repository");
  assert.equal(
    await project.getAttribute("href"),
    "https://github.com/0x676e67/vproxy",
  );
  assert.equal(await project.getAttribute("rel"), "noopener noreferrer");
  assert.equal(await project.getAttribute("target"), "_blank");
  const across = button("Find across nodes");
  await across.click();
  const finder = dialog("Find users across nodes");
  await finder.waitFor();
  await page.keyboard.press("Escape");
  await finder.waitFor({ state: "hidden" });
  await across.and(page.locator(":focus")).waitFor();
  await button("Clear").click();
  assert.equal(await draft.inputValue(), "");
  assert.equal(searches, 0);

  console.log("Create a user and separately confirm its credential");
  await button("Create user").click();
  const form = dialog("Create user");
  await button("Save", form).click();
  const display = form.getByLabel("Display name");
  await display.and(page.locator(":focus")).waitFor();
  await display.fill("Example");
  const created = page.waitForResponse(url + changes);
  await button("Save", form).click();
  const saved = await (await created).json();
  const { user } = saved.result.data;
  const review = dialog("User created · Example");
  await button("Not now", review).and(page.locator(":focus")).waitFor();
  await review.getByText(user.id, { exact: true }).waitFor();
  await review.getByText(child, { exact: true }).waitFor();
  assert.deepEqual(writes.slice(1), ["/api/v1/targets", changes]);
  const issued = page.waitForResponse(url + changes);
  await button("Create proxy credential", review).dblclick();
  const response = await issued;
  const { credential, secret } = (await response.json()).result.data;
  assert.equal(credential.user_id, user.id);
  const { expected_target_revision, request } = response
    .request()
    .postDataJSON();
  assert.equal(expected_target_revision, "1");
  assert.equal(request.expected_node_id, child);
  assert.equal(request.expected_revision, saved.revision);
  assert.equal(request.expected_epoch, saved.controller_epoch);
  assert.equal(request.change.data.user_id, user.id);

  console.log("Generate the URL, check the copy and dismiss the password");
  const preview = dialog("Proxy connection credential");
  await preview.getByText(/password and password-bearing links/).waitFor();
  await preview.getByLabel("Proxy host").fill("proxy.example");
  await preview.getByLabel("Proxy port").fill("8080");
  await button("Read authorization and generate", preview).click();
  assert.equal(await page.evaluate(() => window.copied === undefined), true);
  await button("Copy proxy URL", preview).click();
  assert.ok(
    secret &&
      (await page.evaluate(() => window.copied)) ===
        `http://${credential.login}:${secret}@proxy.example:8080`,
  );
  await button("Close", preview).last().click();
  await preview.waitFor({ state: "hidden" });
  const stored = await page.evaluate(() =>
    JSON.stringify([
      location.href,
      history.state,
      localStorage,
      sessionStorage,
    ]),
  );
  assert.ok(!stored.includes(secret) && !stored.includes(password));
  assert.equal(
    await page.locator("input[name=proxy-password-preview]").count(),
    0,
  );

  console.log("Check Enter on edit and Escape on permanent revocation");
  const more = button("More");
  await more.click();
  await page.getByRole("menuitem", { name: "Edit user" }).press("Enter");
  const editor = dialog("Edit user");
  assert.equal(await editor.getByLabel("Display name").inputValue(), user.name);
  await button("Cancel", editor).click();
  await editor.waitFor({ state: "hidden" });
  await more
    .or(page.getByRole("region", { name: "Proxy users" }))
    .and(page.locator(":focus"))
    .waitFor();

  await button("Connections").click();
  const actions = button("More", dialog("Connections · Example"));
  await actions.click();
  await page
    .getByRole("menuitem", { name: "Permanently revoke" })
    .press("Enter");
  const warning = dialog("Permanently revoke");
  await warning.getByText(credential.id, { exact: true }).waitFor();
  await warning.getByText(user.id, { exact: true }).waitFor();
  await warning.getByText(/can never be enabled or rotated/).waitFor();
  await button("Cancel", warning).and(page.locator(":focus")).press("Escape");
  await warning.waitFor({ state: "hidden" });
  await actions
    .or(page.getByRole("region", { name: /Connections · Example/ }))
    .and(page.locator(":focus"))
    .waitFor();
  await page.keyboard.press("Escape");
  console.log("Register a pool on the selected child");
  await link("IP resources").click();
  await page.waitForURL(url + "/#/resources?target=" + child);
  await page.getByRole("tab", { name: "Shared pools" }).click();
  await button("Create pool").click();
  const pool = page.getByRole("dialog");
  await pool.getByLabel("Name").fill("Shared");
  await button("Save", pool).click();
  await text("Shared");
  await text("Saved, not yet applied");
  console.log(
    "Read alerts on demand and keep the child selected through Back and Forward",
  );
  await link("Alerts").click();
  await text("Read this node's own alerts to view its records");
  assert.equal(alertReads, 0);
  const snapshot = page.waitForResponse(url + alerts + "*");
  await button("Read again").click();
  assert.equal((await (await snapshot).json()).node_id, child);
  await text("Snapshot from this node; it does not update automatically");
  await page.goBack();
  await page.waitForURL(url + "/#/resources?target=" + child);
  await page.goForward();
  await page.waitForURL(url + "/#/alerts?target=" + child);
  await text("Read this node's own alerts to view its records");
  assert.equal(alertReads, 1);
  assert.deepEqual(writes.slice(2), [changes, changes, changes]);
  assert.deepEqual(errors, []);
}

async function main() {
  const fixture = JSON.parse(readFileSync(0, "utf8"));
  const browser = await chromium.launch({ channel: process.env.CHANNEL });
  try {
    const page = await browser.newPage({
      locale: "en-US",
      ignoreHTTPSErrors: true,
      viewport: { width: 390, height: 844 },
    });
    await exercise(page, fixture);
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  // Browser diagnostics can contain the password preview.
  console.error(
    error.name,
    error.stack.match(/management_runtime_ui\.cjs:\d+/)?.[0],
  );
  process.exitCode = 1;
});
