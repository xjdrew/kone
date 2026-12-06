import { test, expect } from "@playwright/test";
import { fixture } from "./fixture";
import { trafficFixture, flowFixture } from "../test/factories";

test("@compat script errors retain navigation and print diagnostic context without response values", async ({
  page,
}) => {
  const data = await fixture(page);
  data.document.config.outbounds[0]!.url = "http://alice:private-password@127.0.0.1:7078";
  const reports: string[] = [];
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    reports.push(message.text());
  });
  await page.route("**/api/v1/flows?**", (route) => {
    const response = trafficFixture();
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        ...response,
        totals: null,
        records: [{ ...flowFixture(), protocol: null }],
      }),
    });
  });
  await page.goto("/#/traffic?target=private.example");
  const output = page.locator("main [role=alert] pre");
  await expect(output).toContainText("[KONE Web] Script error: TypeError:");
  const text = (await output.textContent())!;
  const report = JSON.parse(text.split("Context:\n")[1]!);
  expect(text).toMatch(/\n\n[^]+\/assets\/index-.*\.js:\d+:\d+/);
  expect(report.runtime.version).toBe(data.state.version);
  expect(
    report.responses.some(
      (response: { path: string; shape: Record<string, string> }) =>
        response.path === "/flows" && response.shape["totals"] === "null",
    ),
  ).toBe(true);
  for (const secret of ["private-password", "fixture-csrf", "private.example"])
    expect(text).not.toContain(secret);
  await expect
    .poll(() => reports.some((report) => report.includes("Component stack:\n")))
    .toBe(true);
  await page.getByRole("link", { name: "Outbounds", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Outbounds", exact: true })).toBeVisible();
});

test("@compat Traffic recovers from startup unavailability and null empty collections", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.data_state = "starting";
  let available = false;
  let populated = false;
  await page.route("**/api/v1/flows?**", (route) => {
    if (!available)
      return route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: { code: "data_unavailable" } }),
      });
    const response = trafficFixture();
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify(populated ? response : { ...response, records: null, total: 0 }),
    });
  });
  await page.goto("/#/traffic");
  await expect.poll(() => data.requests.some((request) => request.path === "/state")).toBe(true);
  await expect(page.locator(".errorToast")).toBeVisible();
  available = true;
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText("No matching records. Adjust your filters.");
  populated = true;
  await expect(
    page.locator("main").getByRole("button", { name: "www.google.com:443", exact: true }).first(),
  ).toBeVisible();
  await expect(page.locator("main")).not.toContainText("[KONE Web] Script error:");
});

test("@compat default direct routing starts immediately; only real blockers require recovery", async ({
  page,
}) => {
  const data = await fixture(page);
  data.document.config.outbounds = [];
  data.document.config.rules = [{ id: "final", type: "FINAL", outbound: "direct" }];
  data.readiness = {
    ready: true,
    direct_only: true,
    checks: [],
    blockers: [],
    warnings: [],
  };
  await page.goto("/#/traffic");
  await page.getByRole("switch", { name: "Enable proxy" }).click();
  await expect(page.getByRole("switch", { name: "Pause proxy" })).toBeVisible();
  await expect(page.getByRole("dialog")).not.toBeVisible();
  expect(data.requests.filter(({ path }) => path === "/lifecycle/start")).toHaveLength(1);
  expect(data.requests.some(({ method, path }) => method === "PUT" && path === "/config")).toBe(
    false,
  );
  await page.getByRole("switch", { name: "Pause proxy" }).click();

  const permissions = {
    id: "privileges",
    code: "privileges",
    status: "error",
    severity: "error",
    message: "CAP_NET_ADMIN is required",
    page: "settings",
    action: "authorize",
  };
  const advisory = {
    id: "scope",
    code: "capture_scope",
    status: "warning",
    severity: "warning",
    message: "Selective capture",
    page: "inbounds",
    action: "edit_inbound",
  };
  data.readiness = {
    ...data.readiness,
    ready: false,
    checks: [permissions, advisory],
    blockers: [permissions],
    warnings: [advisory],
  };
  await page.getByRole("switch", { name: "Enable proxy" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Network permission is missing", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/The browser cannot grant OS permissions/)).toBeVisible();
  await expect(dialog.getByText("Unknown", { exact: true })).toHaveCount(0);
  const enable = dialog.getByRole("button", { name: "Enable proxy", exact: true });
  await expect(enable).toBeDisabled();
  await dialog.getByText("Recommendations · 1 · do not block startup").click();
  await expect(dialog.getByText("Does not block startup", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("link", { name: "Configure capture" })).toHaveAttribute(
    "href",
    /section=capture/,
  );
  await page.route("**/api/v1/readiness", (route) =>
    route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ error: { code: "request", details: "Host check failed" } }),
    }),
  );
  await dialog.getByRole("button", { name: "Check again" }).click();
  await expect(page.locator(".errorToast")).toBeVisible();
  await page.locator(".errorToast").getByText("View details").click();
  await expect(page.locator(".errorToast")).toContainText("Host check failed");
  await page.unroute("**/api/v1/readiness");

  // Rechecking cannot start; enabling must revalidate a changed environment.
  data.readiness = { ...data.readiness, ready: true, blockers: [], checks: [advisory] };
  await dialog.getByRole("button", { name: "Check again" }).click();
  await expect(enable).toBeEnabled();
  expect(data.requests.filter(({ path }) => path === "/lifecycle/start")).toHaveLength(1);
  data.readiness = {
    ...data.readiness,
    ready: false,
    blockers: [permissions],
    checks: [permissions],
  };
  await enable.click();
  await expect(enable).toBeDisabled();
  expect(data.requests.filter(({ path }) => path === "/lifecycle/start")).toHaveLength(1);
  data.readiness = {
    ...data.readiness,
    ready: true,
    blockers: [],
    checks: [{ ...permissions, severity: "info", status: "ready" }],
  };
  await dialog.getByRole("button", { name: "Check again" }).click();
  await dialog.getByText("Passed checks · 1").click();
  await expect(dialog.getByText("System authorization on enable", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/No restart is required/)).toBeVisible();
  await dialog.getByRole("button", { name: "Check again" }).click();
  await enable.click();
  await expect(dialog).not.toBeVisible();
  expect(data.requests.filter(({ path }) => path === "/lifecycle/start")).toHaveLength(2);
  expect(data.requests.some(({ method, path }) => method === "PUT" && path === "/config")).toBe(
    false,
  );
});

test("policy conversion is previewed and preserves exceptions; conflicts retain the draft", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/policy");
  await page.getByRole("button", { name: "Change base policy", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Proxy rules").selectOption("proxy-first");
  await dialog.getByLabel("Outbound", { exact: true }).selectOption("Local HTTP");
  await dialog.getByLabel("Allow the existing UDP direct exception").check();
  await dialog.getByRole("button", { name: "Preview changes" }).click();
  await expect(dialog.getByText("UDP has a direct exception")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Apply", exact: true })).toBeEnabled();
  data.conflict = true;
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("changed elsewhere");
  await expect(dialog.getByLabel("Outbound", { exact: true })).toHaveValue("Local HTTP");
  data.conflict = false;
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  expect(data.document.config.rules[0].pattern).toBe("google.com");
  expect(data.document.config.rules.at(-1)?.outbound).toBe("Local HTTP");
  expect(data.requests.some((request) => request.path.startsWith("/lifecycle/"))).toBe(false);
});
test("traffic evidence creates one precise TCP rule and scoped undo restores it", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/traffic");
  await page.getByRole("switch", { name: "Status", exact: true }).click();
  await page.getByRole("combobox", { name: "Outbound", exact: true }).selectOption("");
  const row = page.getByRole("row").filter({ hasText: "149.154.167.50:443" });
  await row.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("menuitem", { name: /Proxy through.*Local HTTP/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Domain / address / country")).toHaveValue("149.154.167.50/32");
  await expect(dialog.getByLabel("Protocol", { exact: true })).toHaveValue("tcp");
  await expect(dialog.getByLabel("Ports", { exact: true })).toHaveValue("443");
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  expect(data.document.config.rules[0]).toMatchObject({
    type: "IP-CIDR",
    pattern: "149.154.167.50/32",
    protocol: "tcp",
    ports: [443],
    outbound: "Local HTTP",
  });
  await page
    .locator("footer")
    .getByRole("button", { name: /^Status/ })
    .click();
  await page.getByRole("button", { name: "Undo this change" }).click();
  await page.keyboard.press("Escape");
  await expect.poll(() => data.document.config.rules.length).toBe(2);
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Overview", exact: true })).toHaveCount(0);
});
test("DNS context stays unscoped and Telegram comparison disables TLS", async ({ page }) => {
  const data = await fixture(page);
  await page.goto("/#/dns");
  await page
    .getByRole("row")
    .filter({ hasText: "www.google.com" })
    .getByRole("button", { name: "More actions" })
    .click();
  await page.getByRole("menuitem", { name: "Send directly" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Protocol", { exact: true })).toHaveValue("");
  await expect(dialog.getByLabel("Ports", { exact: true })).toBeEmpty();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await page.getByRole("button", { name: "Recent targets", exact: true }).click();
  await page.getByRole("option", { name: /149.154.167.50/ }).click();
  await expect(page.getByLabel("Verify target TLS")).toBeDisabled();
  await page.getByRole("button", { name: "Start comparison" }).click();
  await expect
    .poll(
      () =>
        data.requests.filter(
          (request) => request.path === "/diagnostics" && request.method === "POST",
        ).length,
    )
    .toBe(1);
  expect(
    data.requests.find((request) => request.path === "/diagnostics" && request.method === "POST")
      ?.body,
  ).toMatchObject({
    target: "149.154.167.50:443",
    protocol: "tcp",
    tls: false,
    outbounds: ["direct", "Local HTTP"],
  });
  await expect(page.getByText("Reachable", { exact: true })).toBeVisible();
});
test("remote session loss removes protected data and read-only actions are disabled", async ({
  page,
}) => {
  const data = await fixture(page, { readonly: true, remote: true });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Open your network workspace" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "KONE" })).toHaveCount(0);
  await page.getByLabel("Management password").fill("fixture-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connections" })).toBeVisible();
  await expect(page.getByRole("switch", { name: "Enable proxy" })).toBeDisabled();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("link", { name: "Interface", exact: true }).click();
  await page.getByLabel("Theme", { exact: true }).selectOption("light");
  expect(
    await page.evaluate(() => JSON.parse(sessionStorage.getItem("kone.status-history.v1")!).length),
  ).toBeGreaterThan(0);
  data.authenticated = false;
  await expect(page.getByRole("heading", { name: "Open your network workspace" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Connections" })).toHaveCount(0);
  expect(
    await page.evaluate(() => JSON.parse(sessionStorage.getItem("kone.status-history.v1")!)),
  ).toEqual([]);
  expect(
    data.requests.filter((request) => request.path === "/config" && request.method === "PUT"),
  ).toHaveLength(0);
});
test("@compat compact navigation, inline outbound editing and en/zh changes work by keyboard", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/policy?view=outbounds");
  await page.getByRole("button", { name: "Local HTTP", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name", { exact: true }).fill("Office");
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("button", { name: "Office", exact: true })).toBeVisible();
  expect(data.document.config.rules[0].outbound).toBe("Office");
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("link", { name: "Interface", exact: true }).click();
  await page.getByLabel("Language", { exact: true }).focus();
  await page.getByLabel("Language", { exact: true }).selectOption("zh");
  await expect(page.locator("html")).toHaveAttribute("lang", "zh");
  await expect(page.getByRole("heading", { name: "设置", exact: true })).toBeVisible();
  await page.getByLabel("语言", { exact: true }).selectOption("en");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Commands" })).toBeVisible();
  await page.getByRole("textbox", { name: "Commands" }).fill("Traffic");
  await page.getByRole("button", { name: "Traffic", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("live connection navigation and settings retain context; edits survive conflicts", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/traffic");
  await page.getByRole("switch", { name: "Status", exact: true }).click();
  const evidenceURL = page.url();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("button", { name: /Back to workspace/ }).click();
  await expect(page).toHaveURL(evidenceURL);
  await page.goBack();
  await page.getByRole("link", { name: "Capture", exact: true }).click();
  await page.getByLabel("TUN name", { exact: true }).fill("draft-tun");
  await page.getByRole("link", { name: "Resolvers", exact: true }).click();
  await page.getByRole("link", { name: "Capture", exact: true }).click();
  await expect(page.getByLabel("TUN name", { exact: true })).toHaveValue("draft-tun");
  data.conflict = true;
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("changed elsewhere");
  await expect(page.getByLabel("TUN name", { exact: true })).toHaveValue("draft-tun");
});

test("@compat 320 px, long translated labels and 200% zoom preserve primary actions", async ({
  page,
}) => {
  await fixture(page);
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto("/#/settings?section=interface");
  await page.getByLabel("Language", { exact: true }).focus();
  await page.getByLabel("Language", { exact: true }).selectOption("zh");
  await expect(page.getByLabel("语言", { exact: true })).toBeFocused();
  // Long-label stress uses the real component and reflow, without adding a
  // pseudo language to the shipped catalog.
  await page.getByRole("link", { name: "配置与数据", exact: true }).evaluate((element) => {
    element.textContent = "［配置与数据 · Configuration and datasets］";
  });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole("link", { name: "流量", exact: true }).click();
  await expect(page.getByRole("switch", { name: "启用代理" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole("button", { name: "诊断", exact: true }).click();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole("button", { name: "诊断", exact: true }).click();
  await page.setViewportSize({ width: 1280, height: 900 });
  // CSS zoom preserves the 640 CSS-pixel reflow budget at a 1280-pixel viewport.
  await page.evaluate(() => {
    document.documentElement.style.zoom = "2";
  });
  await expect(page.getByRole("switch", { name: "启用代理" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat remote access sets a password first and preserves listener drafts across failure", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.password_configured = false;
  // A non-secure HTTP origin has getRandomValues, but no randomUUID or Clipboard API.
  await page.addInitScript(() => {
    Object.defineProperty(crypto, "randomUUID", { value: undefined });
    Object.defineProperty(navigator, "clipboard", { value: undefined });
  });
  await page.goto("/#/settings?section=access");
  await expect(page.getByLabel("Listen on", { exact: true })).toHaveValue("192.168.40.2");
  await page.getByLabel("Listen on", { exact: true }).selectOption("0.0.0.0");
  await page.getByLabel("Use HTTPS", { exact: true }).uncheck();
  await expect(page.getByText("HTTPS certificate", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Set password and enable", exact: true }).first().click();
  expect(data.requests.some((item) => item.path === "/access/lan" && item.method === "POST")).toBe(
    false,
  );
  await page.getByLabel("New password", { exact: true }).fill("fixture-management-password");
  await page.getByLabel("Confirm password", { exact: true }).fill("fixture-management-password");
  data.accessFailure = true;
  await page.getByRole("button", { name: "Set password and enable", exact: true }).last().click();
  await expect(page.getByRole("alert")).toContainText("Could not bind");
  expect(
    data.requests
      .filter(
        ({ method, path }) => method === "POST" && ["/auth/password", "/access/lan"].includes(path),
      )
      .map(({ path }) => path),
  ).toEqual(["/auth/password", "/access/lan"]);
  await expect(page.getByLabel("Listen on", { exact: true })).toHaveValue("0.0.0.0");
  data.accessFailure = false;
  await page.getByRole("button", { name: "Enable listener", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "http://192.168.40.2:9443", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Copy http://192.168.40.2:9443", exact: true }).click();
  expect(
    data.requests.some(({ path }) => path === "/access/certificate" || path === "/pairing"),
  ).toBe(false);
  await page.getByLabel("Use HTTPS", { exact: true }).check();
  await page.getByRole("button", { name: "Apply changes", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "https://192.168.40.2:9443", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("HTTPS certificate", { exact: true })).toBeVisible();
  await page.getByText("How to trust the CA", { exact: true }).click();
  await expect(page.getByText(/macOS: import the CA/)).toBeVisible();
  await page.getByRole("button", { name: "Stop listener", exact: true }).click();
  await expect(page.getByRole("button", { name: "Enable listener", exact: true })).toBeVisible();
  await expect(page.getByText(/Pairing code|Create pairing/)).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat generic diagnostics keep per-outbound progress and expand one result at a time", async ({
  page,
}) => {
  const data = await fixture(page);
  const target = "10.23.4.5:8443";
  const rows = [
    {
      target,
      outbound: "direct",
      protocol: "tcp",
      status: "reachable",
      stage: "connect",
      duration_ms: 4,
      connect_latency_ms: 3,
    },
    {
      target,
      outbound: "Local HTTP",
      protocol: "tcp",
      status: "running",
      stage: "proxy_handshake",
      duration_ms: 0,
      connect_latency_ms: 0,
    },
  ];
  data.operations.push({
    id: "progress",
    kind: "diagnostics",
    status: "running",
    stage: "connect",
    started_at: "2026-11-07T09:30:00Z",
    target,
    outbounds: ["direct", "Local HTTP", "queued-outbound"],
    protocol: "tcp",
    result: { results: rows },
  });
  await page.goto("/#/outbounds");
  await expect(page.getByRole("navigation", { name: "KONE" }).getByRole("link")).toHaveCount(4);
  await expect(page.getByRole("heading", { name: "Outbounds", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Network diagnostics", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("combobox", { name: "Target · domain or IP, optional port" }),
  ).toBeVisible();
  await expect(
    page.getByLabel("Target · domain or IP, optional port", { exact: true }),
  ).toHaveValue("");
  const summaries = page.locator("summary").filter({ hasText: target });
  await expect(summaries).toHaveCount(3);
  await expect(summaries.nth(2)).toContainText("Pending");
  await expect(summaries.nth(1)).toHaveAttribute("aria-busy", "true");
  await expect(summaries.nth(0).locator("..")).not.toHaveAttribute("open");
  await summaries.nth(0).click();
  await expect(summaries.nth(0).locator("..")).toHaveAttribute("open", "");
  await expect(summaries.nth(1).locator("..")).not.toHaveAttribute("open");
  await page
    .getByLabel("Target · domain or IP, optional port", { exact: true })
    .fill("internal.example:9443");
  await expect(summaries).toHaveCount(3);
  rows[1] = {
    ...rows[1]!,
    status: "reachable",
    stage: "connect",
    duration_ms: 19,
    connect_latency_ms: 12,
  };
  data.operations[0]!.status = "canceled";
  await expect(summaries.nth(1)).toHaveAttribute("aria-busy", "false");
  await expect(summaries.nth(1)).toContainText("19 ms");
  await expect(summaries.nth(2)).toContainText("Not run");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat diagnostic history survives reload and DNS compares system and KONE resolution", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/outbounds");
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await page
    .getByRole("combobox", { name: "Target · domain or IP, optional port" })
    .fill("internal.example");
  await page.getByRole("button", { name: "Start comparison", exact: true }).click();
  await expect.poll(() => data.operations.length).toBe(1);
  expect(
    data.requests.find((entry) => entry.path === "/diagnostics" && entry.method === "POST")?.body,
  ).toMatchObject({ target: "internal.example:80", tls: false });
  // The server fixture records requests before the browser receives the reply.
  // Wait for the client to persist the accepted target before navigating away.
  await expect
    .poll(() => page.evaluate(() => localStorage.getItem("kone.diagnostic-history.v1")))
    .toContain("internal.example:80");
  await page.reload();
  await page.getByRole("button", { name: "Diagnostics", exact: true }).click();
  await page.getByRole("button", { name: "Recent targets", exact: true }).click();
  const trigger = page.getByRole("button", { name: "Recent targets", exact: true });
  await expect(trigger.locator("svg")).toBeVisible();
  expect(await trigger.evaluate((el) => getComputedStyle(el).appearance)).toBe("none");
  await page.getByRole("option", { name: /internal.example:80/ }).click();
  await expect(
    page.getByRole("combobox", { name: "Target · domain or IP, optional port" }),
  ).toHaveValue("internal.example:80");
  await page.getByRole("button", { name: "DNS query", exact: true }).click();
  await expect(page.getByLabel("Verify target TLS")).not.toBeVisible();
  const name = page.getByRole("combobox", { name: "Query name" });
  await expect(name).toHaveValue("example.com");
  await expect(page.getByLabel("Outbound", { exact: true })).not.toBeVisible();
  await name.fill("service.internal");
  await page.getByLabel("DNS query type", { exact: true }).selectOption("AAAA");
  await page.getByRole("button", { name: "Compare DNS", exact: true }).click();
  await expect.poll(() => data.operations.length).toBe(2);
  expect(data.requests.filter((entry) => entry.path === "/diagnostics/dns").at(-1)?.body).toEqual({
    name: "service.internal",
    type: "AAAA",
  });
  const summaries = page.locator("summary").filter({ hasText: "service.internal" });
  await expect(summaries).toHaveCount(2);
  await expect(summaries.nth(0)).toContainText("System DNS");
  await expect(summaries.nth(1)).toContainText("KONE DNS");
  await expect(summaries.nth(1)).toContainText("<1 ms");
  await summaries.nth(1).click();
  await expect(page.getByText("Saved settings · capture paused", { exact: true })).toBeVisible();
  await expect(page.getByText("example.com. 30 IN AAAA fd00::4", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Recent targets", exact: true }).click();
  await expect(page.getByRole("option", { name: /service.internal/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Connection", exact: true }).click();
  await expect(
    page.getByRole("combobox", { name: "Target · domain or IP, optional port" }),
  ).toHaveValue("internal.example:80");
  await page.getByRole("button", { name: "Recent targets", exact: true }).click();
  await expect(
    page.getByRole("listbox", { name: "Recent targets" }).getByRole("option"),
  ).toHaveCount(3);
  await page.getByRole("option", { name: /internal.example:80/ }).click();
  await page.getByRole("button", { name: "Start comparison", exact: true }).click();
  await expect.poll(() => data.operations.length).toBe(3);
  await page.getByRole("button", { name: "Recent targets", exact: true }).click();
  await expect(
    page.getByRole("listbox", { name: "Recent targets" }).getByRole("option"),
  ).toHaveCount(3);
});

test("@compat Resolvers separates Host and Gate from automatic upstream selection", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.state = "paused";
  data.state.capture_locked = false;
  await page.goto("/#/settings?section=resolvers");
  await expect(page.getByRole("button", { name: "Host · this PC", exact: true })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.getByLabel("Discovered upstream DNS")).toContainText("192.168.40.1:53");
  await expect(page.getByLabel("LAN listener address", { exact: true })).not.toBeVisible();
  await page.getByRole("button", { name: "Gate · LAN", exact: true }).click();
  await expect(page.getByLabel("LAN listener address", { exact: true })).toHaveValue(
    "192.168.40.2",
  );
  await expect(page.getByLabel("Port", { exact: true })).toHaveValue("53");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => data.document.config.dns.mode).toBe("gate");
  expect(data.document.config.dns.mode).toBe("gate");
  expect(data.document.config.dns.servers ?? []).toEqual([]);
  data.dnsFallback = true;
  await page.getByRole("button", { name: "Refresh discovery", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("No usable system DNS was discovered");
  await expect(page.getByLabel("Discovered upstream DNS")).toContainText("8.8.8.8:53");
  await page.getByRole("button", { name: "Custom servers", exact: true }).click();
  const servers = page.getByRole("textbox", { name: "Upstream DNS servers", exact: true });
  await expect(servers).toContainText("8.8.8.8:53");
  await servers.fill("192.168.40.53");
  await page.getByRole("button", { name: "Host · this PC", exact: true }).click();
  await expect(page.getByLabel("LAN listener address", { exact: true })).not.toBeVisible();
  await expect(servers).toHaveValue("192.168.40.53");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => data.document.config.dns.mode).toBe("host");
  expect(data.document.config.dns.mode).toBe("host");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat health combines ports and saves an outbound choice without a probe suggestion", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.data_state = "running";
  data.state.state = "running";
  data.document.capture_locked = true;
  data.document.config.policy = undefined;
  data.document.config.rules[0]!.outbound = "direct";
  const actions: string[] = [];
  const entry = {
    id: 1,
    generation: 2,
    domain: "www.google.com",
    scope: "",
    status: "attention",
    reason: "web_unreachable",
    expires: new Date(Date.now() + 240000).toISOString(),
    first: new Date().toISOString(),
    last: new Date().toISOString(),
    count: 2,
    suggestions: {},
    temporary: {} as Record<string, string>,
    results: [
      {
        protocol: "tcp",
        port: 80,
        source: "probe",
        outbound: "direct",
        status: "failed",
        stage: "connect",
        duration_ms: 3000,
        time: new Date().toISOString(),
      },
      {
        protocol: "tcp",
        port: 443,
        source: "probe",
        outbound: "direct",
        status: "failed",
        stage: "connect",
        duration_ms: 3000,
        time: new Date().toISOString(),
      },
    ],
  };
  await page.route("**/api/v1/connection-health*", async (route) => {
    const body = route.request().postDataJSON();
    if (body) {
      actions.push(body.action);
      if (body.action === "pin") {
        expect(body.temporary).toEqual({ "443": "Local HTTP" });
        entry.status = "history";
        return route.fulfill({
          contentType: "application/json",
          body: JSON.stringify({ ...data.document, applied: true }),
        });
      }
      if (body.action === "rule_applied") entry.status = "history";
    }
    const status = new URL(route.request().url()).searchParams.get("status");
    const entries = !status || status === "all" || status === entry.status ? [entry] : [];
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({
        status: "running",
        auto_enabled: false,
        entries,
        total: entries.length,
        evicted: 1,
        truncated: true,
        dropped: 0,
      }),
    });
  });
  await page.goto("/#/traffic");
  const health = page.getByRole("region", { name: "Connection health" });
  await expect(health.getByRole("button", { name: "www.google.com", exact: true })).toBeVisible();
  await expect(health.getByText(/eviction does not mean recovery/)).toBeVisible();
  await expect(health.getByRole("columnheader", { name: "Port status", exact: true })).toHaveCount(
    1,
  );
  await expect(page.getByText("Recent failed connection evidence", { exact: true })).toHaveCount(0);
  await expect(health.getByRole("button", { name: "Retest", exact: true })).toHaveCount(0);
  await health.getByRole("button", { name: "www.google.com", exact: true }).click();
  await expect(health.getByRole("button", { name: "Retest", exact: true })).toBeVisible();
  await health.getByRole("button", { name: "www.google.com", exact: true }).click();
  await health
    .getByRole("button", { name: "Change outbound for www.google.com", exact: true })
    .click();
  const editor = page.getByRole("menu", { name: "Choose outbound", exact: true });
  await expect(editor).toContainText("Match type");
  await expect(editor).toContainText("DOMAIN-SUFFIX");
  await expect(editor).toContainText("Match value");
  await expect(editor).toContainText("google.com");
  await expect(editor.getByRole("textbox")).toHaveCount(0);
  await expect(editor.getByRole("combobox")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(editor).toHaveCount(0);
  await expect(
    health.getByRole("button", { name: "Change outbound for www.google.com", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Enter");
  const viewport = page.viewportSize()!;
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 320, height: 760 });
  await health
    .getByRole("button", { name: "Change outbound for www.google.com", exact: true })
    .click();
  await expect
    .poll(async () => {
      const box = await editor.boundingBox();
      return (
        !!box && box.x >= 0 && box.x + box.width <= 320 && box.y >= 0 && box.y + box.height <= 760
      );
    })
    .toBe(true);
  await page.keyboard.press("Escape");
  await page.setViewportSize(viewport);
  await health
    .getByRole("button", { name: "Change outbound for www.google.com", exact: true })
    .click();
  data.conflict = true;
  await editor.getByRole("menuitem", { name: "Local HTTP", exact: true }).click();
  await expect(editor.getByRole("alert")).toContainText("Another editor saved a revision");
  await expect(editor).toBeVisible();
  expect(actions).toEqual([]);
  data.conflict = false;
  await editor.getByRole("menuitem", { name: "Local HTTP", exact: true }).click();
  await expect.poll(() => actions).toEqual(["rule_applied"]);
  expect(data.document.config.rules[0]).toMatchObject({
    type: "DOMAIN-SUFFIX",
    pattern: "google.com",
    outbound: "Local HTTP",
  });
  expect(
    data.document.config.rules.filter(
      (rule) => rule.type === "DOMAIN-SUFFIX" && rule.pattern === "google.com",
    ),
  ).toHaveLength(1);
  expect(data.document.config.rules[0]!.id).toBe("rule-google");
  await expect(health.getByRole("button", { name: "www.google.com", exact: true })).toHaveCount(0);
  const liveAuto = health.getByRole("checkbox", {
    name: "Automatically select outbounds",
    exact: true,
  });
  await liveAuto.check();
  await expect.poll(() => data.document.config.policy?.smart?.["auto-enabled"]).toBe(true);
  expect(data.document.config).not.toHaveProperty("policy.mode");
  expect(data.state.data_state).toBe("running");
  await liveAuto.uncheck();
  await expect.poll(() => data.document.config.policy?.smart?.["auto-enabled"]).toBe(false);

  await health.getByRole("button", { name: "History", exact: true }).click();
  await expect(health.getByRole("button", { name: "www.google.com", exact: true })).toBeVisible();
  entry.status = "adjusted";
  entry.temporary = { "443": "Local HTTP" };
  await health.getByRole("button", { name: "Automatically adjusted", exact: true }).click();
  await expect(health.getByText("TCP/443 → Local HTTP")).toBeVisible();
  await health.getByRole("button", { name: "www.google.com", exact: true }).click();
  await health.getByRole("button", { name: "Pin as manual rule" }).click();
  await expect.poll(() => actions).toEqual(["rule_applied", "pin"]);
  entry.status = "attention";
  data.document.config.policy = { mode: "custom" };
  data.state.data_state = "paused";
  data.state.state = "paused";
  await page.reload();
  const auto = health.getByRole("checkbox", {
    name: "Automatically select outbounds",
    exact: true,
  });
  await expect(auto).toBeEnabled();
  await auto.check();
  await expect.poll(() => data.document.config.policy?.smart?.["auto-enabled"]).toBe(true);

  await health
    .getByRole("button", { name: "Change outbound for www.google.com", exact: true })
    .click();
  await editor.getByRole("menuitem", { name: "direct", exact: true }).click();
  await expect.poll(() => data.document.config.rules[0]!.outbound).toBe("direct");
  await expect(editor).toHaveCount(0);
  await expect(health.getByRole("button", { name: "www.google.com", exact: true })).toBeVisible();
  expect(actions).toEqual(["rule_applied", "pin"]);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat comfortable density and docked tools retain error history and resize", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/settings?section=interface");
  const bodySize = () => page.evaluate(() => getComputedStyle(document.documentElement).fontSize);
  const before = await bodySize();
  await page.getByLabel("Density", { exact: true }).selectOption("comfortable");
  await expect.poll(bodySize).not.toBe(before);
  await page.reload();
  await expect.poll(bodySize).toBe("15px");
  const main = page.locator("main");
  const top = (await main.boundingBox())!.y;
  data.offline = true;
  await expect(page.locator(".errorToast")).toBeVisible({ timeout: 15000 });
  await expect(page.locator('main [role="alert"]')).toHaveCount(0);
  expect((await main.boundingBox())!.y).toBe(top);
  await expect(page.locator(".errorToast")).toHaveCount(0, { timeout: 12000 });
  const bounds = await main.boundingBox();
  await page.getByRole("button", { name: "Status 1", exact: true }).click();
  const panel = page.getByRole("region", { name: "Tools", exact: true });
  await expect(panel.getByRole("tabpanel", { name: /Status/ })).toContainText(
    "Cannot reach this KONE host",
  );
  const dockedBounds = await main.boundingBox();
  expect(dockedBounds!.height).toBeLessThan(bounds!.height);
  expect(dockedBounds!.y).toBe(bounds!.y);
  await panel.getByRole("tab", { name: "Diagnostics", exact: true }).click();
  await expect(panel.getByRole("tabpanel", { name: "Diagnostics", exact: true })).toBeVisible();
  await panel.getByRole("tab", { name: "Diagnostics", exact: true }).press("ArrowRight");
  await expect(panel.getByRole("tab", { name: "Logs", exact: true })).toBeFocused();
  await expect(page.locator("#tool-panel")).toHaveCount(1);
  expect(await main.boundingBox()).toEqual(dockedBounds);
  const splitter = panel.getByRole("separator", { name: "Resize tool panel" });
  const height = Number(await splitter.getAttribute("aria-valuenow"));
  await splitter.focus();
  await page.keyboard.press("ArrowUp");
  await expect(splitter).toHaveAttribute("aria-valuenow", String(height + 20));
  expect((await main.boundingBox())!.height).toBe(dockedBounds!.height - 20);
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Status 1", exact: true })).toBeFocused();
  expect(await main.boundingBox()).toEqual(bounds);
});

test("@compat recovery explains eligibility and follows the task through reinspection", async ({
  page,
}) => {
  const data = await fixture(page);
  // Password-authenticated loopback administrators also have recovery access.
  data.state.local_access = false;

  let report = {
    required: false,
    can_clear: false,
    can_recover: false,
    capture_active: false,
    blocker: "clear",
    ownership: "none",
    inspection_error: "",
    items: [] as { kind: string; status: string; identity: string; message: string }[],
  };
  await page.route("**/api/v1/recovery", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify(report) }),
  );
  await page.goto("/#/settings?section=recovery");
  const recovery = page.getByRole("region", { name: "Recovery", exact: true });
  await expect(recovery.getByText("No recovery needed", { exact: true })).toBeVisible();
  await expect(
    recovery.getByRole("button", { name: "Recover owned resources", exact: true }),
  ).toBeDisabled();
  report = {
    ...report,
    required: true,
    can_clear: true,
    can_recover: true,
    blocker: "ready",
    ownership: "not_configured",
    items: [
      {
        kind: "capture",
        status: "not_configured",
        identity: "interrupted-run",
        message: "Startup did not apply network changes",
      },
    ],
  };
  await recovery.getByRole("button", { name: "Check again", exact: true }).click();
  await expect(recovery.getByText("Owned resources can be recovered")).toBeVisible();
  const operation = {
    id: "recovery-task",
    kind: "recover",
    status: "running",
    stage: "recover",
    started_at: new Date().toISOString(),
  };
  await page.route("**/api/v1/lifecycle/recover", (route) => {
    expect(route.request().postDataJSON()).toEqual({ confirm: true });
    data.operations.push(operation);
    return route.fulfill({
      status: 202,
      contentType: "application/json",
      body: JSON.stringify(operation),
    });
  });
  await recovery.getByRole("button", { name: "Recover owned resources", exact: true }).click();
  const confirmation = page.getByRole("dialog");
  await expect(confirmation.getByText("interrupted-run", { exact: true })).toBeVisible();
  await confirmation.getByRole("button", { name: "Restore these resources", exact: true }).click();
  await expect(recovery.getByRole("button", { name: "Recovering…", exact: true })).toBeDisabled();
  report = { ...report, required: false, can_recover: false, blocker: "clear", items: [] };
  operation.status = "succeeded";
  await expect(recovery.getByText("Recovery finished.", { exact: false })).toBeVisible();
  await expect(recovery.getByText("No recovery needed", { exact: true })).toBeVisible();
  report = { ...report, required: true, blocker: "active", capture_active: true };
  await recovery.getByRole("button", { name: "Check again", exact: true }).click();
  await expect(recovery.getByText("Proxy is running", { exact: true })).toBeVisible();
  await expect(
    recovery.getByRole("button", { name: "Recover owned resources", exact: true }),
  ).toBeDisabled();
  report = {
    ...report,
    blocker: "inspection_failed",
    capture_active: false,
    inspection_error: "controlled unreadable ownership journal",
  };
  await recovery.getByRole("button", { name: "Check again", exact: true }).click();
  await expect(recovery.getByText("Recovery inspection failed", { exact: true })).toBeVisible();
  await expect(
    recovery.getByRole("button", { name: "Recover owned resources", exact: true }),
  ).toBeDisabled();
  await page.setViewportSize({ width: 320, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("@compat DNS shows latest results by domain and expands retained history", async ({
  page,
}) => {
  await fixture(page);
  const now = Date.now();
  const query = (id: string, name: string, seconds: number, changes = {}) => ({
    id,
    name,
    type: "A",
    time: new Date(now - seconds * 1000).toISOString(),
    origin: "business",
    source: "application",
    scope: "dns",
    transport: "udp",
    upstream: "192.168.1.1:53",
    status: "NOERROR",
    duration_ms: 2.3,
    cache: "hit",
    version: 7,
    ...changes,
  });
  let queries = [
    query("dns-1", "z.example", 3600, { status: "NXDOMAIN", cache: "miss" }),
    query("dns-2", "a.example", 120, { type: "AAAA", real_addresses: ["2001:db8::1"] }),
    query("dns-3", "a.example", 2, {
      answers: ["a.example. 30 IN CNAME edge.example.", "edge.example. 30 IN A 10.192.0.4"],
      virtual_addresses: ["10.192.0.4"],
      real_addresses: ["192.0.2.10"],
      cache: "fake-ip",
    }),
    query("dns-4", "empty.example", 90, { type: "AAAA", cache: "ipv6-policy" }),
    query("dns-100", "a.example", 0, {
      origin: "internal",
      cache: "hit",
      upstream: "cache",
      answers: ["a.example. 30 IN A 142.251.8.84"],
    }),
    query("dns-101", "internal-only.example", 0, { origin: "internal" }),
    query("dns-102", "diagnostic-only.example", 0, { origin: "diagnostic" }),
    query("dns-103", "a.example", 0, {
      origin: "diagnostic",
      answers: ["a.example. 30 IN A 198.51.100.44"],
    }),
    query("dns-104", "unknown-origin.example", 0, { origin: "" }),
  ];
  await page.route("**/api/v1/dns", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ status: { capacity: 512 }, queries }),
    }),
  );
  await page.goto("/#/dns");
  const table = page.getByRole("table").first();
  const rows = table.locator(":scope > tbody > tr");
  await expect(rows).toHaveCount(3);
  await expect(table.locator(":scope > thead th")).toHaveText([
    "Query",
    "Last query",
    "Type",
    "Answers",
    "Resolver / cache",
    "Latency",
    "Actions",
  ]);
  await expect(rows.nth(0)).toContainText("CNAME edge.example.");
  await expect(rows.nth(0)).toContainText("Fake-IP 10.192.0.4");
  await expect(rows.nth(0)).toContainText("192.0.2.10");
  await expect(rows.nth(0)).toContainText("Fake-IP mapping");
  await expect(rows.nth(0).getByRole("cell").nth(1)).toHaveText(/\d+s/);
  await expect(rows.nth(1)).toContainText("No answers");
  await expect(rows.nth(1).getByRole("cell").nth(1)).toHaveText("1m");
  await expect(rows.nth(2)).toContainText("NXDOMAIN");
  await expect(rows.nth(2).getByRole("cell").nth(1)).toHaveText("1h");
  await expect(table).not.toContainText("Unknown");
  await expect(table).not.toContainText("142.251.8.84");
  await expect(table).not.toContainText("internal-only.example");
  await expect(table).not.toContainText("diagnostic-only.example");
  await expect(table).not.toContainText("unknown-origin.example");
  const domain = page.getByRole("button", { name: "a.example 2", exact: true });
  await domain.click();
  await expect(domain).toHaveAttribute("aria-expanded", "true");
  const history = page.getByRole("table", { name: "Query history for a.example", exact: true });
  await expect(history.locator("tbody > tr")).toHaveCount(2);
  await expect(history).not.toContainText("142.251.8.84");
  await expect(history).not.toContainText("198.51.100.44");
  await expect(history.locator("tbody > tr").nth(1)).toContainText("2001:db8::1");
  await history.getByRole("button", { name: "Technical details", exact: true }).nth(0).click();
  await expect(page.locator(".inspector")).toContainText("NOERROR");
  await page.locator(".inspector").getByRole("button", { name: "Close", exact: true }).click();
  queries = [
    ...queries,
    query("dns-5", "a.example", 0, { answers: ["a.example. 30 IN A 192.0.2.99"] }),
  ].reverse();
  await expect(rows.nth(0)).toContainText("192.0.2.99");
  await expect(history.locator("tbody > tr")).toHaveCount(3);
  await expect(page.getByRole("button", { name: "a.example 3", exact: true })).toHaveAttribute(
    "aria-expanded",
    "true",
  );
  await page.getByRole("button", { name: "a.example 3", exact: true }).click();
  await expect(rows).toHaveCount(3);
  await page.getByRole("combobox", { name: "Type", exact: true }).selectOption("AAAA");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("2001:db8::1");
  await expect(rows.nth(0).getByRole("cell").nth(2)).toHaveText("AAAA");
  queries = Array.from({ length: 51 }, (_, index) =>
    query(`dns-${10 + index}`, "a.example", 51 - index, { real_addresses: ["192.0.2.1"] }),
  );
  await page.getByRole("combobox", { name: "Type", exact: true }).selectOption("");
  await page.getByRole("button", { name: "a.example 51", exact: true }).click();
  await expect(history.locator("tbody > tr")).toHaveCount(50);
  const expanded = table.locator(":scope > tbody > tr").nth(1);
  await expanded.getByRole("button", { name: "Next", exact: true }).click();
  await expect(history.locator("tbody > tr")).toHaveCount(1);
  await expanded.getByRole("button", { name: "Previous", exact: true }).click();
  await expect(history.locator("tbody > tr")).toHaveCount(50);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
});

test("@compat IPv6 subnet settings accept network CIDRs and show the TUN gateway", async ({
  page,
}) => {
  const data = await fixture(page);
  data.document.config.core["ipv6-network"] = "fd00:10:192::1/64";
  await page.goto("/#/settings?section=capture");
  const subnet = page.getByRole("textbox", { name: "IPv6 Fake-IP subnet", exact: true });
  await expect(subnet).toHaveValue("fd00:10:192::/64");
  await expect(page.getByText("TUN gateway: fd00:10:192::1/64", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  await subnet.fill("FD00::/8");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(subnet).toHaveValue("fd00:10:192::/64");

  for (const [input, gateway] of [
    ["FD00::/8", "fd00::1/8"],
    ["fd00:10:192::/64", "fd00:10:192::1/64"],
  ]) {
    await subnet.fill(input!);
    await expect(page.getByText(`TUN gateway: ${gateway}`, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect.poll(() => data.document.config.core["ipv6-network"]).toBe(gateway);
    await page.reload();
    await expect(subnet).toHaveValue(input!.toLowerCase());
  }
  await subnet.fill("");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => data.document.config.core["ipv6-network"]).toBe("");
});

test("@compat shift ranges follow visible rules and change outbounds in one save", async ({
  page,
}) => {
  const data = await fixture(page);
  const cfg = data.document.config;
  cfg.outbounds.push(...["West", "East"].map((name) => ({ ...cfg.outbounds[0]!, name, id: name })));
  cfg.rules.splice(
    1,
    0,
    ...["a.example", "b.example"].map((pattern) => ({ ...cfg.rules[0]!, pattern, id: pattern })),
  );
  await page.goto("/#/outbounds");
  await page.getByRole("checkbox", { name: "Select Local HTTP", exact: true }).click();
  await page
    .getByRole("checkbox", { name: "Select East", exact: true })
    .click({ modifiers: ["Shift"] });
  await expect(page.getByText("3 selected", { exact: true })).toBeVisible();
  await page.locator(".toolbar").getByRole("button", { name: "Disable", exact: true }).click();
  await expect
    .poll(() => data.document.config.outbounds.every((o) => o.enabled === false))
    .toBe(true);
  expect(data.document.version).toBe(8);
  await expect(page.getByText("3 selected", { exact: true })).toHaveCount(0);
  await page.getByRole("checkbox", { name: "Select all visible rows" }).check();
  await page.locator(".toolbar").getByRole("button", { name: "Enable", exact: true }).click();
  await expect.poll(() => data.document.config.outbounds.every((o) => o.enabled)).toBe(true);
  await page.getByRole("link", { name: "Proxy rules", exact: true }).click();
  await page.getByRole("checkbox", { name: "Edit google.com", exact: true }).click();
  await page
    .getByRole("checkbox", { name: "Edit b.example", exact: true })
    .click({ modifiers: ["Shift"] });
  await expect(page.getByText("3 selected", { exact: true })).toBeVisible();
  await page.getByRole("searchbox").fill("a.example");
  await expect(page.getByText("3 selected", { exact: true })).toHaveCount(0);
  await page.getByRole("searchbox").fill("");
  await expect(
    page.getByRole("checkbox", { name: "Edit google.com", exact: true }),
  ).not.toBeChecked();
});

test("@compat Status retains named saves on reload, restores panel height and reports undo conflicts", async ({
  page,
}) => {
  const data = await fixture(page);
  await page.goto("/#/policy");
  await page.getByRole("button", { name: "Add rule", exact: true }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Domain / address / country", { exact: true }).fill("status.example");
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  await expect(page.locator(".toast")).toHaveCount(0);
  await expect(page.locator("footer")).toContainText("Save proxy rules: status.example");
  await page.locator("footer").getByRole("button", { name: "Status", exact: true }).click();
  const panel = page.getByRole("region", { name: "Tools", exact: true });
  await expect(panel).toContainText("Saved. Enable the proxy when ready.");
  await expect(panel.getByText("status.example", { exact: true })).toBeVisible();
  await expect(panel.getByText("Technical details", { exact: true })).toHaveCount(0);
  data.document.version++;
  data.state.saved_version = data.document.version;
  await panel.getByRole("button", { name: "Undo this change" }).click();
  await expect(panel).toContainText("Undo configuration change");
  await expect(panel).toContainText(
    "Settings changed elsewhere. Your draft is retained; reload and compare before saving.",
  );
  expect(data.document.config.rules.some((rule) => rule.pattern === "status.example")).toBe(true);
  const splitter = panel.getByRole("separator");
  const initialHeight = Number(await splitter.getAttribute("aria-valuenow"));
  const box = (await splitter.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2 - 30, { steps: 3 });
  await page.mouse.up();
  await expect(splitter).toHaveAttribute("aria-valuenow", String(initialHeight + 30));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Proxy rules", exact: true })).toBeVisible();
  await page
    .locator("footer")
    .getByRole("button", { name: /^Status/ })
    .click();
  await expect(panel).toContainText("Save proxy rules");
  await expect(panel.getByRole("button", { name: "Undo this change" })).toHaveCount(0);
  await expect(panel.getByRole("separator")).toHaveAttribute(
    "aria-valuenow",
    String(initialHeight + 30),
  );
  await panel.getByRole("button", { name: "Clear history", exact: true }).click();
  await expect(panel).toContainText("No activity yet");
  expect(
    await page.evaluate(() => JSON.parse(sessionStorage.getItem("kone.status-history.v1")!)),
  ).toEqual([]);
});

test("@compat Status tracks multiple tasks while closed and resumes task tracking after refresh", async ({
  page,
}) => {
  const data = await fixture(page);
  let serial = 0;
  await page.route("**/api/v1/lifecycle/preflight", (route) => {
    const operation = {
      id: `preflight-${++serial}`,
      kind: "preflight",
      status: "running",
      stage: "configuration",
      started_at: new Date().toISOString(),
    };
    data.operations.push(operation);
    return route.fulfill({
      status: 202,
      contentType: "application/json",
      body: JSON.stringify(operation),
    });
  });
  await page.goto("/#/settings?section=capture");
  const review = page.getByRole("button", { name: "Review readiness", exact: true });
  await review.click();
  await expect.poll(() => data.operations.length).toBe(1);
  await review.click();
  await expect.poll(() => data.operations.length).toBe(2);
  await expect(page.locator("#tool-panel")).toHaveCount(0);
  data.operations[0]!.status = "succeeded";
  await expect
    .poll(async () =>
      page.evaluate(
        () =>
          JSON.parse(sessionStorage.getItem("kone.status-history.v1")!).find(
            (entry: { operationId?: string }) => entry.operationId === "preflight-1",
          )?.status,
      ),
    )
    .toBe("succeeded");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  data.operations[1]!.status = "failed";
  data.operations[1]!.error = "Fixture preflight failed";
  await expect
    .poll(async () =>
      page.evaluate(
        () =>
          JSON.parse(sessionStorage.getItem("kone.status-history.v1")!).find(
            (entry: { operationId?: string }) => entry.operationId === "preflight-2",
          )?.status,
      ),
    )
    .toBe("failed");
  await expect(page.locator("#tool-panel")).toHaveCount(0);
  await page
    .locator("footer")
    .getByRole("button", { name: /^Status/ })
    .click();
  const panel = page.getByRole("region", { name: "Tools", exact: true });
  await expect(panel.getByText("Check proxy readiness", { exact: true })).toHaveCount(2);
  await panel.getByText("View details", { exact: true }).first().click();
  await expect(panel).toContainText("Fixture preflight failed");
});

test("@compat unified Traffic retains connection evidence and reveals runtime totals on demand", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.state = data.state.data_state = "running";
  const traffic = trafficFixture();
  data.state.totals = {
    ...traffic.totals,
    active: 7,
    proxy_active: 2,
    proxy_upload_rate: 2048,
    proxy_download_rate: 4096,
  };
  traffic.proxy_active = 2;
  traffic.outbounds = [
    { name: "direct", upload: 1024, download: 2048 },
    { name: "Local HTTP", upload: 20480, download: 1048576 },
  ];
  traffic.totals.upload = 21504;
  traffic.totals.download = 1050624;
  traffic.totals.started = 12;
  traffic.records = [
    flowFixture({
      target: "active.example:443",
      domain: "active.example",
      process_name: "Browser",
      upload: 1,
      download: 2,
    }),
    flowFixture({
      id: "connecting",
      target: "connecting.example:443",
      status: "connecting",
      effective_outbound: "",
      attempted_outbound: "Local HTTP",
    }),
    flowFixture({ id: "direct", target: "direct.example:443", effective_outbound: "direct" }),
    flowFixture({
      id: "closed",
      target: "closed.example:443",
      status: "closed",
      ended_at: new Date().toISOString(),
    }),
    flowFixture({
      id: "failed",
      target: "failed.example:443",
      status: "failed",
      effective_outbound: "direct",
    }),
  ];
  let liveRequests = 0;
  await page.route("**/api/v1/flows?**", (route) => {
    const query = new URL(route.request().url()).searchParams;
    let records = traffic.records;
    if (query.get("status") === "active-proxy") {
      liveRequests++;
      records = records.filter(
        (f) => f.status === "active" && !["direct", "reject"].includes(f.effective_outbound),
      );
    }
    if (query.get("status") === "active") records = records.filter((f) => f.status === "active");
    if (query.get("status") === "ended")
      records = records.filter((f) => !["active", "connecting"].includes(f.status));
    if (query.get("proxy_only") === "true")
      records = records.filter((f) => !["direct", "reject"].includes(f.effective_outbound));
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ ...traffic, records, total: records.length }),
    });
  });
  await page.goto("/#/traffic");
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
  await expect(page.locator(".viewTabs")).toHaveCount(0);
  await expect(page.locator(".workspaceNav a")).toHaveText([
    "Traffic",
    "Proxy rules",
    "Outbounds",
    "DNS",
  ]);
  const statusFilter = page.getByRole("switch", { name: "Status", exact: true });
  await expect(statusFilter).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "Group by target", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Show ended", exact: true })).toHaveCount(0);
  await expect(page.locator(".filterDetails")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Protocol", exact: true })).toHaveCount(0);
  const connection = page.getByRole("button", { name: "active.example:443", exact: true });
  await expect(connection).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Matched rule", exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText("Browser");
  await expect(page.getByRole("button", { name: "direct.example:443", exact: true })).toHaveCount(
    0,
  );
  await connection.click();
  await expect(page.locator(".inspector")).toContainText("active.example");
  const live = page.getByRole("switch", { name: "Live refresh", exact: true });
  await expect(live).toBeChecked();
  const trigger = page.getByRole("button", { name: "Runtime status", exact: true });
  await expect(trigger).toContainText("↑ 2 KB/s");
  await expect(trigger).toContainText("↓ 4 KB/s");
  await expect(page.locator(".topbar")).not.toContainText("Active 7");
  const target = page.getByRole("searchbox", { name: "Target", exact: true });
  await target.focus();
  await trigger.hover();
  const panel = page.getByRole("dialog", { name: "Runtime status", exact: true });
  await expect(panel).toBeVisible();
  await expect(target).toBeFocused();
  await panel.hover();
  await expect(panel).toContainText("Connections since enabled");
  await expect(panel).toContainText("12");
  await expect(panel).toContainText("20 KB");
  await expect(panel).toContainText("1 MB");
  await expect(panel).toContainText("Fake-IP domains");
  await expect(panel.locator("dl > div").filter({ hasText: "Fake-IP domains" })).toContainText("3");
  await expect(panel).toContainText("Retired pool");
  await trigger.click();
  await page.mouse.move(0, 0);
  await expect(panel).toBeVisible();
  await panel.getByRole("button", { name: "Close", exact: true }).click();
  await expect(panel).toHaveCount(0);
  await expect(trigger).toBeFocused();
  await live.click();
  await expect(live).not.toBeChecked();
  const before = liveRequests;
  const states = data.requests.filter((r) => r.path === "/state").length;
  await page.waitForTimeout(3300);
  expect(liveRequests).toBe(before);
  expect(data.requests.filter((r) => r.path === "/state").length).toBeGreaterThan(states);
  await live.click();
  await expect.poll(() => liveRequests).toBeGreaterThan(before);
  await page.getByRole("switch", { name: "Status", exact: true }).click();
  await expect(page.getByRole("button", { name: "closed.example:443", exact: true })).toBeVisible();
  await expect(connection).toBeVisible();
  await page.getByRole("combobox", { name: "Outbound", exact: true }).selectOption("");
  await expect(page.getByRole("button", { name: "failed.example:443", exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "connecting.example:443", exact: true }),
  ).toBeVisible();
  await expect(statusFilter).not.toBeChecked();
  await statusFilter.click();
  await expect(statusFilter).toBeChecked();
  await expect(connection).toBeVisible();
  await expect(page.getByRole("button", { name: "closed.example:443", exact: true })).toHaveCount(
    0,
  );
  await expect(
    page.getByRole("button", { name: "connecting.example:443", exact: true }),
  ).toHaveCount(0);
  const grouping = page.getByRole("checkbox", { name: "Group by target", exact: true });
  await grouping.check();
  await expect(page.getByRole("button", { name: /active.example/ }).first()).toBeVisible();
  await grouping.uncheck();
  await page.setViewportSize({ width: 320, height: 760 });
  await trigger.click();
  await expect(panel).toBeVisible();
  const box = await panel.boundingBox();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await page.locator(".workspaceNav").getByRole("link", { name: "DNS", exact: true }).click();
  await expect(page).toHaveURL(/#\/dns/);
  await expect(
    page.locator(".workspaceNav").getByRole("link", { name: "DNS", exact: true }),
  ).toHaveAttribute("aria-current", "page");
});

test("@compat unapplied configuration appears only as a conditional top-bar action", async ({
  page,
}) => {
  const data = await fixture(page);
  data.state.state = data.state.data_state = "running";
  data.state.running_version = data.state.saved_version;
  await page.goto("/#/outbounds");
  const apply = page
    .locator(".topbar")
    .getByRole("button", { name: "Apply saved configuration", exact: true });
  await expect(apply).toHaveCount(0);
  data.state.saved_version++;
  await expect(apply).toBeVisible();
  await expect(page.locator(".runtimeStrip")).toHaveCount(0);
  await expect(page.locator(".viewHeader p")).toHaveCount(0);
  data.state.running_version = data.state.saved_version;
  await expect(apply).toHaveCount(0);
});

test("@compat DNS Live switch pauses and resumes polling", async ({ page }) => {
  const data = await fixture(page);
  const requests = () => data.requests.filter((r) => r.path === "/dns").length;
  await page.goto("/#/dns");
  const live = page.getByRole("switch", { name: "Live refresh", exact: true });
  await expect(live).toBeChecked();
  await expect.poll(requests).toBeGreaterThan(1);
  await live.click();
  await expect(live).not.toBeChecked();
  const before = requests();
  await page.waitForTimeout(2000); // Longer than the DNS refresh period.
  expect(requests()).toBe(before);
  await live.focus();
  await page.keyboard.press("Space");
  await expect(live).toBeChecked();
  await expect.poll(requests).toBeGreaterThan(before);
  await expect(page.getByRole("button", { name: "Freeze view", exact: true })).toHaveCount(0);
});
