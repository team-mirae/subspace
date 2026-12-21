// SPDX-License-Identifier: BSD-2-Clause
// Browser end-to-end test: real Chromium, Chrome's virtual WebAuthn
// authenticator, against `master serve --dev`. Run via run.sh.
import { chromium } from "playwright";
import assert from "node:assert/strict";

const base = process.env.HS_BASE;      // e.g. http://localhost:18443
const link = process.env.HS_LINK;      // registration link for "admin"
const code = process.env.HS_CODE;      // user code of a pending enrollment ("box-1" in core)
assert.ok(base && link && code, "HS_BASE, HS_LINK and HS_CODE must be set");

const step = (m) => console.log(`- ${m}`);
const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
page.on("pageerror", (e) => { throw e; });
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");

async function authenticator(opts = {}) {
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "usb", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, ...opts,
    },
  });
  return authenticatorId;
}

try {
  // 1. Register the first key through the one-time link.
  let a1 = await authenticator();
  await page.goto(link);
  assert.equal(await page.getByTestId("reg-username").textContent(), "admin");
  await page.fill("#nickname", "virtual key 1");
  await page.click("#register-button");
  await page.waitForSelector("#to-signin");
  step("registered key 1 via the registration link");

  // The link is single use.
  const again = await page.goto(link);
  assert.equal(again.status(), 404);
  step("registration link refused on reuse");

  // 2. Sign in by username.
  await page.goto(base + "/");
  await page.fill("#username", "admin");
  await page.click("#signin-button");
  await page.waitForURL(base + "/home");
  assert.equal(await page.getByTestId("whoami").textContent(), "admin");
  assert.ok(await page.getByTestId("backup-warning").isVisible(), "backup-key warning should show with one key");
  assert.equal(await page.getByTestId("sunset-date").textContent(), "2027-06-30");
  step("signed in by username; backup warning and sunset date shown");

  // Session cookie flags as the browser sees them.
  const cookie = (await context.cookies()).find((c) => c.name === "__Host-hs_session");
  assert.ok(cookie && cookie.httpOnly && cookie.secure && cookie.sameSite === "Strict", "session cookie flags");
  step("session cookie is HttpOnly, Secure, SameSite=Strict");

  // 3. Add a backup key on a second authenticator: key 1 approves adding
  // it (a touch bound to this registration), then the user unplugs key 1
  // and plugs in key 2. The page's create() waits until the swap is done.
  await page.evaluate(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    window.__swapped = new Promise((resolve) => { window.__swapDone = resolve; });
    navigator.credentials.create = async (o) => { await window.__swapped; return create(o); };
  });
  await page.fill("#nickname", "virtual key 2");
  await page.click("#addkey-button");
  await page.waitForFunction(() => document.getElementById("status").textContent.startsWith("Touch the new security key"));
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: a1 });
  const a2 = await authenticator();
  await page.evaluate(() => window.__swapDone());
  await page.waitForLoadState("load");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="keys"] tbody tr').length === 2);
  assert.equal(await page.getByTestId("backup-warning").count(), 0, "warning gone with two keys");
  step("added a backup key; warning cleared");

  // 3b. Manage keys: rename, reorder, remove (key 1 is no longer plugged in).
  const labels = () => page.$$eval('[data-testid="keys"] tbody tr', (rs) => rs.map((r) => r.dataset.keyLabel));
  const row2 = page.locator('tr[data-key-label="virtual key 2"]');
  await row2.locator(".key-rename").click();
  await row2.locator("form.rename input").fill("  backup key  ");
  await row2.locator("form.rename button[type=submit]").click();
  await page.waitForFunction(() => document.getElementById("status").textContent === "Renamed to backup key.");
  await page.reload();
  assert.deepEqual(await labels(), ["virtual key 1", "backup key"]);
  step("renamed key 2 to \"backup key\"");

  await page.locator('tr[data-key-label="virtual key 1"] .key-down').click();
  await page.waitForFunction(() => document.querySelector('[data-testid="keys"] tbody tr').dataset.keyLabel === "backup key");
  assert.deepEqual(await labels(), ["backup key", "virtual key 1"]);
  assert.ok(await page.locator('tr[data-key-label="backup key"] .key-up').isDisabled(), "first row can't move up");
  step("moved key 1 below the backup key");

  // Removing confirms, then a key that's present approves removing this one.
  // (Sign in with key 2 first: removing the key a session signed in with
  // ends that session.)
  await page.click("#logout");
  await page.waitForURL(base + "/");
  await page.fill("#username", "admin");
  await page.click("#signin-button");
  await page.waitForURL(base + "/home");
  page.once("dialog", (d) => d.accept());
  await page.locator('tr[data-key-label="virtual key 1"] .key-remove').click();
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="keys"] tbody tr').length === 1);
  assert.deepEqual(await labels(), ["backup key"]);
  assert.ok(await page.getByTestId("backup-warning").isVisible(), "backup warning is back with one key");
  assert.match(await page.getByTestId("signins").textContent(), /virtual key 1 \(removed\)/);
  step("removed key 1 on a touch bound to it; its sign-in is labelled removed");

  page.once("dialog", (d) => d.accept());
  await page.locator('tr[data-key-label="backup key"] .key-remove').click();
  await page.waitForFunction(() => document.getElementById("status").classList.contains("error"));
  assert.match(await page.textContent("#status"), /only usable security key/);
  assert.equal((await labels()).length, 1);
  step(`last key not removable: "${await page.textContent("#status")}"`);

  // 4. Sign out, then sign in with no username (discoverable credential).
  await page.click("#logout");
  await page.waitForURL(base + "/");
  await page.click("#signin-button");
  await page.waitForURL(base + "/home");
  step("signed out and back in with a discoverable credential (no username)");

  // 4b. Enroll a device: the code must be typed, never taken from the link.
  await page.goto(base + "/device?code=" + code);
  assert.equal(await page.inputValue("#user-code"), "", "code field must not be prefilled from the link");
  assert.ok(await page.locator("#device").isHidden(), "request details hidden until the code is typed");
  assert.ok(!(await page.content()).includes(code), "the linked code is not shown");
  await page.fill("#user-code", "BCDF-GHJK");
  await page.click("#lookup-button");
  await page.waitForFunction(() => document.getElementById("status").classList.contains("error"));
  await page.fill("#user-code", code.toLowerCase().replace("-", ""));
  await page.click("#lookup-button");
  await page.waitForSelector("#device:not([hidden])");
  assert.equal(await page.getByTestId("enroll-name").textContent(), "box-1");
  assert.equal(await page.getByTestId("user-code").textContent(), code);
  assert.ok(await page.getByTestId("ip-warning").isHidden(), "same-network request: no warning");
  await page.click("#approve-button");
  await page.waitForFunction(() => document.getElementById("device").dataset.done === "1");
  assert.match(await page.textContent("#status"), /Approved: box-1 is enrolled with address 10\./);
  step("device approved after typing its code (link code ignored)");

  // 5. A key that can't verify the user (no PIN/biometric) is refused.
  await page.goto(base + "/home");
  await page.click("#logout");
  await page.waitForURL(base + "/");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: a2 });
  await authenticator({ hasUserVerification: false, isUserVerified: false });
  await page.click("#signin-button");
  await page.waitForFunction(() => document.getElementById("status").classList.contains("error"));
  assert.equal(page.url(), base + "/");
  step(`unverified key refused: "${await page.textContent("#status")}"`);

  // 6. Cross-origin API calls are refused (CSRF).
  const csrf = await page.evaluate(async () => (await fetch("/api/login/begin", {
    method: "POST", headers: { "Content-Type": "text/plain" }, body: "{}" })).status);
  assert.equal(csrf, 403);
  step("non-JSON API request refused");

  console.log("e2e: PASS");
} finally {
  await browser.close();
}
