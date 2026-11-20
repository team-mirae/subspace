// SPDX-License-Identifier: BSD-2-Clause
// Browser end-to-end test: real Chromium, Chrome's virtual WebAuthn
// authenticator, against `hyperspace serve --dev`. Run via run.sh.
import { chromium } from "playwright";
import assert from "node:assert/strict";

const base = process.env.HS_BASE;      // e.g. http://localhost:18443
const link = process.env.HS_LINK;      // registration link for "admin"
assert.ok(base && link, "HS_BASE and HS_LINK must be set");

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

  // 3. Add a backup key on a second authenticator (fresh session).
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: a1 });
  const a2 = await authenticator();
  await page.fill("#nickname", "virtual key 2");
  await page.click("#addkey-button");
  await page.waitForLoadState("load");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="keys"] tbody tr').length === 2);
  assert.equal(await page.getByTestId("backup-warning").count(), 0, "warning gone with two keys");
  step("added a backup key; warning cleared");

  // 4. Sign out, then sign in with no username (discoverable credential).
  await page.click("#logout");
  await page.waitForURL(base + "/");
  await page.click("#signin-button");
  await page.waitForURL(base + "/home");
  step("signed out and back in with a discoverable credential (no username)");

  // 5. A key that can't verify the user (no PIN/biometric) is refused.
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
