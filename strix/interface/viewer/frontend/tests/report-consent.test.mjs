import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Use an installed Chrome or set CHROME_BIN to a local Chromium executable.
async function openViewer(t, verified = true) {
  const browser = await chromium.launch(
    process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
  );
  t.after(() => browser.close());
  const page = await browser.newPage();
  const sends = [];
  const email = "person@work.example";
  const account = { verified, email: verified ? email : null };
  const runs = ["Alpha", "Bravo"].map((name) => ({ name, finished: true }));
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://viewer.invalid") return route.abort();
    if (!url.pathname.startsWith("/api/")) {
      const file = url.pathname === "/" ? "/index.html" : url.pathname;
      return route.fulfill({ path: fileURLToPath(new URL("../../static" + file, import.meta.url)) });
    }
    if (url.pathname === "/api/report/send") {
      sends.push(route.request().postDataJSON());
      return route.fulfill({ json: { ok: true, password: "sample", filename: "sample.pdf" } });
    }
    const responses = {
      "/api/auth/status": account,
      "/api/auth/otp/start": { ok: true },
      "/api/runs": { locked: false, count: runs.length, runs },
      "/api/run": { finished: true, run_name: url.searchParams.get("run") ?? "Alpha" },
      "/api/vulnerabilities": [],
    };
    return route.fulfill({ json: responses[url.pathname] ?? {} });
  });

  await page.goto("https://viewer.invalid/");
  const button = (name) => page.getByRole("button", { name });
  const overview = button(/Email an encrypted PDF/);
  return { page, sends, account, email, button, overview };
}

test("switching runs requires a fresh choice to email the report", async (t) => {
  const { page, sends, email, button, overview } = await openViewer(t);
  const password = page.getByText("sample", { exact: true });
  await button("Switch pentest").waitFor();
  await button(/^Export report$/).click();
  await page.getByText(/filename, run name, and target/).waitFor();
  assert.deepEqual(sends, []);
  await button("Back to results").click();

  await overview.click();
  await password.waitFor();
  assert.deepEqual(sends, [{ run: null, recipient: email }]);

  await button("Switch pentest").click();
  await button("Bravo").click();
  await overview.waitFor();
  assert.deepEqual(sends, [{ run: null, recipient: email }]);

  const disclosure = await overview.innerText();
  assert.ok(disclosure.includes(email));
  assert.match(disclosure, /filename, run name, and target/);
  await overview.click();
  await password.waitFor();
  await button("Switch pentest").click();
  await button("Bravo").click();
  await button("Bravo").waitFor({ state: "hidden" });
  assert.equal(await password.isVisible(), true);
  assert.deepEqual(sends, [
    { run: null, recipient: email },
    { run: "Bravo", recipient: email },
  ]);
});

test("leaving before verification finishes cancels the pending export", async (t) => {
  const { page, sends, account, email, button, overview } = await openViewer(t, false);
  const pending = Promise.withResolvers();
  await page.route("**/api/auth/otp/verify", (route) => pending.resolve(route));
  await overview.click();
  await page.getByLabel("Your work email").fill(email);
  await button("Send me a code").click();
  await page.getByLabel("6-digit code").fill("123456");
  await button("Verify and send").click();
  const verification = await pending.promise;
  await button("Back to results").click();
  await overview.waitFor();

  Object.assign(account, { verified: true, email });
  await verification.fulfill({ json: account });
  await button("Switch pentest").waitFor();
  assert.deepEqual(sends, []);
});

test("a changed recipient requires confirmation before retrying", async (t) => {
  const { page, sends, account, button, overview } = await openViewer(t);
  await button("Switch pentest").waitFor();
  await page.route("**/api/report/send", (route) => {
    account.email = "replacement@work.example";
    return route.fulfill({ status: 409, json: { error: "recipient_changed" } });
  }, { times: 1 });
  await overview.click();
  await page.getByText(/The linked email changed/).waitFor();
  await page.getByText("Sending to " + account.email).waitFor();
  assert.deepEqual(sends, []);
  await button(/^Export report$/).last().click();
  await page.getByText("sample", { exact: true }).waitFor();
  assert.deepEqual(sends, [{ run: null, recipient: account.email }]);
});

test("the run switcher waits for the one-time password during delivery", async (t) => {
  const { page, button, overview } = await openViewer(t);
  const switcher = button("Switch pentest");
  await switcher.waitFor();
  const pending = Promise.withResolvers();
  await page.route("**/api/report/send", (route) => pending.resolve(route));
  await overview.click();
  const delivery = await pending.promise;
  await page.getByText(/Generating and encrypting/).waitFor();
  assert.equal(await switcher.isVisible(), false);
  await delivery.fulfill({ json: { ok: true, password: "sample", filename: "sample.pdf" } });
  await page.getByText("sample", { exact: true }).waitFor();
  await switcher.waitFor();
});
