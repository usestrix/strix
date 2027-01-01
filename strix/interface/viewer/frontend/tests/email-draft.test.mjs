import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Use an installed Chrome or set CHROME_BIN to a local Chromium executable.
for (const view of ["report", "history"]) {
  test(`${view} keeps the submitted email while the request is pending`, { timeout: 30_000 }, async (t) => {
    const browser = await chromium.launch(
      process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
    );
    t.after(() => browser.close());
    const page = await browser.newPage({ offline: true, serviceWorkers: "block" });
    await page.route("**/*", (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "https://viewer.invalid") return route.abort();
      if (!url.pathname.startsWith("/api/")) {
        const file = url.pathname === "/" ? "/index.html" : url.pathname;
        return route.fulfill({ path: fileURLToPath(new URL("../../static" + file, import.meta.url)) });
      }
      const responses = {
        "/api/auth/status": { verified: false, email: null },
        "/api/runs": { locked: true, count: 1, runs: [] },
        "/api/run": { finished: true, run_name: "Example" },
        "/api/vulnerabilities": [],
      };
      return route.fulfill({ json: responses[url.pathname] ?? {} });
    });

    await page.goto("https://viewer.invalid/");
    const button = (name) => page.getByRole("button", { name });
    await button("Dismiss").click();
    if (view === "report") {
      await button(/Email an encrypted PDF/).click();
    } else {
      await button("Past runs").click();
      await button("View runs").click();
    }

    const email = page.getByLabel("Your work email");
    const submit = button("Send me a code");
    const send = async (address) => {
      const pending = Promise.withResolvers();
      await page.route("**/api/auth/otp/start", (route) => pending.resolve(route), { times: 1 });
      await email.fill(address);
      await submit.click();
      const route = await pending.promise;
      assert.equal(route.request().postDataJSON().email, address);
      assert.equal(await email.isEditable(), false);
      assert.equal(await submit.isDisabled(), true);
      return route;
    };

    const denied = await send("first@work.example");
    await denied.fulfill({ status: 400, json: { error: "invalid_email" } });
    await page.getByText(/That email does not look right/).waitFor();

    const interrupted = await send("second@work.example");
    await interrupted.abort();
    await page.getByText(/The email service is unavailable/).waitFor();

    const accepted = await send("third@work.example");
    await accepted.fulfill({ json: { ok: true } });
    await page.getByText("We sent a 6-digit code to third@work.example.").waitFor();
    await button("Use a different email").click();
    assert.equal(await email.inputValue(), "third@work.example");
    assert.equal(await email.isEditable(), true);
  });
}
