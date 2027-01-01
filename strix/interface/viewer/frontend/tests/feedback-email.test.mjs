import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Use an installed Chrome or set CHROME_BIN to a local Chromium executable.
test("forgetting the linked account updates an open feedback draft", async (t) => {
  const browser = await chromium.launch(
    process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
  );
  t.after(() => browser.close());

  for (const override of [null, "another@work.example"]) {
    await t.test(override ? "keep an edited address" : "remove the prefill", async () => {
      const page = await browser.newPage();
      const linked = "person@work.example";
      let verified = true;
      await page.route("**/*", async (route) => {
        const url = new URL(route.request().url());
        if (url.origin !== "https://viewer.invalid") return route.abort();
        if (!url.pathname.startsWith("/api/")) {
          const file = url.pathname === "/" ? "/index.html" : url.pathname;
          return route.fulfill({ path: fileURLToPath(new URL("../../static" + file, import.meta.url)) });
        }
        if (url.pathname === "/api/auth/forget") {
          verified = false;
          return route.fulfill({ json: { ok: true } });
        }
        const responses = {
          "/api/auth/status": { verified, email: verified ? linked : null },
          "/api/run": { finished: true, run_name: "Example" },
          "/api/vulnerabilities": [],
        };
        return route.fulfill({ json: responses[url.pathname] ?? {} });
      });

      await page.goto("https://viewer.invalid/");
      const button = (name) => page.getByRole("button", { name });
      const account = button(/Linked to this machine/);
      await button("Dismiss").click();
      await account.waitFor();
      await button("Feedback & support").click();
      const message = page.getByLabel("Your feedback");
      const email = page.getByLabel("Your work email");
      await message.fill("Draft message");
      assert.equal(await email.inputValue(), linked);
      if (override) await email.fill(override);

      await account.click();
      await button("Forget this email").click();
      await account.waitFor({ state: "detached" });
      assert.equal(await email.inputValue(), override ?? "");
      assert.equal(await message.inputValue(), "Draft message");
      assert.equal(await button("Send feedback").isEnabled(), Boolean(override));
      await page.close();
    });
  }
});
