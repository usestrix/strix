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

  for (const { name, override, statusUnavailable, forgetDenied, relinked } of [
    { name: "remove the prefill" },
    { name: "keep an edited address", override: "another@work.example" },
    { name: "remove the prefill even if status becomes unavailable", statusUnavailable: true },
    { name: "keep the linked address when forgetting fails", forgetDenied: true },
    { name: "show the new link without assigning it to a draft", relinked: "new@work.example" },
    { name: "keep a cleared contact after relinking", relinked: "new@work.example", override: "" },
    {
      name: "keep a manually chosen contact after relinking",
      relinked: "new@work.example",
      override: "another@work.example",
    },
  ]) {
    await t.test(name, async () => {
      const page = await browser.newPage();
      const linked = "person@work.example";
      let linkedEmail = linked;
      await page.route("**/*", async (route) => {
        const url = new URL(route.request().url());
        if (url.origin !== "https://viewer.invalid") return route.abort();
        if (!url.pathname.startsWith("/api/")) {
          const file = url.pathname === "/" ? "/index.html" : url.pathname;
          return route.fulfill({ path: fileURLToPath(new URL("../../static" + file, import.meta.url)) });
        }
        if (url.pathname === "/api/auth/forget") {
          if (forgetDenied) return route.fulfill({ status: 403, json: { error: "forbidden" } });
          linkedEmail = relinked ?? null;
          return route.fulfill({ json: { ok: true } });
        }
        if (url.pathname === "/api/auth/status" && !linkedEmail && statusUnavailable) return route.abort();
        const responses = {
          "/api/auth/status": { verified: Boolean(linkedEmail), email: linkedEmail },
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
      if (override !== undefined) await email.fill(override);

      await account.click();
      const response = page.waitForResponse("**/api/auth/forget");
      await button("Forget this email").click();
      await (await response).finished();
      if (forgetDenied) {
        await account.click();
        await button("Forget this email").waitFor();
      } else if (relinked) {
        await account.filter({ hasText: relinked }).waitFor({ timeout: 5000 });
      } else {
        await account.waitFor({ state: "detached", timeout: 5000 });
      }
      const expected = override ?? (forgetDenied ? linked : "");
      assert.equal(await email.inputValue(), expected);
      assert.equal(await message.inputValue(), "Draft message");
      assert.equal(await button("Send feedback").isEnabled(), Boolean(expected));
      await page.close();
    });
  }
});
