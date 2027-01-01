import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Run against the built viewer using Chrome or set CHROME_BIN to a local Chromium.
test("viewer click analytics follow the preference in the served page", async (t) => {
  const browser = await chromium.launch(
    process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
  );
  t.after(() => browser.close());
  const assets = new URL("../../static/", import.meta.url);
  const index = await readFile(new URL("index.html", assets), "utf8");
  const marker = '<meta name="strix-telemetry" content="enabled">';

  for (const enabled of [false, true]) {
    await t.test(enabled ? "enabled" : "disabled", async () => {
      const page = await browser.newPage();
      await page.addInitScript(() => {
        window.events = [];
        navigator.sendBeacon = (url, body) => {
          if (url === "/api/event") window.events.push(JSON.parse(body).event);
          return true;
        };
      });
      await page.route("**/*", (route) => {
        const { origin, pathname } = new URL(route.request().url());
        if (origin !== "https://viewer.invalid") return route.abort();
        if (pathname === "/") {
          const body = enabled ? index.replace("</head>", marker + "</head>") : index;
          return route.fulfill({ contentType: "text/html", body });
        }
        if (!pathname.startsWith("/api/")) {
          return route.fulfill({ path: fileURLToPath(new URL(pathname.slice(1), assets)) });
        }
        const responses = {
          "/api/run": { finished: true, run_name: "Example" },
          "/api/vulnerabilities": [],
        };
        return route.fulfill({ json: responses[pathname] ?? {} });
      });

      await page.goto("https://viewer.invalid/");
      const link = page.getByRole("link", { name: "Run in the cloud" }).first();
      const url = new URL(await link.getAttribute("href"));
      assert.equal(url.origin + url.pathname, "https://app.strix.ai/api/auth/signup");
      assert.equal(url.searchParams.get("utm_content"), enabled ? "run_in_cloud" : null);
      if (!enabled) assert.equal(url.search, "");

      await page.getByRole("button", { name: /Email an encrypted PDF/ }).click();
      await page.getByLabel("Your work email").waitFor();
      assert.deepEqual(await page.evaluate(() => window.events), enabled ? ["cta_clicked"] : []);
      await page.close();
    });
  }
});
