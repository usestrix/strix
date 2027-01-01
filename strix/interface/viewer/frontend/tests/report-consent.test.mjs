import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Use an installed Chrome or set CHROME_BIN to a local Chromium executable.
test("switching runs requires a fresh choice to email the report", async (t) => {
  const browser = await chromium.launch(
    process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
  );
  t.after(() => browser.close());
  const page = await browser.newPage();
  const sends = [];
  const email = "person@work.example";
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
      "/api/auth/status": { verified: true, email },
      "/api/runs": { locked: false, count: runs.length, runs },
      "/api/run": { finished: true, run_name: url.searchParams.get("run") ?? "Alpha" },
      "/api/vulnerabilities": [],
    };
    return route.fulfill({ json: responses[url.pathname] ?? {} });
  });

  await page.goto("https://viewer.invalid/");
  const button = (name) => page.getByRole("button", { name });
  const overview = button(/Email an encrypted PDF/);
  const password = page.getByText("sample", { exact: true });
  await button("Switch pentest").waitFor();
  await button(/^Export report$/).click();
  await page.getByText(/filename, run name, and target/).waitFor();
  assert.deepEqual(sends, []);
  await button("Back to results").click();

  await overview.click();
  await password.waitFor();
  assert.deepEqual(sends, [{}]);

  await button("Switch pentest").click();
  await button("Bravo").click();
  await overview.waitFor();
  assert.deepEqual(sends, [{}]);

  const disclosure = await overview.innerText();
  assert.ok(disclosure.includes(email));
  assert.match(disclosure, /filename, run name, and target/);
  await overview.click();
  await password.waitFor();
  assert.deepEqual(sends, [{}, { run: "Bravo" }]);
});
