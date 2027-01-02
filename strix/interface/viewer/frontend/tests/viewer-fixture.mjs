import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Exercise the shipped UI offline. Tests supply only the API replies they need.
export async function openViewer(t, respond) {
  const browser = await chromium.launch(
    process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" },
  );
  const unexpected = [];
  t.after(async () => {
    await browser.close();
    assert.deepEqual(unexpected, []);
  });
  const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
  context.setDefaultTimeout(5000);
  await context.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== "https://viewer.invalid") return route.abort();
    const path = url.pathname;
    if (!path.startsWith("/api/")) {
      const file = path === "/" ? "/index.html" : path;
      return route.fulfill({ path: fileURLToPath(new URL("../../static" + file, import.meta.url)) });
    }
    if (request.method() === "POST" && !["/api/event", "/api/auth/forget"].includes(path)) {
      unexpected.push(path);
      return route.abort();
    }
    const response = await respond(path);
    if (response) return route.fulfill(response);
    if (path === "/api/run") return route.fulfill({ json: { finished: true, run_name: "Example" } });
    return route.fulfill({ json: path === "/api/vulnerabilities" ? [] : {} });
  });
  const page = await context.newPage();
  await page.goto("https://viewer.invalid/");
  await page.getByRole("button", { name: "Dismiss" }).click();
  return page;
}
