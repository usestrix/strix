import assert from "node:assert/strict";
import { test } from "node:test";
import { openViewer } from "./viewer-fixture.mjs";

for (const scenario of ["failed refresh", "late response", "declined removal"]) {
  test("history after forgetting an email: " + scenario, async (t) => {
    let email = "person@work.example";
    let requests = 0;
    let release;
    const pending = new Promise((resolve) => { release = resolve; });
    const page = await openViewer(t, async (path) => {
      if (path === "/api/auth/status") return { json: { verified: Boolean(email), email } };
      if (path === "/api/auth/forget") {
        if (scenario === "declined removal") return { status: 403, json: { error: "forbidden" } };
        email = null;
        return { json: { ok: true } };
      }
      if (path === "/api/runs") {
        const runs = email ? [{ name: "ExampleHistory", finished: true, severity_counts: {} }] : [];
        if (++requests === 2 && scenario === "late response") await pending;
        if (!email && scenario === "failed refresh") return { status: 503, json: {} };
        return { json: { locked: !runs.length, count: 1, runs } };
      }
    });
    const button = (name) => page.getByRole("button", { name });
    const account = button(/Linked to this machine/);
    const item = button(/ExampleHistory/);
    await account.waitFor();
    await button("Switch pentest").waitFor();
    const refresh = page.waitForRequest("**/api/runs");
    await button("Past runs").click();
    const request = await refresh;
    await item.waitFor();
    if (scenario !== "late response") await (await request.response()).finished();

    await account.click();
    const removal = page.waitForResponse("**/api/auth/forget");
    await button("Forget this email").click();
    await (await removal).finished();
    if (scenario === "declined removal") {
      assert.equal(await item.isVisible(), true);
      assert.equal(await account.isVisible(), true);
      return;
    }

    await account.waitFor({ state: "detached" });
    await button("View runs").waitFor();
    if (scenario === "late response") {
      release();
      await (await request.response()).finished();
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
    }
    assert.equal(await item.isVisible(), false);
    assert.equal(await button("View runs").isVisible(), true);
  });
}

test("a failed refresh does not invalidate an earlier response before removal", async (t) => {
  let requests = 0;
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  const page = await openViewer(t, async (path) => {
    if (path === "/api/auth/status") return { json: { verified: true, email: "person@work.example" } };
    if (path === "/api/runs") {
      if (++requests > 1) return { status: 503, json: {} };
      await pending;
      const runs = [{ name: "ExampleHistory", finished: true, severity_counts: {} }];
      return { json: { locked: false, count: 1, runs } };
    }
  });

  await page.getByRole("button", { name: /Linked to this machine/ }).waitFor();
  const failed = page.waitForResponse("**/api/runs");
  await page.getByRole("button", { name: /Past runs/ }).click();
  assert.equal((await failed).status(), 503);
  release();
  await page.getByRole("button", { name: /ExampleHistory/ }).waitFor();
});
