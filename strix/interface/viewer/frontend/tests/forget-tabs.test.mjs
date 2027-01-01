import assert from "node:assert/strict";
import { test } from "node:test";
import { openViewer } from "./viewer-fixture.mjs";

const button = (page, name) => page.getByRole("button", { name });
const account = (page) => button(page, /Linked to this machine/);

for (const onReturn of [false, true]) {
  const when = onReturn ? "on return without BroadcastChannel" : "while still open";
  test("other tabs drop forgotten details and keep drafts " + when, async (t) => {
    const linked = "person@work.example";
    let email = linked;
    const viewer = await openViewer(t, (path) => {
      if (path === "/api/auth/status") return { json: { verified: Boolean(email), email } };
      if (path === "/api/auth/forget") {
        email = null;
        return { json: { ok: true } };
      }
      if (path === "/api/runs") {
        const runs = email ? [{ name: "ExampleHistory", finished: true, severity_counts: {} }] : [];
        return { json: { locked: !email, count: 1, runs } };
      }
    });
    const openTab = async () => {
      const page = await viewer.context().newPage();
      if (onReturn) await page.addInitScript(() => { delete window.BroadcastChannel; });
      await page.goto(viewer.url());
      await account(page).waitFor();
      return page;
    };

    const drafts = [];
    for (const override of onReturn ? [null, "another@work.example", ""] : [null]) {
      const page = await openTab();
      await button(page, "Feedback & support").click();
      const message = page.getByLabel("Your feedback");
      const address = page.getByLabel("Your work email");
      await message.fill("Unsent feedback");
      assert.equal(await address.inputValue(), linked);
      if (override !== null) await address.fill(override);
      drafts.push({ page, message, address, override });
    }
    const history = await openTab();
    await button(history, "Past runs").click();
    const item = button(history, /ExampleHistory/);
    await item.waitFor();

    await viewer.bringToFront();
    await account(viewer).click();
    await button(viewer, "Forget this email").click();
    await account(viewer).waitFor({ state: "detached" });
    assert.equal(email, null);

    const checkUnlinked = async (page) => {
      if (onReturn) {
        await page.bringToFront();
        await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      }
      await account(page).waitFor({ state: "detached" });
    };
    for (const { page, message, address, override } of drafts) {
      await checkUnlinked(page);
      assert.equal(await address.inputValue(), override ?? "");
      assert.equal(await message.inputValue(), "Unsent feedback");
      assert.equal(await button(page, "Send feedback").isEnabled(), Boolean(override));
    }
    await checkUnlinked(history);
    await button(history, "View runs").waitFor();
    assert.equal(await item.isVisible(), false);
  });
}

test("a refused removal keeps the other tab linked, and a late list cannot undo removal", async (t) => {
  let email = "person@work.example";
  let decline = true;
  let hold = false;
  const pending = Promise.withResolvers();
  const viewer = await openViewer(t, async (path) => {
    if (path === "/api/auth/status") return { json: { verified: Boolean(email), email } };
    if (path === "/api/auth/forget") {
      if (decline) return { status: 403, json: { error: "forbidden" } };
      email = null;
      return { json: { ok: true } };
    }
    if (path === "/api/runs") {
      const runs = email ? [{ name: "ExampleHistory", finished: true, severity_counts: {} }] : [];
      if (hold) {
        hold = false;
        await pending.promise;
      }
      return { json: { locked: !runs.length, count: 1, runs } };
    }
  });
  const other = await viewer.context().newPage();
  await other.goto(viewer.url());
  await button(other, "Switch pentest").waitFor();
  await account(other).waitFor();
  hold = true;
  const refresh = other.waitForRequest("**/api/runs");
  await button(other, "Past runs").click();
  const request = await refresh;
  const item = button(other, /ExampleHistory/);
  await item.waitFor();

  await viewer.bringToFront();
  const refused = viewer.waitForResponse("**/api/auth/forget");
  await account(viewer).click();
  await button(viewer, "Forget this email").click();
  assert.equal((await refused).status(), 403);
  await account(viewer).click();
  assert.equal(await account(other).isVisible(), true);
  assert.equal(await item.isVisible(), true);

  decline = false;
  await button(viewer, "Forget this email").click();
  await button(other, "View runs").waitFor();
  pending.resolve();
  await (await request.response()).finished();
  await other.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  assert.equal(await item.isVisible(), false);
  assert.equal(await account(other).isVisible(), false);
});

test("a later link survives a delayed notice and an out-of-order status reply", async (t) => {
  const first = "first@work.example";
  const second = "second@work.example";
  const third = "third@work.example";
  let email = first;
  let hold = false;
  const pending = Promise.withResolvers();
  const page = await openViewer(t, async (path) => {
    if (path !== "/api/auth/status") return;
    const current = email;
    if (hold) {
      hold = false;
      await pending.promise;
    }
    return { json: { verified: Boolean(current), email: current } };
  });
  const linked = (address) => account(page).filter({ hasText: address });
  await linked(first).waitFor();
  await button(page, "Feedback & support").click();
  const address = page.getByLabel("Your work email");
  await address.fill("manual@work.example");
  const focus = () => page.evaluate(() => window.dispatchEvent(new Event("focus")));

  email = second;
  await focus();
  await linked(second).waitFor();

  email = null;
  hold = true;
  const stale = page.waitForRequest("**/api/auth/status");
  await focus();
  const request = await stale;
  email = third;
  await focus();
  await linked(third).waitFor();
  pending.resolve();
  await (await request.response()).finished();

  const check = page.waitForResponse("**/api/auth/status");
  await page.evaluate(() => {
    const channel = new BroadcastChannel("strix-viewer-email");
    channel.postMessage("forgotten");
    channel.close();
  });
  await (await check).finished();
  await linked(third).waitFor();
  assert.equal(await address.inputValue(), "manual@work.example");
});
