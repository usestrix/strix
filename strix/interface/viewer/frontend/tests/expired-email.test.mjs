import assert from "node:assert/strict";
import { test } from "node:test";
import { openViewer } from "./viewer-fixture.mjs";

test("a saved email can be forgotten after verification expires", async (t) => {
  const saved = "person@work.example";
  let email = saved;
  const page = await openViewer(t, (path) => {
    if (path === "/api/auth/status") return { json: { verified: false, email } };
    if (path === "/api/runs") return { json: { locked: true, count: 1, runs: [] } };
    if (path === "/api/auth/forget") {
      email = null;
      return { json: { ok: true } };
    }
  });
  const button = (name) => page.getByRole("button", { name });
  await button("Past runs").click();
  await button("View runs").waitFor();
  assert.equal(await button(/Linked to this machine/).count(), 0);
  assert.equal(await page.getByText(saved).filter({ visible: true }).count(), 0);

  await button(/Saved email/).click();
  await page.getByText(saved, { exact: true }).filter({ visible: true }).waitFor();
  await button("Forget this email").click();
  await page.getByText("Local viewer", { exact: true }).waitFor();
  assert.equal(email, null);
  assert.equal(await button(/Saved email/).count(), 0);
  assert.equal(await button("View runs").isVisible(), true);
  await button("Feedback & support").click();
  assert.equal(await page.getByLabel("Your work email").inputValue(), "");
});

test("a saved address can be removed when the sidebar is hidden", async (t) => {
  let email = "saved@work.example";
  const page = await openViewer(t, (path) => {
    if (path === "/api/auth/status") return { json: { verified: false, email } };
    if (path === "/api/auth/forget") {
      email = null;
      return { json: { ok: true } };
    }
  });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.locator("aside").isVisible(), false);
  const saved = page.getByText("Saved email", { exact: true }).filter({ visible: true });
  await saved.click();
  await page.getByText("saved@work.example", { exact: true }).filter({ visible: true }).waitFor();
  await page.getByRole("button", { name: "Forget this email" }).click();
  await saved.waitFor({ state: "hidden" });
  assert.equal(email, null);
});
