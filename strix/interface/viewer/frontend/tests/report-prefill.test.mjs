import assert from "node:assert/strict";
import { test } from "node:test";
import { openViewer } from "./viewer-fixture.mjs";

test("forgetting an email clears the prefill in an open export form", async (t) => {
  const linked = "person@work.example";
  let email = linked;
  const page = await openViewer(t, (path) => {
    if (path === "/api/auth/status") return { json: { verified: Boolean(email), email } };
    if (path === "/api/auth/forget") {
      email = null;
      return { json: { ok: true } };
    }
  });
  const button = (name) => page.getByRole("button", { name });
  const account = button(/Linked to this machine/);
  await account.waitFor();
  await button(/^Export report$/).click();
  const recipient = page.getByText("Sending to " + linked);
  await recipient.waitFor();

  await account.click();
  await button("Forget this email").click();
  await account.waitFor({ state: "detached" });
  await recipient.waitFor({ state: "detached" });
  assert.equal(email, null);

  await button(/^Export report$/).last().click();
  const field = page.getByLabel("Your work email");
  assert.equal(await field.inputValue(), "");
  await field.fill("another@work.example");
  assert.equal(await field.inputValue(), "another@work.example");
});
