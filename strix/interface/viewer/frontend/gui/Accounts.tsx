import { useEffect, useRef } from "react";
import { Plus, Trash2 } from "lucide-react";
import type { Account } from "./store";

/** The key only tells React the cards apart; it is not sent. */
export type Draft = Account & { key: number };

const EMPTY: Account = {
  name: "", role: "", login_url: "", username: "", password: "", totp_secret: "",
  headers: "", cookies: "", notes: "", session_check_url: "", session_check_contains: "",
};
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const MAX = 20;
const isUrl = (url: string) => !url.trim() || /^https?:\/\//.test(url.trim());
const values = (lines: string, separator: string) =>
  lines.split("\n").filter((line) => line.includes(separator)).map((line) => line.slice(line.indexOf(separator) + 1).trim());

/** What the server would refuse, so that it shows before the start. */
function problems(account: Draft, accounts: Draft[], given: { name: string }[]): string[] {
  const name = account.name.trim();
  const sameName = [...given, ...accounts].filter((other) => other.name.trim() === name).length > 1;
  const found = [
    !name && "Needs a name.",
    !!name && !NAME.test(name) && "The name may have letters, digits, dots, - and _.",
    !!name && sameName && `There is another account named ${name}.`,
    ![account.password, account.totp_secret, account.headers, account.cookies].some((secret) => secret.trim()) && "Needs a password, a header or a cookie.",
    account.password !== account.password.trim() && "The password starts or ends with a space.",
    !isUrl(account.session_check_url) && "The page only this account sees must start with http:// or https://.",
    !!account.session_check_contains.trim() && !account.session_check_url.trim() && "The text to look for needs the page only this account sees.",
  ];
  return found.filter((problem) => problem !== false);
}

export const accountsReady = (accounts: Draft[], given: { name: string }[]) =>
  accounts.length + given.length <= MAX && accounts.every((account) => problems(account, accounts, given).length === 0);
export const asSent = (accounts: Draft[]): Account[] => accounts.map(({ key: _key, ...account }) => account);

export function Accounts({ accounts, given, onChange }: { accounts: Draft[]; given: { name: string; role: string }[]; onChange: (accounts: Draft[]) => void }) {
  const next = useRef(0);
  const focusNext = useRef<"new" | "add" | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const target = focusNext.current;
    focusNext.current = null;
    if (target === "new") list.current?.querySelector<HTMLInputElement>(".account:last-of-type input")?.focus();
    if (target === "add") addButton.current?.focus();
  }, [accounts]);

  return (
    <div className="accounts" ref={list}>
      {given.length > 0 && <p className="hint">From the command line: {given.map(({ name, role }) => (role ? `${name} (${role})` : name)).join(", ")}</p>}
      {accounts.map((account, index) => {
        const set = (field: keyof Account) => (event: { target: { value: string } }) =>
          onChange(accounts.map((other) => (other.key === account.key ? { ...other, [field]: event.target.value } : other)));
        const name = account.name.trim();
        const secrets = [account.password, account.totp_secret, ...values(account.headers, ":"), ...values(account.cookies, "=")].filter((secret) => secret.trim());
        return (
          <section key={account.key} className="account" aria-label={`Test account ${name || index + 1}`}>
            <div className="pair">
              <label>Name
                <input value={account.name} onChange={set("name")} placeholder="admin" aria-invalid={!!name && !NAME.test(name)} autoComplete="off" spellCheck={false} />
              </label>
              <label>Role
                <input value={account.role} onChange={set("role")} placeholder="administrator" autoComplete="off" />
              </label>
              <label>User name
                <input value={account.username} onChange={set("username")} autoComplete="off" spellCheck={false} />
              </label>
              <label>Password
                <input type="password" value={account.password} onChange={set("password")} autoComplete="off" data-1p-ignore data-lpignore="true" />
              </label>
            </div>
            <label>Login page
              <input value={account.login_url} onChange={set("login_url")} placeholder="https://app.example.com/login" autoComplete="off" spellCheck={false} />
            </label>
            <details>
              <summary>Two-factor code, headers, cookies, session check</summary>
              <div className="account-more">
                <label>TOTP secret (base32)
                  <input type="password" value={account.totp_secret} onChange={set("totp_secret")} autoComplete="off" data-1p-ignore data-lpignore="true" />
                </label>
                <div className="pair">
                  <label>Headers, one per line
                    <textarea rows={2} value={account.headers} onChange={set("headers")} placeholder="Authorization: Bearer …" autoComplete="off" spellCheck={false} />
                  </label>
                  <label>Cookies, one per line
                    <textarea rows={2} value={account.cookies} onChange={set("cookies")} placeholder="session=…" autoComplete="off" spellCheck={false} />
                  </label>
                  <label>Page only this account sees
                    <input value={account.session_check_url} onChange={set("session_check_url")} placeholder="https://app.example.com/account" autoComplete="off" spellCheck={false} />
                  </label>
                  <label>Text on that page
                    <input value={account.session_check_contains} onChange={set("session_check_contains")} placeholder="Signed in as" autoComplete="off" />
                  </label>
                </div>
                <label>Notes for the agents
                  <textarea rows={2} value={account.notes} onChange={set("notes")} placeholder="No passwords here: the model provider reads this" />
                </label>
              </div>
            </details>
            {problems(account, accounts, given).map((problem) => <p key={problem} className="hint">{problem}</p>)}
            {secrets.some((secret) => secret.trim().length < 6) && <p className="hint">Secrets under 6 characters cannot be hidden from the model when the target repeats them.</p>}
            <button type="button" className="chip" onClick={() => {
              focusNext.current = "add";
              onChange(accounts.filter((other) => other.key !== account.key));
            }}><Trash2 aria-hidden="true" /> Remove {name || "this account"}</button>
          </section>
        );
      })}
      <div className="actions">
        <button ref={addButton} type="button" disabled={accounts.length + given.length >= MAX} onClick={() => {
          focusNext.current = "new";
          next.current += 1;
          onChange([...accounts, { ...EMPTY, key: next.current }]);
        }}><Plus aria-hidden="true" /> Add a test account</button>
      </div>
      <p className="hint">The model sees names, roles and placeholders, never the secrets. They are saved in a file only you can read, in ~/.strix/auth-profiles, so that the run can be resumed, and stay there until you delete them. Two or more roles let the agents test access between them.</p>
    </div>
  );
}
