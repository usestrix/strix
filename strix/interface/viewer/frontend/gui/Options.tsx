import { useEffect, useRef, useState, type ReactNode } from "react";
import { Eye, FileText, Gauge, GitCompare, Languages, Plus, Scale, Sparkles, Trash2 } from "lucide-react";
import type { GivenOptions, SentOptions } from "./store";

type Secret = { key: number; name: string; value: string };

/** The options as typed. Each has a tile that shows its value. */
export interface Draft {
  rate: string;
  language: string;
  cvss: string;
  files: string;
  secrets: Secret[];
  changesOnly: boolean;
  base: string;
  skills: string[];
}

const LANGUAGES = ["English", "German", "French", "Spanish", "Italian", "Dutch", "Polish", "Portuguese"];
const NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const lines = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean);
const count = (number: number, one: string, many: string) => (number === 1 ? `1 ${one}` : `${number} ${many}`);
const short = (skill: string) => skill.slice(skill.indexOf("/") + 1).replaceAll("_", " ");

export const draftOf = (given: GivenOptions): Draft => ({
  rate: given.rate_limit?.toString() ?? "",
  language: given.report_language,
  cvss: given.cvss_version,
  files: "",
  secrets: [],
  changesOnly: given.scope_mode === "diff",
  base: given.diff_base,
  // The command line also takes bare names.
  skills: given.skills.map((name) => given.available_skills.find((skill) => skill.name === name || skill.name.endsWith(`/${name}`))?.name ?? name),
});

const rateValid = (rate: string) => !rate.trim() || (Number(rate) >= 0.1 && Number(rate) <= 1000);

function secretProblem({ key, name, value }: Secret, { secrets }: Draft, given: string[]): string {
  if (!name.trim()) return "Needs a name.";
  if (!NAME.test(name.trim())) return "The name may have letters, digits, dots, - and _.";
  if (given.includes(name.trim()) || secrets.some((other) => other.key !== key && other.name.trim() === name.trim())) return `There is another secret named ${name.trim()}.`;
  if (!value) return "Needs a value.";
  return value === value.trim() ? "" : "The value starts or ends with a space.";
}

/** What is still to do before the start. */
export const optionsMissing = (draft: Draft, given: GivenOptions) => [
  !rateValid(draft.rate) && "correct the rate limit",
  draft.secrets.some((secret) => secretProblem(secret, draft, given.given_secrets)) && "complete the secrets",
].filter((problem) => problem !== false);

export const optionsAsSent = (draft: Draft, given: GivenOptions): SentOptions => ({
  rate_limit: draft.rate.trim() ? Number(draft.rate) : null,
  report_language: draft.language.trim(),
  cvss_version: draft.cvss,
  files: lines(draft.files),
  secrets: draft.secrets.map(({ name, value }) => ({ name: name.trim(), value })),
  scope_mode: draft.changesOnly ? "diff" : given.scope_mode === "diff" ? "full" : given.scope_mode,
  diff_base: draft.changesOnly ? draft.base.trim() : given.diff_base,
  skills: draft.skills,
});

function Secrets({ draft, given, set }: { draft: Draft; given: string[]; set: (change: Partial<Draft>) => void }) {
  const focusNext = useRef(false);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (focusNext.current) ([...(list.current?.querySelectorAll(".secret") ?? [])].at(-1)?.querySelector("input") ?? list.current?.querySelector("button"))?.focus();
    focusNext.current = false;
  }, [draft.secrets]);
  const change = (key: number, field: Partial<Secret>) => set({ secrets: draft.secrets.map((secret) => (secret.key === key ? { ...secret, ...field } : secret)) });
  return (
    <div className="step-body" ref={list}>
      <p className="hint">Keys or tokens the agents may use but never see. They write a placeholder, and the value is filled in right before a request is sent.</p>
      {given.length > 0 && <p className="hint">From the command line: {given.join(", ")}</p>}
      {draft.secrets.map((secret, index) => {
        const problem = secretProblem(secret, draft, given);
        return (
          <div key={secret.key} className="secret" role="group" aria-label={`Secret ${secret.name.trim() || index + 1}`}>
            <label>Name
              <input value={secret.name} onChange={(event) => change(secret.key, { name: event.target.value })} placeholder="api_key" autoComplete="off" spellCheck={false} />
            </label>
            <label>Value
              <input type="password" value={secret.value} onChange={(event) => change(secret.key, { value: event.target.value })} autoComplete="off" data-1p-ignore data-lpignore="true" />
            </label>
            <button type="button" aria-label={`Remove secret ${secret.name.trim() || index + 1}`} title="Remove" onClick={() => {
              focusNext.current = true;
              set({ secrets: draft.secrets.filter((other) => other.key !== secret.key) });
            }}><Trash2 aria-hidden="true" /></button>
            {problem && <p className="hint">{problem}</p>}
            {secret.value.length > 0 && secret.value.length < 6 && <p className="hint">A value under 6 characters cannot be hidden from the model when the target repeats it.</p>}
          </div>
        );
      })}
      <div className="actions">
        <button type="button" disabled={draft.secrets.length >= 50} onClick={() => {
          focusNext.current = true;
          // Not a counter: this editor closes while the secrets stay.
          const key = Math.max(0, ...draft.secrets.map((secret) => secret.key)) + 1;
          set({ secrets: [...draft.secrets, { key, name: "", value: "" }] });
        }}><Plus aria-hidden="true" /> Add a secret</button>
      </div>
      <p className="hint">Saved in files only you can read, in ~/.strix/secrets, so that the scan can be continued, and stay there until you delete them.</p>
    </div>
  );
}

function Skills({ draft, given, set }: { draft: Draft; given: GivenOptions; set: (change: Partial<Draft>) => void }) {
  const [search, setSearch] = useState("");
  const wanted = search.trim().toLowerCase();
  const found = given.available_skills.filter(({ name, description }) => `${short(name)} ${name} ${description}`.toLowerCase().includes(wanted));
  return (
    <div className="step-body">
      <p className="hint">The agents choose what they need by themselves. A skill chosen here is loaded from the start, for example for a technology you know is used.</p>
      <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search skills" aria-label="Search skills" />
      <div className="skills" role="group" aria-label="Skills">
        {found.map(({ name, description }) => (
          <label key={name} className="check">
            <input type="checkbox" checked={draft.skills.includes(name)} disabled={!draft.skills.includes(name) && draft.skills.length >= Math.max(20, given.skills.length)} onChange={({ target }) => set({ skills: target.checked ? [...draft.skills, name] : draft.skills.filter((other) => other !== name) })} />
            <span>{short(name)} <small>{description}</small></span>
          </label>
        ))}
        {!found.length && <p className="hint">No skill matches.</p>}
      </div>
    </div>
  );
}

export function Options({ draft, given, onChange }: { draft: Draft; given: GivenOptions; onChange: (draft: Draft) => void }) {
  const [open, setOpen] = useState("");
  const set = (change: Partial<Draft>) => onChange({ ...draft, ...change });
  const files = lines(draft.files).length + given.given_files.length;
  const secrets = draft.secrets.length + given.given_secrets.length;
  const wrong = optionsMissing(draft, given);

  /** Title, icon, value, whether it differs from a plain scan, problem, editor. */
  const tiles: [string, typeof Gauge, string, boolean, boolean, ReactNode][] = [
    ["Rate limit", Gauge, draft.rate.trim() ? `${draft.rate.trim()} per second` : "No limit", !!draft.rate.trim(), !rateValid(draft.rate), (
      <div className="step-body">
        <label>Requests per second
          <input inputMode="decimal" value={draft.rate} onChange={(event) => set({ rate: event.target.value })} placeholder="No limit" aria-invalid={!rateValid(draft.rate)} autoComplete="off" />
        </label>
        <p className="hint">From 0.1 to 1000, with a point, for fragile or production systems. The agents follow it; the proxy does not enforce it.</p>
      </div>
    )],
    ["Report language", Languages, draft.language.trim() || "English", !!draft.language.trim() && draft.language.trim() !== "English", false, (
      <div className="step-body">
        <label>Language of the report
          <input value={draft.language} onChange={(event) => set({ language: event.target.value })} list="languages" placeholder="English" maxLength={40} autoComplete="off" />
          <datalist id="languages">{LANGUAGES.map((language) => <option key={language} value={language} />)}</datalist>
        </label>
        <p className="hint">For titles, descriptions, impact and advice. Code, requests and severity values stay as they are.</p>
      </div>
    )],
    ["CVSS", Scale, `Version ${draft.cvss}`, draft.cvss !== given.cvss_versions[0], false, (
      <div className="step-body">
        <div className="pair" role="radiogroup" aria-label="CVSS version">
          {given.cvss_versions.map((version) => (
            <label key={version} className="mode">
              <input type="radio" name="cvss" checked={draft.cvss === version} onChange={() => set({ cvss: version })} />
              <span>{version} <small>{version === given.cvss_versions[0] ? "Current version" : "If your process still asks for it"}</small></span>
            </label>
          ))}
        </div>
        <p className="hint">Findings are rated with this version.</p>
      </div>
    )],
    ["Files", FileText, files ? count(files, "file", "files") : "None", files > 0, false, (
      <div className="step-body">
        {given.given_files.length > 0 && <p className="hint">From the command line: {given.given_files.join(", ")}</p>}
        <label>Files of this computer, one per line
          <textarea rows={3} value={draft.files} onChange={(event) => set({ files: event.target.value })} placeholder={"/path/to/wordlist.txt\n/path/to/notes.md:docs/notes.md"} spellCheck={false} />
        </label>
        <p className="hint">Copied into the workspace of the agents, for example a word list or notes. The model provider can see what they read. After a colon: another place in the workspace.</p>
      </div>
    )],
    ["Secrets", Eye, secrets ? count(secrets, "secret", "secrets") : "None", secrets > 0, wrong.includes("complete the secrets"), <Secrets draft={draft} given={given.given_secrets} set={set} />],
    ["Code changes", GitCompare, draft.changesOnly ? "Changes only" : "All code", draft.changesOnly, false, (
      <div className="step-body">
        <label className="check">
          <input type="checkbox" checked={draft.changesOnly} onChange={(event) => set({ changesOnly: event.target.checked })} />
          <span>Only test what changed <small>For a target that is a git repository.</small></span>
        </label>
        {draft.changesOnly && (
          <label>Compared with
            <input value={draft.base} onChange={(event) => set({ base: event.target.value })} placeholder="The default branch" autoComplete="off" spellCheck={false} />
          </label>
        )}
      </div>
    )],
    ["Skills", Sparkles, draft.skills.length ? draft.skills.length > 2 ? `${draft.skills.length} skills` : draft.skills.map(short).join(", ") : "Chosen by the agents", draft.skills.length > 0, false, <Skills draft={draft} given={given} set={set} />],
  ];
  const shown = tiles.find(([title]) => title === open);
  return (
    <section className="options" aria-label="More options">
      <div className="tiles">
        {tiles.map(([title, Icon, value, changed, problem]) => (
          <button key={title} type="button" className="tile" data-changed={changed} data-problem={problem} aria-expanded={title === open} aria-controls={title === open ? "option" : undefined} onClick={() => setOpen(title === open ? "" : title)}>
            <Icon aria-hidden="true" />
            <span>{title}</span>
            <strong>{problem ? "Needs a correction" : value}</strong>
          </button>
        ))}
      </div>
      {shown && <div id="option" className="panel step" role="group" aria-label={shown[0]} key={shown[0]}>{shown[5]}</div>}
    </section>
  );
}
