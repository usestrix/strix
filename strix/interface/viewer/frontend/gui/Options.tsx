import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Bug, ChevronDown, Code, Eye, FileText, FolderSearch, Gauge, GitCompare, Languages, ListChecks, ListTodo, Lock, Network, Plus, Scale, Sparkles, Trash2 } from "lucide-react";
import type { GivenOptions, SentOptions, StartCheck } from "./store";
import { fill, texts } from "./texts";

type Secret = { key: number; name: string; value: string };

/** The options as typed. Each has a tile that shows its value. */
export interface Draft {
  rate: string;
  language: string;
  cvss: string;
  checks: string;
  freshRules: boolean;
  /** What differs from the depth. */
  levels: Record<string, string>;
  files: string;
  secrets: Secret[];
  changesOnly: boolean;
  base: string;
  skills: string[];
}

const lines = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean);
const count = (number: number, one: string, many: string) => (number === 1 ? `1 ${one}` : `${number} ${many}`);
const short = (skill: string) => skill.slice(skill.indexOf("/") + 1).replaceAll("_", " ");

/** Title, icon, value, whether it differs from a plain scan, problem, editor, a line below the value. */
type Tile = [string, typeof Gauge, string, boolean, boolean, ReactNode, string?];
const OLD_RULES = 45;
const rulesAge = (day: string) => Math.floor((Date.now() - Date.parse(day)) / 86_400_000);

export const draftOf = (given: GivenOptions): Draft => ({
  rate: given.rate_limit?.toString() ?? "",
  language: given.report_language,
  cvss: given.cvss_version,
  checks: given.check_plan,
  freshRules: given.fresh_rules,
  levels: given.check_levels,
  files: "",
  secrets: [],
  changesOnly: given.scope_mode === "diff",
  base: given.diff_base,
  // The command line also takes bare names.
  skills: given.skills.map((name) => given.available_skills.find((skill) => skill.name === name || skill.name.endsWith(`/${name}`))?.name ?? name),
});

/** Enough to say what is missing, without the values of the secrets. */
export const optionsAsked = ({ rate, secrets }: Draft) => ({
  rate_limit: rate,
  secrets: secrets.map(({ name, value }) => ({ name, has_value: !!value, padded: value !== value.trim() })),
});

export const optionsAsSent = (draft: Draft, given: GivenOptions, mode: string, retest: Again): SentOptions => ({
  rate_limit: draft.rate.trim() ? Number(draft.rate) : null,
  report_language: draft.language.trim(),
  cvss_version: draft.cvss,
  check_plan: draft.checks,
  fresh_rules: draft.checks === "new" && draft.freshRules,
  // Nobody could see or take back what is hidden, such as the consent to scan all ports.
  check_levels: Object.fromEntries(Object.entries(changedLevels(draft, given, mode)).filter(([name]) => shownLevels(draft, retest).some((level) => level.name === name))),
  files: lines(draft.files),
  secrets: draft.secrets.map(({ name, value }) => ({ name: name.trim(), value })),
  scope_mode: draft.changesOnly ? "diff" : given.scope_mode === "diff" ? "full" : given.scope_mode,
  diff_base: draft.changesOnly ? draft.base.trim() : given.diff_base,
  skills: draft.skills,
});

function Secrets({ draft, given, problems, set }: { draft: Draft; given: string[]; problems: string[][]; set: (change: Partial<Draft>) => void }) {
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
        const problem = problems[index]?.[0];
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

/** One tile at a time grows to the full width in the row it is in, and the others close up below it. */
function useTiles() {
  const grid = useRef<HTMLDivElement>(null);
  const before = useRef<Map<Element, DOMRect> | null>(null);
  const pressed = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState("");
  const [index, setIndex] = useState(0);
  const [columns, setColumns] = useState(1);

  useEffect(() => {
    const tiles = grid.current;
    if (!tiles) return;
    const watcher = new ResizeObserver(() => setColumns(getComputedStyle(tiles).gridTemplateColumns.split(" ").length));
    watcher.observe(tiles);
    return () => watcher.disconnect();
  }, []);

  // Lets the tiles glide to their new places, so that the eye can follow the one that was chosen.
  useLayoutEffect(() => {
    const places = before.current;
    before.current = null;
    if (!places) return;
    // A tile that changes its place in the document loses the focus.
    if (pressed.current && document.activeElement !== pressed.current) pressed.current.focus({ preventScroll: true });
    // A tall tile above may have closed.
    grid.current?.querySelector('[data-open="true"]')?.scrollIntoView({ block: "nearest" });
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const timing = { duration: 220, easing: "ease-out" };
    // Otherwise a second click would measure the tiles on their way.
    for (const tile of places.keys()) tile.getAnimations().forEach((running) => running.cancel());
    for (const [tile, old] of places) {
      const now = tile.getBoundingClientRect();
      if (tile.getAttribute("data-open") === "true") {
        const [right, bottom, left] = [now.right - old.right, now.height - old.height, old.left - now.left].map((gap) => `${Math.max(0, gap)}px`);
        tile.animate([{ clipPath: `inset(0 ${right} ${bottom} ${left} round 12px)` }, { clipPath: "inset(0 round 12px)" }], timing);
        continue;
      }
      const [x, y] = [old.left - now.left, old.top - now.top];
      if (x || y) tile.animate([{ transform: `translate(${x}px, ${y}px)` }, { transform: "none" }], timing);
    }
  }, [open]);

  const toggle = (title: string, place: number, button: HTMLButtonElement) => {
    pressed.current = button;
    const tiles = [...(grid.current?.children ?? [])];
    before.current = new Map(tiles.map((tile) => [tile, tile.getBoundingClientRect()]));
    setIndex(place);
    setOpen(title === open ? "" : title);
  };
  /** The open tile comes first in its row, also for the keyboard. */
  const arrange = <T extends { title: string },>(tiles: T[]): T[] => {
    const shown = tiles.filter(({ title }) => title !== open);
    shown.splice(index - (index % columns), 0, ...tiles.filter(({ title }) => title === open));
    return shown;
  };
  return { grid, open, arrange, toggle };
}

function Tiles({ tiles }: { tiles: Tile[] }) {
  const { grid, open, arrange, toggle } = useTiles();
  const id = useId();
  return (
    <div className="tiles" ref={grid}>
      {arrange(tiles.map(([title, Icon, value, changed, problem, editor, note], place) => ({ title, Icon, value, changed, problem, editor, note, place }))).map(({ title, Icon, value, changed, problem, editor, note, place }) => (
        <div key={title} className="tile" data-changed={changed} data-problem={problem} data-open={title === open}>
          <button type="button" aria-expanded={title === open} aria-controls={title === open ? id : undefined} onClick={(event) => toggle(title, place, event.currentTarget)}>
            <Icon aria-hidden="true" />
            <span>{title}</span>
            <ChevronDown aria-hidden="true" />
            <strong>{problem ? "Needs a correction" : value}</strong>
            {note && <small>{note}</small>}
          </button>
          {title === open && <div id={id} className="step" role="group" aria-label={title}>{editor}</div>}
        </div>
      ))}
    </div>
  );
}

const LEVEL_ICONS: Record<string, typeof Gauge> = { ports: Network, paths: FolderSearch, nuclei: Bug, tls: Lock, source: Code, topics: ListTodo };
const notes = texts.level_notes;
const presetOf = (given: GivenOptions, mode: string) => given.level_presets[mode] ?? {};
/** Changes that the depth brings along anyway are none. */
const changedLevels = (draft: Draft, given: GivenOptions, mode: string) => Object.fromEntries(Object.entries(draft.levels).filter(([name, value]) => value !== presetOf(given, mode)[name]));

/** A re-test: "checks" when they run as in the earlier scan, or "agents" without any. */
export type Again = "" | "checks" | "agents";
/** The levels that count for this scan. A re-test only asks for the consent to scan all ports. */
const shownLevels = (draft: Draft, retest: Again) => texts.levels.filter(({ name }) => {
  if (name === "topics") return !draft.changesOnly;
  return retest ? retest === "checks" && name === "ports" : draft.checks === "new" && !draft.changesOnly;
});

/** What the depth decides about the checks. */
export function Levels({ draft, given, mode, retest, onChange }: { draft: Draft; given: GivenOptions; mode: string; retest: Again; onChange: (draft: Draft) => void }) {
  const group = useId();
  const preset = presetOf(given, mode);
  const depth = mode.charAt(0).toUpperCase() + mode.slice(1);
  const heading = useRef<HTMLHeadingElement>(null);
  const changes = changedLevels(draft, given, mode);
  const levels = shownLevels(draft, retest);
  const changed = levels.filter(({ name }) => name in changes && !(retest && name === "ports" && changes[name] !== "all")).length;
  const tiles = levels.map(({ name, title, hint, values }): Tile => {
    const again = !!retest && name === "ports";
    const choices = again ? [{ name: "", label: notes.retest_ports, hint: notes.retest_ports_hint }, ...values.filter((value) => value.name === "all")] : values;
    const usual = again ? "" : preset[name];
    const value = again ? (draft.levels.ports === "all" ? "all" : "") : changes[name] ?? usual;
    const label = (wanted: string) => choices.find((choice) => choice.name === wanted)?.label ?? wanted;
    const slow = !!draft.rate.trim();
    const note = slow && name === "tls" && value !== "basic" ? notes.limited : slow && name === "ports" ? notes.limited_ports : again ? "" : value === usual ? fill(notes.as_depth, { depth }) : fill(notes.changed, { depth, value: label(usual) });
    return [title, LEVEL_ICONS[name], label(value), value !== usual, false, (
      <div className="step-body">
        <div className="choices" role="radiogroup" aria-label={title}>
          {choices.map((choice) => (
            <label key={choice.name} className="mode">
              <input type="radio" name={`${group}${name}`} checked={value === choice.name} onChange={() => {
                const { [name]: _, ...others } = draft.levels;
                onChange({ ...draft, levels: choice.name === usual ? others : { ...others, [name]: choice.name } });
              }} />
              <span>{choice.label} <small>{choice.hint}</small></span>
            </label>
          ))}
        </div>
        <p className="hint">{hint}</p>
      </div>
    ), note];
  });
  return (
    <section className="options levels" aria-label={notes.heading}>
      <div className="levels-head">
        <h2 ref={heading} tabIndex={-1}>{notes.heading}</h2>
        <span aria-live="polite">{changed ? fill(notes.count, { depth, count: changed }) : depth}</span>
        <button type="button" className="chip" hidden={!changed} onClick={() => {
          // The button goes away, and the keyboard would start again at the top of the page.
          heading.current?.focus({ preventScroll: true });
          onChange({ ...draft, levels: {} });
        }}>{notes.reset}</button>
      </div>
      {levels.length > 0 && <Tiles tiles={tiles} />}
      <p className="hint">{levels.length ? retest === "checks" ? `${notes.retest} ${notes.note}` : notes.note : notes.code_changes}</p>
    </section>
  );
}

export function Options({ draft, given, check, onChange }: { draft: Draft; given: GivenOptions; check: StartCheck | undefined; onChange: (draft: Draft) => void }) {
  const set = (change: Partial<Draft>) => onChange({ ...draft, ...change });
  const files = lines(draft.files).length + given.given_files.length;
  const secrets = draft.secrets.length + given.given_secrets.length;
  const rateWrong = check?.rate_ok === false;
  const problems = check?.secrets.length === draft.secrets.length ? check.secrets : [];

  const tiles: Tile[] = [
    ["Rate limit", Gauge, draft.rate.trim() ? `${draft.rate.trim()} per second` : "No limit", !!draft.rate.trim(), rateWrong, (
      <div className="step-body">
        <label>Requests per second
          <input inputMode="decimal" value={draft.rate} onChange={(event) => set({ rate: event.target.value })} placeholder="No limit" aria-invalid={rateWrong} autoComplete="off" />
        </label>
        <p className="hint">From 0.1 to 1000, with a point, for fragile or production systems. The agents follow it; the proxy does not enforce it.</p>
      </div>
    )],
    ["Report language", Languages, draft.language.trim() || "English", !!draft.language.trim() && draft.language.trim() !== "English", false, (
      <div className="step-body">
        <label>Language of the report
          <input value={draft.language} onChange={(event) => set({ language: event.target.value })} list="languages" placeholder="English" maxLength={40} autoComplete="off" />
          <datalist id="languages">{texts.report_languages.map((language) => <option key={language} value={language} />)}</datalist>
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
    ["Secrets", Eye, secrets ? count(secrets, "secret", "secrets") : "None", secrets > 0, problems.some((found) => found.length > 0), <Secrets problems={problems} draft={draft} given={given.given_secrets} set={set} />],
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
    ...(draft.checks === "new" ? [["Rules", ListChecks, draft.freshRules ? "Newest" : `From ${given.rules_date}`, draft.freshRules, false, (
      <div className="step-body">
        <label className="check">
          <input type="checkbox" checked={draft.freshRules} onChange={(event) => set({ freshRules: event.target.checked })} />
          <span>Load the newest rules for this scan <small>From GitHub, for the fixed checks. Leave it off for scans you want to compare.</small></span>
        </label>
        {rulesAge(given.rules_date) > OLD_RULES && <p className="hint">The built-in rules are {rulesAge(given.rules_date)} days old. An update of amberowl may bring newer ones.</p>}
      </div>
    )] satisfies Tile] : []),
    ["Skills", Sparkles, draft.skills.length ? draft.skills.length > 2 ? `${draft.skills.length} skills` : draft.skills.map(short).join(", ") : "Chosen by the agents", draft.skills.length > 0, false, <Skills draft={draft} given={given} set={set} />],
  ];
  return (
    <section className="options" aria-label="More options">
      <Tiles tiles={tiles} />
    </section>
  );
}
