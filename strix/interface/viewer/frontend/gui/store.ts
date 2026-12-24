import { useSyncExternalStore } from "react";
import { parseVulnerabilitiesJson } from "@/lib/local-run-parser";
import type { Vulnerability } from "@/types/issues";
import { dropUnsavedReviews, reviewsArrived, saveAllReviews, unsavedReviews } from "./reviews";

const PROTOCOL_VERSION = 3;
const TOKEN_KEY = "amberowl-token";
const MAX_EVENTS = 5000;
/** The server closes the connection on a longer command. */
const MAX_COMMAND = 64 * 1024;
/** A click meant for the card that was there before must never decide another request. */
export const DECIDE_DELAY = 700;

export interface Approval {
  approval_id: string;
  agent_id: string;
  agent_name: string | null;
  tool: string;
  summary: string;
  category: string | null;
  reason: string | null;
  expires_at: string | null;
  truncated: boolean;
}

/** A finding with everything the reports derive from it. */
export interface Finding extends Vulnerability {
  facts: [string, string][];
  cvss_reasons: { metric: string; value: string; reason: string }[];
  checked: string[];
  counterevidence: string;
  confidence_rationale: string;
  severity_change_conditions: string;
  fix_verification: string;
  cvss_reasoning: string;
  more: string;
  /** Something was too long to show here in full. */
  shortened: boolean;
}

/** The operator's own status and note, for a finding or the whole scan. */
export interface Review {
  id: string;
  status: "" | "confirmed" | "false_positive" | "fixed";
  note: string;
  revision: number;
}

/** What became of the coverage row that a lead opened. */
export interface FollowUp {
  row: string;
  surface: string;
  state: "open" | "closed" | "tested_again";
  outcome: string;
  evidence: string;
}

export interface AccessResult {
  identity: string;
  access: string;
  status: number | null;
  reason: string;
  replay: string;
}

interface LeadBase {
  id: string;
  request_id: string;
  method: string;
  url: string;
  note: string;
  tested_at: string;
  candidate: boolean;
  /** Rows of earlier tests that are still open although the latest result no longer shows why. */
  earlier: (FollowUp & { risk_area: string })[];
  /** The test stopped early or proved nothing, so it is no negative result. */
  unclear: boolean;
  /** Its stored result could not be read; nothing but the id and kind is there. */
  damaged?: boolean;
}

/** One request compared across identities by diff_replay. */
export interface AccessLead extends LeadBase {
  kind: "access";
  verdict: string;
  guidance: string;
  warning: string;
  anonymous: AccessResult[];
  others: AccessResult[];
  follow_up: FollowUp | null;
}

/** One request whose inputs probe_anomalies changed. */
export interface AnomalyLead extends LeadBase {
  kind: "anomaly";
  aborted: string;
  /** Inputs the test did not get to. */
  untested: string[];
  tried: number | null;
  /** All unusual answers; only the strongest are in the list. */
  total: number | null;
  anomalies: {
    point: string;
    mutation: string;
    status: number | null;
    confirmed: boolean;
    high: boolean;
    replay: string;
    signals: { signal: string; detail: string; guidance: string; follow_up: FollowUp | null }[];
  }[];
}

export type Lead = AccessLead | AnomalyLead;

/** What a re-test found out about one finding of the earlier run. */
export interface RetestRow {
  id: string;
  title: string;
  severity: string;
  method: string;
  endpoint: string;
  target: string;
  status: "fixed" | "still_vulnerable" | "not_reproducible" | "inconclusive" | "not_retested";
  evidence: string;
  /** The finding of this run that confirms it. */
  new_report_id: string;
  recorded_at: string;
}

/** One problem of the basic checks, compared with the earlier run. */
export interface CheckRow {
  id: string;
  kind: "check";
  asset: string;
  check: string;
  item: string;
  status: "unchanged" | "new" | "not_compared" | "gone" | "fixed";
  reason: string;
  /** The template that proves it. Empty: an agent has to confirm it. */
  proven: string;
}

export interface ReportRequest {
  format: "html" | "pdf" | "docx";
  include_notes: boolean;
  encrypt: boolean;
  template: string;
}

export interface ReportFile {
  url: string;
  name: string;
  password: string;
  incomplete: string[];
  /** What the user should know about the Word template, such as unknown fields. */
  warnings: string[];
}

export interface ScanState {
  /** The folder of the scans, or nothing after someone removed it. */
  working_dir: string;
  scan_state: string;
  targets: string[];
  target_count: number;
  model: string;
  subscription: boolean;
  usage: { cost?: number; total_tokens?: number };
  error: string | null;
  pending_approvals: Approval[];
  pending_approval_count: number;
  approval_on_timeout: string;
  /** Someone quit, here or with Ctrl-C in the terminal. */
  stopping: boolean;
  /** Why the operator's notes could not be read. */
  review_error: string;
  /** Only there while the scan waits for a new sign-in to the model provider. */
  sign_in: LostSignIn | null;
  /** Only there until the scan starts. */
  setup?: SetupState;
  /** Name of the scan that amberowl runs now, empty on the start page. */
  run: string;
  /** Name of the earlier scan this tab shows instead. */
  past?: string;
  /** The current scan waits for an approval or a sign-in while this tab shows another one. */
  current_needs_you?: boolean;
  /** Only with `past`: that scan can go on, once no other one runs. */
  unfinished?: boolean;
  on_start_page?: boolean;
}

/** One stored scan of the current folder. */
export interface RunSummary {
  name: string;
  target: string;
  title: string;
  started_at: string;
  status: string;
  findings: number;
  current: boolean;
}

export interface ModelConnection {
  model: string;
  api_base: string;
  aws_profile: string;
  aws_region: string;
}

export type Service = "aws" | "chatgpt";

/** Where to confirm a running sign-in. */
export interface SignInPlace {
  url: string;
  code: string;
}

export interface LostSignIn {
  service: Service;
  aws_profile: string;
  signing_in: boolean;
  sign_in: SignInPlace | null;
  error: string;
}

export interface SetupState {
  phase: "idle" | "connecting" | "listing" | "signing_in" | "signing_out" | "launching";
  error: string;
  /** The step the error belongs to. */
  failed_step: "" | SetupState["phase"];
  /** The connection the scan will use. */
  verified: ModelConnection | null;
  /** The latest question to a model; `answer` is missing until it answers. */
  test: { model: string; question: string; answer?: string; seconds?: number } | null;
  offered: { aws_profile: string; aws_region: string; models: { id: string; name: string; tools: boolean }[] } | null;
  sign_in: SignInPlace | null;
  signed_in: "" | Service;
  /** What the latest sign-out did. */
  signed_out: string;
  /** The server knows a key for the current connection. */
  has_key: boolean;
  /** Null until this page signed in or out. */
  chatgpt_signed_in: boolean | null;
}

export interface Defaults extends ModelConnection {
  chatgpt_signed_in: boolean;
  aws_profiles: { name: string; region: string; sso: boolean }[];
  targets: string[];
  brief: string;
  /** Length of a brief from the command line that is too long to edit here. */
  long_brief: number;
  scan_mode: string;
  max_budget_usd: number | null;
  hard_scope: boolean;
  scope_allow: string[];
  scope_passage: string[];
  /** Test accounts from --auth-profile. */
  given_profiles: { name: string; role: string }[];
  options: GivenOptions;
}

/** What the command line set for the small tiles, and what can be chosen there. */
export interface GivenOptions {
  rate_limit: number | null;
  report_language: string;
  cvss_version: string;
  check_plan: string;
  fresh_rules: boolean;
  /** What differs from the depth. All ports are ports: "all". */
  check_levels: Record<string, string>;
  /** The values of every depth. */
  level_presets: Record<string, Record<string, string>>;
  /** The day of the rules in the sandbox image, like 2026-12-23. */
  rules_date: string;
  /** The first one is the default. */
  cvss_versions: string[];
  scope_mode: "auto" | "diff" | "full";
  diff_base: string;
  skills: string[];
  available_skills: { name: string; description: string }[];
  given_files: string[];
  /** Names only. */
  given_secrets: string[];
}

export interface SentOptions {
  rate_limit: number | null;
  report_language: string;
  cvss_version: string;
  check_plan: string;
  fresh_rules: boolean;
  check_levels: Record<string, string>;
  files: string[];
  secrets: { name: string; value: string }[];
  scope_mode: GivenOptions["scope_mode"];
  diff_base: string;
  skills: string[];
}

/** A test account as typed. Headers and cookies are lines. */
export interface Account {
  name: string;
  role: string;
  login_url: string;
  username: string;
  password: string;
  totp_secret: string;
  headers: string;
  cookies: string;
  notes: string;
  session_check_url: string;
  session_check_contains: string;
}

export interface Launch extends SentOptions {
  /** Empty: named after the target. */
  name: string;
  /** Name of the earlier scan whose findings are re-tested, or empty. */
  retest: string;
  /** Stands for the findings that this page showed. */
  retest_digest: string;
  /** The one the page shows: another tab may have changed it since. */
  folder: string;
  /** Must be the tested one: another tab may have tested a different model since. */
  connection: ModelConnection;
  targets: string[];
  hard_scope: boolean;
  scope_allow: string[];
  scope_passage: string[];
  auth_profiles: Account[];
  brief: string | null;
  scan_mode: string;
  max_budget_usd: number | null;
}

/** A stored scan that goes on, with everything it brings along itself. */
export interface Continued {
  folder: string;
  resume: string;
  connection: ModelConnection;
  max_budget_usd: number | null;
}

/** The findings of an earlier scan to test again, and what the page takes over from it. */
export interface RetestScan {
  name: string;
  folder: string;
  findings: { id: string; title: string; severity?: string; method?: string; endpoint?: string; target?: string; cwe?: string; cve?: string }[];
  digest: string;
  /** The earlier scan ran the basic checks, so they run again and are compared. */
  has_checks: boolean;
  targets: string[];
  hard_scope: boolean;
  scope_allow: string[];
  scope_passage: string[];
  rate_limit: number | null;
  had_accounts: boolean;
  had_secrets: boolean;
}

/** What someone has to see before a stored scan goes on. */
export interface StoredScan {
  name: string;
  folder: string;
  targets: string[];
  folders: string[];
  files: string[];
  accounts: string[];
  secrets: string[];
  hard_scope: boolean;
  scope_allow: string[];
  scope_passage: string[];
  scan_mode: string;
  brief: string;
  spent: number;
  rate_limit: number | null;
}

export interface Agent {
  id: string;
  name?: string;
  model?: string;
  parent_id: string | null;
  status: string;
  error_message?: string;
  approval_pending: boolean;
}

export interface ScanEvent {
  id: string;
  type: "chat" | "tool";
  agent_id: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export type Connection = "connecting" | "open" | "retrying" | "stopping" | "closing" | "ended" | "refused";

interface Operation {
  op: "upsert" | "delete";
  id?: string;
  item?: { id: string };
}

type Answer = { resolve: (result: unknown) => void; reject: (error: Error) => void };

export const store = {
  connection: "connecting" as Connection,
  problem: "",
  state: null as ScanState | null,
  agents: new Map<string, Agent>(),
  findings: new Map<string, Finding>(),
  reviews: new Map<string, Review>(),
  leads: new Map<string, Lead>(),
  /** Empty unless this scan re-tests an earlier one. */
  retest: new Map<string, RetestRow>(),
  checks: new Map<string, CheckRow>(),
  /** Approvals this tab has answered and the server has not confirmed yet. */
  answered: new Set<string>(),
  decideFrom: 0,
  /** Something was typed on the start page. */
  typed: false,
};

/** The earlier scan that the address asks for. */
export const wantedRun = new URLSearchParams(location.hash.slice(1)).get("run") ?? "";

let socket: WebSocket | null = null;
let nextRequest = 1;
let retryDelay = 1000;
let failures = 0;
let version = 0;
let frame = 0;
const answers = new Map<string, Answer>();
const listeners = new Set<() => void>();
const events = new Map<string, ScanEvent>();
const byAgent = new Map<string, Map<string, ScanEvent>>();
const sorted = new Map<string, ScanEvent[]>();
const NO_EVENTS: ScanEvent[] = [];

const addressOf = (run: string) => (run ? `/#run=${encodeURIComponent(run)}` : "/");

/** Repaint at most once per frame, however fast updates come in. */
export function changed() {
  if (frame) return;
  frame = requestAnimationFrame(() => {
    frame = 0;
    version += 1;
    for (const listener of listeners) listener();
  });
}

export function useStore() {
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => version
  );
  return store;
}

/** Agents park the same way for a used-up budget and for a lost sign-in. */
export const needsSignIn = (agent: Agent) => agent.status === "budget_paused" && !!store.state?.sign_in;
export const statusText = (agent: Agent) => (needsSignIn(agent) ? "needs sign-in" : agent.status.replaceAll("_", " "));

const sequence = (id: string) => Number(id.slice(id.lastIndexOf("_") + 1)) || 0;

export function eventsOf(agentId: string): ScanEvent[] {
  const known = sorted.get(agentId);
  if (known) return known;
  const own = byAgent.get(agentId);
  if (!own) return NO_EVENTS;
  const list = [...own.values()].sort((a, b) => sequence(a.id) - sequence(b.id));
  sorted.set(agentId, list);
  return list;
}

function forget(event: ScanEvent) {
  events.delete(event.id);
  byAgent.get(event.agent_id)?.delete(event.id);
  sorted.delete(event.agent_id);
}

function applyEvents(operations: Operation[], reset: boolean) {
  if (reset) {
    events.clear();
    byAgent.clear();
    sorted.clear();
  }
  for (const { item } of operations) {
    const event = item as ScanEvent;
    event.data ??= {}; // left out when an event is too big to send
    events.set(event.id, event);
    let own = byAgent.get(event.agent_id);
    if (!own) byAgent.set(event.agent_id, (own = new Map()));
    own.set(event.id, event);
    sorted.delete(event.agent_id);
  }
  if (events.size > MAX_EVENTS + 500) {
    const oldest = [...events.values()].sort((a, b) => sequence(a.id) - sequence(b.id));
    oldest.slice(0, events.size - MAX_EVENTS).forEach(forget);
  }
}

function toFinding(item: { id: string }): Finding {
  const raw = item as Record<string, any>;
  const text = (name: string) => (typeof raw[name] === "string" ? raw[name] : "");
  return {
    ...parseVulnerabilitiesJson(JSON.stringify([raw]))[0],
    facts: raw.facts ?? [],
    cvss_reasons: raw.cvss_reasons ?? [],
    checked: raw.checked ?? [],
    counterevidence: text("counterevidence"),
    confidence_rationale: text("confidence_rationale"),
    severity_change_conditions: text("severity_change_conditions"),
    fix_verification: text("fix_verification"),
    cvss_reasoning: raw.dependency_metadata?.contextual_cvss_reasoning ?? "",
    more: text("more"),
    shortened:
      raw.projection_truncated === true ||
      raw.details_missing === true ||
      JSON.stringify(raw).includes("omitted from terminal projection"),
  };
}

function applyItems(name: string, payload: { cursor: number; items?: { id: string }[]; operations?: Operation[] }) {
  const put = (item: { id: string }) => {
    if (name === "agents") store.agents.set(item.id, item as Agent);
    else if (name === "reviews") store.reviews.set(item.id, item as Review);
    else if (name === "leads") store.leads.set(item.id, item as Lead);
    else if (name === "retest" && "kind" in item) store.checks.set(item.id, item as CheckRow);
    else if (name === "retest") store.retest.set(item.id, item as RetestRow);
    else store.findings.set(item.id, toFinding(item));
  };
  const target: Map<string, unknown> =
    name === "agents" ? store.agents : name === "reviews" ? store.reviews : name === "leads" ? store.leads : name === "retest" ? store.retest : store.findings;
  if (payload.items) {
    if (payload.cursor === 0) {
      target.clear();
      if (name === "retest") store.checks.clear();
    }
    payload.items.forEach(put);
  }
  for (const { op, id, item } of payload.operations ?? []) {
    if (op === "delete") {
      target.delete(id!);
      if (name === "retest") store.checks.delete(id!);
    }
    else put(item!);
  }
  if (name === "reviews") reviewsArrived();
}

const cards = (state: ScanState | null) =>
  (state?.pending_approvals ?? []).map((item) => `${item.approval_id}:${item.truncated}`).join(" ");

function applyState(state: ScanState) {
  if (cards(state) !== cards(store.state)) {
    holdDecisions();
    const waiting = new Set(state.pending_approvals.map((item) => item.approval_id));
    for (const id of store.answered) if (!waiting.has(id)) store.answered.delete(id);
  }
  store.state = state;
  if (state.stopping && store.connection === "open") store.connection = "stopping";
  const count = state.pending_approval_count;
  document.title = count ? `(${count}) Approval needed · amberowl` : state.sign_in ? "Sign-in needed · amberowl" : state.current_needs_you ? "The current scan needs you · amberowl" : state.past ? `${state.past} · amberowl` : "amberowl";
}

function receive({ type, payload, request_id }: { type: string; payload: any; request_id?: string }) {
  if (type === "hello") {
    // Another process answers now. Start over, so that nothing of the last scan stays.
    if (store.connection === "closing") return location.reload();
    retryDelay = 1000;
    store.connection = "open";
    store.problem = "";
  } else if (type === "state") {
    applyState(payload.state);
  } else if (type.startsWith("collection_")) {
    if (payload.collection === "events") applyEvents(payload.operations, payload.reset === true);
    else applyItems(payload.collection, payload);
  } else if (type === "command_result" && request_id) {
    const answer = answers.get(request_id);
    answers.delete(request_id);
    if (payload.ok) answer?.resolve(payload.result);
    else answer?.reject(new Error(payload.error.message));
  }
  changed();
}

function send(type: string, payload: object): Promise<unknown> {
  return new Promise((resolve, reject) => {
    if (socket?.readyState !== WebSocket.OPEN) {
      reject(new Error("Not connected to the scan"));
      return;
    }
    const request_id = String(nextRequest++);
    const text = JSON.stringify({ version: PROTOCOL_VERSION, type, request_id, payload });
    if (new Blob([text]).size > MAX_COMMAND) {
      reject(new Error("Too long to send. Shorten the text."));
      return;
    }
    answers.set(request_id, { resolve, reject });
    socket.send(text);
  });
}

export const sendMessage = (agent_id: string, message: string) =>
  send("agent.send_message", { agent_id, message });

export const stopAgent = (agent_id: string) => send("agent.stop", { agent_id });

export const setupDefaults = () => send("setup.defaults", {}) as Promise<Defaults>;
/** What the start page still needs. Values of passwords and secrets stay in the page. */
export interface StartCheck {
  tested: boolean;
  budget_ok: boolean;
  rate_ok: boolean;
  /** Problems of each account and each secret, in their order. */
  accounts: string[][];
  secrets: string[][];
  missing: string[];
}
export interface StartQuestion {
  connection: ModelConnection;
  key_typed: boolean;
  budget: string;
  stored: boolean;
  spent: number;
  targets: string[];
  rate_limit: string;
  accounts: { name: string; session_check_url: string; session_check_contains: string; has_secret: boolean; padded: boolean }[];
  secrets: { name: string; has_value: boolean; padded: boolean }[];
}
export const checkStart = (question: StartQuestion) => send("setup.check", question) as Promise<StartCheck>;
export const connectModel = (connection: ModelConnection & { api_key: string }) => send("setup.connect", connection);
export const listModels = (connection: ModelConnection & { api_key: string }) => send("setup.list_models", connection);
export const signIn = (service: Service, aws_profile = "", device_code = false) => send("setup.sign_in", { service, aws_profile, device_code });
export const signOut = (service: Service | "key", aws_profile = "") => send("setup.sign_out", { service, aws_profile });
export const cancelStep = () => send("setup.cancel", {});
export const signInAgain = (device_code = false) => send("signin.start", { device_code });
export const cancelSignIn = () => send("signin.cancel", {});
export const resumeAfterSignIn = () => send("signin.resume", {});
export const launch = (scan: Launch | Continued) => send("setup.launch", scan);

export const storedScan = (name: string) => send("setup.stored_scan", { name }) as Promise<StoredScan>;
export const retestScan = (name: string) => send("setup.retest_scan", { name }) as Promise<RetestScan>;

/** The folders inside one, and how many scans are stored there. */
export interface FolderList {
  folder: string;
  parent: string;
  folders: { name: string; path: string }[];
  total: number;
}
/** The folder of the scans also says how many it has. */
export interface ScanFolderList extends FolderList {
  scans: number;
}
export interface TemplateList extends FolderList {
  templates: { name: string; path: string }[];
  /** The template of the latest report, if it is still there. */
  last: string;
}
export const listFolders = (path: string) => send("folder.list", { path }) as Promise<ScanFolderList>;
export const listTemplates = (path: string) => send("report.templates", { path }) as Promise<TemplateList>;
export const openFolder = (path: string, new_folder = "") => send("folder.open", { path, new_folder });

export const listRuns = () => send("runs.list", {}) as Promise<{ folder: string; total: number; runs: RunSummary[] }>;

export const saveReview = (review: Review) => send("review.save", review) as Promise<Review>;
export const buildReport = (request: ReportRequest) => send("report.export", request) as Promise<ReportFile>;

const notesAreSafe = async (action: string) => {
  await saveAllReviews();
  return !unsavedReviews() || confirm(`Some notes could not be saved. ${action} and lose them?`);
};

/** Show an earlier scan, or with an empty name what amberowl runs now. */
export async function openRun(name: string, before = () => {}) {
  if (name === wantedRun) return;
  if (store.typed && store.state?.setup && !confirm("Open this scan? What you typed on the start page is lost.")) return;
  if (!(await notesAreSafe("Leave this scan"))) return;
  before();
  dropUnsavedReviews(); // or the browser would ask a second time
  // Not a step in the history: going back would skip these questions.
  history.replaceState(null, "", addressOf(name));
  location.reload();
}

/** What the start page does with an earlier scan after the page has loaded again. */
export type Plan = "continue" | "retest";
const PLANS: Plan[] = ["continue", "retest"];
const planKey = (plan: Plan) => `amberowl-${plan}`;
export function planned(): { plan: Plan; name: string } | null {
  for (const plan of PLANS) {
    const name = sessionStorage.getItem(planKey(plan));
    if (name) return { plan, name };
  }
  return null;
}
export const forgetPlan = () => PLANS.forEach((plan) => sessionStorage.removeItem(planKey(plan)));

/** Go to the start page, to continue an earlier scan or to test its findings again. */
export const planRun = (plan: Plan, name: string) => openRun("", () => {
  forgetPlan();
  sessionStorage.setItem(planKey(plan), name);
});

/** End this scan and come back to the start page. */
export async function closeRun() {
  if (!(await notesAreSafe("Close the scan"))) return;
  await send("run.close", {});
}

export async function quit() {
  if (!(await notesAreSafe("Quit"))) return;
  await send("app.quit", {});
  store.connection = "stopping";
  changed();
}

/** Another card takes the place of the current one, so its buttons have to wait. */
export function holdDecisions() {
  store.decideFrom = performance.now() + DECIDE_DELAY;
  setTimeout(changed, DECIDE_DELAY + 20);
}

export const mayDecide = () => performance.now() >= store.decideFrom;

export async function decide(approval: Approval, approved: boolean, note = "") {
  if (!mayDecide() || (approved && approval.truncated)) return;
  store.answered.add(approval.approval_id);
  changed();
  try {
    await send("approval.decide", {
      approval_id: approval.approval_id,
      approved,
      ...(note ? { note } : {}),
    });
  } catch (error) {
    store.answered.delete(approval.approval_id);
    changed();
    throw error;
  }
}

function takeToken(): string | null {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
    history.replaceState(null, "", addressOf(wantedRun));
  }
  return sessionStorage.getItem(TOKEN_KEY);
}

function closed(code: number) {
  for (const answer of answers.values()) answer.reject(new Error("Connection to the scan was lost"));
  answers.clear();
  store.answered.clear();
  if (store.state) applyState({ ...store.state, pending_approvals: [], pending_approval_count: 0 });
  if (code === 4410 || (store.connection === "closing" && failures < 10)) {
    // The port stays taken in between, so a refused connection means that nobody comes back.
    failures = code === 4410 ? 0 : failures + 1;
    store.connection = "closing";
    setTimeout(connect, 300);
  } else if (store.connection === "closing") {
    store.connection = "ended";
    store.problem = "The next scan could not be set up. The terminal shows the reason.";
  } else if (store.connection === "stopping" || code === 1001) {
    store.connection = "ended";
  } else if (code === 4401) {
    sessionStorage.removeItem(TOKEN_KEY);
    store.connection = "refused";
    store.problem = "This link is no longer valid. Open the one printed in the terminal.";
  } else if (code === 4404) {
    store.connection = "refused";
    store.problem = `The scan ${wantedRun} is not in this folder, or its files cannot be read.`;
  } else if (code === 4429) {
    store.connection = "refused";
    store.problem = "Too many tabs are open. Close one and reload.";
  } else {
    store.connection = "retrying";
    setTimeout(connect, retryDelay);
    retryDelay = Math.min(retryDelay * 2, 15000);
  }
  changed();
}

export function connect() {
  const token = takeToken();
  if (!token) {
    store.connection = "refused";
    store.problem = "Open the link printed in the terminal to connect.";
    changed();
    return;
  }
  socket = new WebSocket(`ws://${location.host}/ws`);
  socket.addEventListener("open", () => socket?.send(JSON.stringify({ token, run: wantedRun })));
  socket.addEventListener("message", (event) => receive(JSON.parse(event.data)));
  socket.addEventListener("close", (event) => closed(event.code));
}
