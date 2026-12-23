import { useCallback, useEffect, useState } from "react";
import { ArrowLeft, Play, Plus, Power, RotateCcw } from "lucide-react";
import { Activity } from "./Activity";
import { Approvals } from "./Approvals";
import { FindingDetail, Findings, REPORT } from "./Findings";
import { Guard } from "./Guard";
import { Leads, LEADS } from "./Leads";
import { ScanNotes } from "./Notes";
import { Owl, type Mood } from "./Owl";
import { Report } from "./Report";
import { SCAN } from "./reviews";
import { Retest, RETEST } from "./Retest";
import { Runs, runStatus } from "./Runs";
import { Setup } from "./Setup";
import { SignInAgain } from "./SignIn";
import { closeRun, forgetPlan, openRun, planRun, quit, statusText, useStore, wantedRun, type Agent, type Connection, type Finding, type Plan } from "./store";

const CONNECTION: Record<Connection, string> = {
  connecting: "Connecting…",
  open: "",
  retrying: "Connection lost, trying again…",
  stopping: "Stopping the scan…",
  closing: "Closing the scan. The start page opens in a moment…",
  ended: "Scan ended. You can close this tab.",
  refused: "Not connected",
};

type Pane = "agents" | "main" | "findings";

function Tree({ agents, selected, onSelect }: { agents: Agent[]; selected?: string; onSelect: (id: string) => void }) {
  const known = new Set(agents.map((agent) => agent.id));
  const children = new Map<string, Agent[]>();
  for (const agent of agents) {
    const parent = agent.parent_id && known.has(agent.parent_id) ? agent.parent_id : "";
    children.set(parent, [...(children.get(parent) ?? []), agent]);
  }
  const branch = (parent: string) => {
    const own = children.get(parent);
    return own && (
      <ul>
        {own.map((agent) => (
          <li key={agent.id}>
            <button type="button" className="agent" aria-current={agent.id === selected} onClick={() => onSelect(agent.id)}>
              <span className={`dot ${agent.approval_pending ? "asks" : agent.status}`} />
              <span className="agent-name">{agent.name || agent.id}</span>
              <span className="agent-status">{agent.approval_pending ? "needs you" : statusText(agent)}</span>
            </button>
            {branch(agent.id)}
          </li>
        ))}
      </ul>
    );
  };
  return branch("") || <p className="empty">No agents yet.</p>;
}

export default function App() {
  const { state, agents, findings, connection, problem } = useStore();
  const [chosen, setChosen] = useState<string | null>(null);
  const [findingId, setFindingId] = useState<string | null>(null);
  const [pane, setPane] = useState<Pane>("main");
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [error, setError] = useState("");

  const all = [...agents.values()];
  const root = all.find((agent) => !agent.parent_id) ?? all[0];
  const agent = (chosen && agents.get(chosen)) || root;
  const finding = findingId ? findings.get(findingId) : undefined;
  const waiting = state?.pending_approval_count ?? 0;
  const past = state?.past;
  const needed = connection === "open" && !!state?.current_needs_you;
  const lost = connection === "open" ? state?.sign_in : null;
  const over = ["ended", "refused", "retrying", "stopping", "closing"].includes(connection) || (!!state && !["running", "setup"].includes(state.scan_state));
  const mood: Mood = waiting || lost || needed ? "alert" : over ? "asleep" : "watching";
  const cost = state?.usage?.cost;
  const setup = state?.setup;

  const selectAgent = useCallback((id: string) => {
    setChosen(id);
    setFindingId(null);
    setPane("main");
  }, []);
  const editDraft = useCallback((id: string, update: (current: string) => string) => {
    setDrafts((current) => ({ ...current, [id]: update(current[id] ?? "") }));
  }, []);
  const back = useCallback(() => setFindingId(null), []);
  const rootId = root?.id;
  const compose = useCallback((text: string) => {
    if (!rootId) return;
    editDraft(rootId, (current) => `${current ? `${current}\n` : ""}${text}`);
    selectAgent(rootId);
    setTimeout(() => document.getElementById("composer")?.focus(), 50);
  }, [rootId, editDraft, selectAgent]);
  const ask = useCallback(({ id }: Finding, note = "") => compose(`About finding ${id}: ${note}`), [compose]);
  // Another scan started before the start page could show the planned one.
  const running = !!state && !setup && !past;
  useEffect(() => { if (running) forgetPlan(); }, [running]);
  const plan = (next: Plan) => {
    if (!past) return;
    setError(state?.on_start_page ? "" : `Another scan is open. Go to Current scan and close it with New scan, then ${next === "retest" ? "re-test" : "continue"} this one.`);
    if (state?.on_start_page) void planRun(next, past);
  };
  const facts: [string, string][] = state && !setup
    ? [
        ["Scan", past || state.run],
        ["Target", state.targets.join(", ") + (state.target_count > state.targets.length ? ` and ${state.target_count - state.targets.length} more` : "")],
        ["Model", state.model],
        ["Cost", state.subscription ? "Subscription" : typeof cost === "number" ? `$${cost.toFixed(2)}` : ""],
      ]
    : [];

  return (
    <div className="shell" data-pane={pane}>
      <header className="top">
        <Owl mood={mood} />
        <div className="brand">
          <h1>amber<span>owl</span></h1>
          <p role="status">
            {CONNECTION[connection] || (waiting ? `${waiting} waiting for you` : lost ? "Paused, sign in again" : (setup ? "Set up your scan" : past ? `Earlier scan, ${runStatus(state.scan_state)}` : `Scan ${state?.scan_state ?? "starting"}`))}
          </p>
        </div>
        <dl>
          {facts.filter(([, value]) => value).map(([name, value]) => (
            <div key={name}><dt>{name}</dt><dd title={value}>{value}</dd></div>
          ))}
        </dl>
        <div className="top-actions">
          {wantedRun && (
            <button type="button" onClick={() => void openRun("")}>
              <ArrowLeft aria-hidden="true" /> {!state ? "Back" : state.run ? "Current scan" : "Start page"}
            </button>
          )}
          {connection === "open" && past && state?.unfinished && (
            <button type="button" onClick={() => plan("continue")}>
              <Play aria-hidden="true" /> Continue
            </button>
          )}
          {connection === "open" && past && findings.size > 0 && (
            <button type="button" title="Test the findings of this scan again" onClick={() => plan("retest")}>
              <RotateCcw aria-hidden="true" /> Re-test
            </button>
          )}
          {connection === "open" && <Runs />}
          {connection === "open" && state && !setup && !past && (
            <button
              type="button"
              onClick={() => {
                if (state.scan_state !== "running" || confirm("Stop this scan and set up another one? Its results are kept.")) closeRun().catch((reason: Error) => setError(reason.message));
              }}
            >
              <Plus aria-hidden="true" /> New scan
            </button>
          )}
          {connection === "open" && !past && (
            <button
              type="button"
              className="danger"
              onClick={() => {
                if (confirm(setup ? "Quit amberowl? What you typed is lost." : "Stop the scan and quit amberowl?")) quit().catch((reason: Error) => setError(reason.message));
              }}
            >
              <Power aria-hidden="true" /> Quit
            </button>
          )}
        </div>
      </header>
      <div className="notices">
        <Approvals onAgent={selectAgent} />
        {lost && <SignInAgain lost={lost} />}
        {needed && (
          <p className="doubt" role="alert">
            The current scan is waiting for you. <button type="button" className="link" onClick={() => void openRun("")}>Go there</button>
          </p>
        )}
        {/* Below the approvals, so a new message never moves their buttons. */}
        {[problem, error, state?.error].filter(Boolean).map((text) => <p key={text} className="error" role="alert">{text}</p>)}
      </div>
      {setup ? <Setup setup={setup} /> : <>
      <nav className="tabs" aria-label="Views">
        {([["agents", "Agents"], ["main", "Activity"], ["findings", `Findings ${findings.size}`]] as [Pane, string][]).map(([id, label]) => (
          <button key={id} type="button" aria-current={pane === id} onClick={() => setPane(id)}>{label}</button>
        ))}
      </nav>
      <main>
        <section className="panel agents" aria-label="Agents">
          <header><h2>Agents</h2><span className="count">{all.length}</span></header>
          <Tree agents={all} selected={findingId ? undefined : agent?.id} onSelect={selectAgent} />
        </section>
        {finding ? (
          <Guard key={finding.id} fallback={`${finding.title}\n\n${finding.description}`}>
            <FindingDetail finding={finding} onBack={back} onAsk={ask} />
          </Guard>
        ) : findingId === SCAN ? (
          <ScanNotes onBack={back} onSend={past ? undefined : compose} />
        ) : findingId === RETEST ? (
          <Retest onBack={back} onAsk={compose} onFinding={setFindingId} />
        ) : findingId === LEADS ? (
          <Leads onBack={back} onAsk={compose} />
        ) : findingId === REPORT ? (
          <Report onBack={back} />
        ) : agent ? (
          <Activity
            key={agent.id}
            agent={agent}
            draft={drafts[agent.id] ?? ""}
            setDraft={(update) => editDraft(agent.id, update)}
          />
        ) : (
          <section className="panel activity"><p className="empty">{past ? "No activity was saved for this scan." : "The owl is waking up. The first agent appears here."}</p></section>
        )}
        <Findings selected={findingId} onSelect={(id) => { setFindingId(id); setPane("main"); }} />
      </main>
      </>}
    </div>
  );
}
