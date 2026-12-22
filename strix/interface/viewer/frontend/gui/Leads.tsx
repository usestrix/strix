import { memo, useState, type ReactNode } from "react";
import { ArrowLeft, ChevronRight, MessageCircleQuestion } from "lucide-react";
import { store, useStore, type AccessLead, type AccessResult, type AnomalyLead, type FollowUp, type Lead } from "./store";

/** What the middle column can show besides an agent or a finding. */
export const LEADS = "leads";

/** Colour and words for what another identity got. Red only where it is most likely wrong. */
const ACCESS: Record<string, [string, string]> = {
  same_data: ["Same data", "bad"],
  partial_overlap: ["Part of the data", "warn"],
  inconclusive: ["Unclear", ""],
  error: ["Server error", ""],
  different_data: ["Other data", "ok"],
  denied: ["Denied", "ok"],
};
const WORST = Object.keys(ACCESS);
const VERDICTS: Record<string, string> = {
  other_identity_gets_owner_data: "Another login gets the owner's data",
  same_data_without_login: "Same data without login",
  partial_owner_data: "Part of the owner's data gets out",
  enforced: "Access is denied",
  scoped_to_caller: "Everyone gets their own data",
  public: "Needs no login",
  inconclusive: "Unclear",
};
const SIGNALS: Record<string, string> = {
  server_error: "Server error",
  error_signature: "Error text from a database, template or parser",
  template_evaluated: "Template was evaluated",
  duplicate_last_wins: "Second value of a doubled parameter wins",
  normalized_echo: "Text was changed to a lookalike",
  negative_accepted: "Negative number was accepted",
  verbose_validation: "Validation error tells too much",
  shape_change: "Answer has other fields",
  status_change: "Other status",
};

const words = (text: string) => text.replaceAll("_", " ");
const looksOpen = (followUp: FollowUp | null) => !!followUp && followUp.state !== "closed";
const followUps = (lead: Lead) =>
  lead.kind === "access" ? [lead.follow_up] : lead.anomalies.flatMap(({ signals }) => signals.map(({ follow_up }) => follow_up));

/** Counts damaged leads and those no coverage row follows, so that they are never missed. */
export function isOpen(lead: Lead) {
  if (lead.damaged || lead.earlier.length > 0) return true;
  const rows = followUps(lead);
  return rows.some(looksOpen) || (lead.candidate && rows.every((row) => !row));
}
const isShown = (lead: Lead) => !!lead.damaged || lead.candidate;

const worst = (results: AccessResult[]) =>
  [...results].sort((a, b) => WORST.indexOf(a.access) - WORST.indexOf(b.access))[0];

function AccessCell({ results, lead }: { results: AccessResult[]; lead: AccessLead }) {
  if (results.length === 0) return <span className="hint">Not tested</span>;
  const { access } = worst(results);
  const [label, tone] = ACCESS[access] ?? [words(access), ""];
  const same = results.filter((result) => result.access === access).length;
  // No alarm for a public page or a replay that still acted as the owner, no all-clear without proof.
  const isPublic = lead.anonymous.some((result) => result.access === "same_data");
  const shade = tone === "bad" && (isPublic || lead.warning) ? "warn" : tone === "ok" && (lead.unclear || lead.warning) ? "" : tone;
  return <span className={`pill ${shade}`}>{label}{results.length > 1 && ` (${same} of ${results.length})`}</span>;
}

function FollowUpMark({ followUp }: { followUp: FollowUp | null }) {
  if (!followUp) return <span className="hint">Not tracked</span>;
  if (followUp.state === "open") return <span className="pill warn">To be checked</span>;
  if (followUp.state === "tested_again") return <span className="pill warn">Tested again since it was closed</span>;
  return <span className="pill">{followUp.outcome === "reported" ? "Reported" : `Closed: ${words(followUp.outcome)}`}</span>;
}

function FollowUpText({ followUp }: { followUp: FollowUp | null }) {
  if (!followUp?.evidence) return null;
  return <p className="reason"><b>Follow-up for {followUp.surface}:</b> {followUp.evidence}</p>;
}

function Earlier({ lead, tool, onAsk }: { lead: Lead; tool: string; onAsk: (text: string) => void }) {
  return lead.earlier.map((followUp) => (
    <div key={followUp.row} className="signal">
      <p className="doubt">An earlier test of this request is still to be checked. The latest one no longer shows it.</p>
      <p className="reason"><b>{followUp.risk_area}:</b> {followUp.evidence}</p>
      <div className="actions">
        <AskButton about={`request ${lead.request_id}, earlier test`} onClick={() => onAsk(request(tool, lead.request_id, "earlier test", followUp))} />
      </div>
    </div>
  ));
}

function AskButton({ about, onClick }: { about: string; onClick: () => void }) {
  // No agent of an earlier scan is there to answer.
  if (store.state?.past) return null;
  return <button type="button" className="chip" onClick={onClick}><MessageCircleQuestion aria-hidden="true" /> Ask an agent to check<span className="sr-only"> {about}</span></button>;
}

/**
 * Only our own words and ids: an address or an answer of the target could carry
 * instructions, and the agent takes this message as coming from the operator.
 */
const request = (tool: string, id: string, what: string, followUp: FollowUp | null) =>
  `Check the ${tool} lead on request ${id} (${what}${followUp ? `, coverage entry ${followUp.row}` : ""}). ` +
  "Confirm it and report it, or close it with the reason.";

/** Memoized like the cards: a busy scan updates the page many times a second. */
const AccessRow = memo(function AccessRow({ lead, onAsk }: { lead: AccessLead; onAsk: (text: string) => void }) {
  const [open, setOpen] = useState(false);
  const verdict = VERDICTS[lead.verdict] ?? words(lead.verdict);
  const results = [...lead.anonymous, ...lead.others];
  return (
    <>
      <tr className={open ? "is-open" : undefined}>
        <th scope="row">
          <button type="button" className="expand" aria-expanded={open} onClick={() => setOpen(!open)}>
            <ChevronRight aria-hidden="true" /> <span>
              <b>{lead.method}</b> {lead.url}
              {lead.warning && <span className="doubt">May still act as the owner</span>}
              {lead.unclear && <span className="doubt">Proves nothing yet</span>}
            </span>
          </button>
        </th>
        <td><AccessCell results={lead.anonymous} lead={lead} /></td>
        <td><AccessCell results={lead.others} lead={lead} /></td>
        <td>{lead.earlier.length > 0 ? <span className="pill warn">Earlier test to be checked</span> : <FollowUpMark followUp={lead.follow_up} />}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4}>
            <div className="lead-detail">
              <p><b>{verdict}.</b> {lead.guidance}</p>
              {[lead.warning, lead.note].filter(Boolean).map((text) => <p key={text} className="reason">{text}</p>)}
              {results.length > 0 && (
                <ul>
                  {results.map((result, index) => (
                    <li key={index}>
                      <b>{result.identity === "anonymous" ? "Without login" : `Login of request ${result.identity.replace("req:", "")}`}</b>
                      {": "}{(ACCESS[result.access]?.[0] ?? words(result.access)).toLowerCase()}
                      {result.status != null && `, status ${result.status}`}
                      {result.reason && `, ${result.reason}`}
                      {result.replay && ` (sent as request ${result.replay})`}
                    </li>
                  ))}
                </ul>
              )}
              <FollowUpText followUp={lead.follow_up} />
              <Earlier lead={lead} tool="diff_replay" onAsk={onAsk} />
              <div className="actions">
                {lead.earlier.length === 0 && <AskButton about={`request ${lead.request_id}`} onClick={() => onAsk(request("diff_replay", lead.request_id, `verdict ${lead.verdict}`, lead.follow_up))} />}
                <span className="hint">Request {lead.request_id}, tested {lead.tested_at}</span>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
});

const AnomalyCard = memo(function AnomalyCard({ lead, all, onAsk }: { lead: AnomalyLead; all: boolean; onAsk: (text: string) => void }) {
  const shown = lead.anomalies.filter(({ confirmed }) => all || confirmed);
  return (
    <article className="lead">
      <h4><b>{lead.method}</b> {lead.url}</h4>
      {lead.aborted && <p className="doubt">The test stopped early: {words(lead.aborted)}. {lead.note}</p>}
      {lead.untested.length > 0 && <p className="doubt">Not tested in full: {lead.untested.join(", ")}</p>}
      {all && lead.total != null && lead.total > lead.anomalies.length && <p className="hint">The {lead.anomalies.length} strongest of {lead.total} are shown.</p>}
      <Earlier lead={lead} tool="probe_anomalies" onAsk={onAsk} />
      {shown.length === 0 && !lead.unclear && <p className="hint">Nothing unusual{lead.tried ? ` in ${lead.tried} changed requests` : ""}.</p>}
      {shown.map((anomaly, index) => (
        <div key={index} className="anomaly">
          <p>
            <code>{anomaly.point}</code> changed with <b>{words(anomaly.mutation)}</b>
            {anomaly.status != null && <>, status {anomaly.status}</>}{" "}
            <span className={`pill ${anomaly.confirmed ? "bad" : ""}`}>{anomaly.confirmed ? "Repeated" : anomaly.high ? "Seen once" : "Weak sign"}</span>
          </p>
          {anomaly.signals.map(({ signal, detail, guidance, follow_up }) => (
            <div key={signal} className="signal">
              <p><b>{SIGNALS[signal] ?? words(signal)}</b>{detail && `: ${detail}`}</p>
              {guidance && <p className="reason">{guidance}</p>}
              <FollowUpText followUp={follow_up} />
              <div className="actions">
                <FollowUpMark followUp={follow_up} />
                <AskButton about={`request ${lead.request_id}, ${words(signal)}`} onClick={() => onAsk(request("probe_anomalies", lead.request_id, `signal ${signal}`, follow_up))} />
              </div>
            </div>
          ))}
        </div>
      ))}
      <p className="hint">Request {lead.request_id}, tested {lead.tested_at}</p>
    </article>
  );
});

function Group({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return <section className="lead-group"><h3>{title}</h3><p className="hint">{hint}</p>{children}</section>;
}

export function Leads({ onBack, onAsk }: { onBack: () => void; onAsk: (text: string) => void }) {
  const [all, setAll] = useState(false);
  const known = [...useStore().leads.values()];
  // What still needs a look comes first, then the newest.
  const shown = known
    .filter((lead) => all || isShown(lead))
    .sort((a, b) => Number(isOpen(b)) - Number(isOpen(a)) || (b.tested_at ?? "").localeCompare(a.tested_at ?? ""));
  const damaged = shown.filter((lead) => lead.damaged);
  const access = shown.filter((lead): lead is AccessLead => !lead.damaged && lead.kind === "access");
  const anomalies = shown.filter((lead): lead is AnomalyLead => !lead.damaged && lead.kind === "anomaly");
  const hidden = known.filter((lead) => !isShown(lead));
  const weak = known.some((lead) => !lead.damaged && lead.kind === "anomaly" && isShown(lead) && lead.anomalies.some(({ confirmed }) => !confirmed));
  const unclear = hidden.filter((lead) => lead.unclear).length;
  return (
    <section className="panel detail" aria-label="Leads">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
        {(hidden.length > 0 || weak) && (
          <button type="button" className="chip" aria-pressed={all} onClick={() => setAll(!all)}>{hidden.length > 0 ? `Show ${hidden.length} without a lead` : "Show weak signs"}</button>
        )}
      </header>
      <div className="rows">
        <div>
          <h2 className="detail-title">Leads</h2>
          <p className="hint">What the agents noticed when comparing answers. A lead is not a finding until an agent has confirmed it.</p>
        </div>
        {damaged.length > 0 && <p className="error">Could not read the results for {damaged.map(({ id }) => id).join(", ")}.</p>}
        {unclear > 0 && !all && (
          <p className="doubt">{unclear === 1 ? "1 test without a lead" : `${unclear} tests without a lead`} stopped early or stayed unclear. That is no negative result.</p>
        )}
        {shown.length === 0 && (
          <p className="hint">{known.length ? "No leads in the requests tested so far." : "Nothing here yet. Leads appear when an agent repeats a request with another login or with changed input."}</p>
        )}
        {access.length > 0 && (
          <Group title="Who gets the owner's data?" hint="Requests were sent again as someone else. The columns show what was really tried.">
            <div className="table-scroll" role="region" aria-label="Access comparison" tabIndex={0}>
              <table className="matrix">
                <thead><tr><th scope="col">Request</th><th scope="col">Without login</th><th scope="col">Other logins</th><th scope="col">Follow-up</th></tr></thead>
                <tbody>{access.map((lead) => <AccessRow key={lead.id} lead={lead} onAsk={onAsk} />)}</tbody>
              </table>
            </div>
          </Group>
        )}
        {anomalies.length > 0 && (
          <Group title="Unusual answers" hint="One input was changed at a time and the answer compared with the normal one.">
            {anomalies.map((lead) => <AnomalyCard key={lead.id} lead={lead} all={all} onAsk={onAsk} />)}
          </Group>
        )}
      </div>
    </section>
  );
}
