import { useState } from "react";
import { ArrowLeft, ArrowRight, MessageCircleQuestion } from "lucide-react";
import { store, useStore, type Finding, type CheckRow, type RetestRow } from "./store";

/** What the middle column can show besides an agent or a finding. */
export const RETEST = "retest";

/** In the order the operator needs them. */
const OUTCOMES: [RetestRow["status"], string, string, string][] = [
  ["still_vulnerable", "Still there", "bad", "The problem was tested again and still exists."],
  ["inconclusive", "Unclear", "warn", "The re-test came to no result."],
  ["not_reproducible", "Not testable as before", "info-tone", "It could not be tested as reported, so this does not say it is fixed."],
  ["not_retested", "No result yet", "", ""],
  ["fixed", "Fixed", "ok", "The problem was tested again and is gone."],
];
const place = (status: string) => OUTCOMES.findIndex(([name]) => name === status);

/** The basic checks run the same way in both scans, so each problem has one of these. */
const COMPARED: [CheckRow["status"], string, string][] = [
  ["new", "New", "bad"],
  ["unchanged", "Unchanged", "bad"],
  ["not_compared", "Not compared", "warn"],
  ["gone", "No longer present", "info-tone"],
  ["fixed", "Fixed", "ok"],
];

function BasicChecks({ rows }: { rows: CheckRow[] }) {
  return (
    <section className="lead-group">
      <h3>Basic checks</h3>
      <p className="hint">amberowl repeated the checks of the earlier scan itself. Fixed means that the new check ran to its end and no longer sees the problem.</p>
      {COMPARED.map(([status, label, tone]) => {
        const shown = rows.filter((row) => row.status === status);
        return shown.length > 0 && (
          <details key={status} className="compared" open={status !== "not_compared"}>
            <summary><span className={`pill ${tone}`}>{label}</span> {shown.length}</summary>
            <ul>
              {shown.map(({ id, asset, check, item, reason, proven }) => (
                <li key={id}>
                  {item}
                  <small>{[check, !item.includes(asset) && asset, reason, !proven && status !== "fixed" && status !== "gone" && "not filed by the check"].filter(Boolean).join(" · ")}</small>
                </li>
              ))}
            </ul>
          </details>
        );
      })}
    </section>
  );
}

/** The finding of this scan that confirms the row; an agent may name one for other results too. */
const confirmedBy = (row: RetestRow) => (row.status === "still_vulnerable" ? row.new_report_id : "");

/** The earlier findings that a finding of this scan confirms. */
export const earlierOf = (id: string) => [...store.retest.values()].filter((row) => confirmedBy(row) === id);

function Severity({ row, now }: { row: RetestRow; now?: Finding }) {
  const before = row.severity.toLowerCase();
  return (
    <span className="finding-meta">
      <b className={before}>{before || "no severity"}</b>
      {now && now.severity !== before && <> then, <b className={now.severity}>{now.severity}</b> now</>}
      {" · "}earlier {row.id}
      {(row.endpoint || row.target) && ` · ${row.method ? `${row.method} ` : ""}${row.endpoint || row.target}`}
    </span>
  );
}

export function Retest({ onBack, onAsk, onFinding }: {
  onBack: () => void;
  onAsk: (text: string) => void;
  onFinding: (id: string) => void;
}) {
  const { retest, checks, findings } = useStore();
  const [only, setOnly] = useState<string | null>(null);
  const rows = [...retest.values()].sort((a, b) => place(a.status) - place(b.status));
  const shown = rows.filter(({ status }) => !only || status === only);
  const counts = OUTCOMES.map(([status, label]) => ({ status, label, count: rows.filter((row) => row.status === status).length }))
    .filter(({ status, count }) => count > 0 || status === only);
  const linked = new Set(rows.map(confirmedBy));
  const others = [...findings.values()].filter(({ id }) => !linked.has(id));
  return (
    <section className="panel detail" aria-label="Re-test">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
      </header>
      <div className="rows">
        <div>
          <h2 className="detail-title">Re-test</h2>
          <p className="hint">What became of the {rows.length} findings of the earlier scan. Check the evidence before you close a finding.</p>
        </div>
        <div className="outcome">
          <div className="severity-bar" aria-hidden="true">
            {counts.map(({ status, count }) => <span key={status} className={`is-${status}`} style={{ flexGrow: count }} />)}
          </div>
          <div className="actions" role="group" aria-label="Result">
            {counts.map(({ status, label, count }) => (
              <button key={status} type="button" className="chip" aria-pressed={only === status} onClick={() => setOnly(only === status ? null : status)}>{count} {label}</button>
            ))}
          </div>
        </div>
        <ul className="retest">
          {shown.map((row) => {
            const [, label, tone, meaning] = OUTCOMES[place(row.status)] ?? [row.status, row.status, "", ""];
            const now = findings.get(confirmedBy(row));
            return (
              <li key={row.id}>
                <h3>{row.title}</h3>
                <Severity row={row} now={now} />
                <p><span className={`pill ${tone}`}>{label}</span> <span className="hint">{meaning}</span></p>
                {row.evidence && <p className="evidence">{row.evidence}</p>}
                {row.status === "still_vulnerable" && !now && <p className="doubt">Not reported again in this scan yet.</p>}
                <div className="actions">
                  {now && <button type="button" className="chip" onClick={() => onFinding(now.id)}><ArrowRight aria-hidden="true" /> New finding: {now.title}</button>}
                  {!store.state?.past && (
                    <button type="button" className="chip" onClick={() => onAsk(`About the re-test of the earlier finding ${row.id}: `)}>
                      <MessageCircleQuestion aria-hidden="true" /> Ask about it<span className="sr-only">: {row.title}</span>
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
        {checks.size > 0 && !only && <BasicChecks rows={[...checks.values()]} />}
        {others.length > 0 && !only && (
          <section className="lead-group">
            <h3>Also reported in this scan</h3>
            <p className="hint">Not linked to a finding of the earlier scan. A re-test does not search for new problems, so this is no full list.</p>
            <div className="actions">
              {others.map(({ id, title }) => <button key={id} type="button" className="chip" onClick={() => onFinding(id)}>{title}</button>)}
            </div>
          </section>
        )}
      </div>
    </section>
  );
}
