import { memo, useState } from "react";
import { ArrowLeft, Download, MessageCircleQuestion, NotebookPen, Repeat2, Telescope } from "lucide-react";
import { CodeDiffBlock } from "@/components/vulnerability/CodeDiffBlock";
import { ContentSection } from "@/components/vulnerability/ContentSection";
import { PocBlock } from "@/components/vulnerability/PocBlock";
import type { VulnerabilitySeverity } from "@/types/issues";
import { isOpen, LEADS } from "./Leads";
import { ReviewBox, STATUSES } from "./Notes";
import { earlierOf, RETEST } from "./Retest";
import { reviewOf, SCAN } from "./reviews";
import { useStore, type Finding } from "./store";

/** What the middle column can show besides an agent or a finding. */
export const REPORT = "report";
const ORDER: VulnerabilitySeverity[] = ["critical", "high", "medium", "low", "info"];

function matches(finding: Finding, note: string, words: string[]) {
  if (words.length === 0) return true;
  const text = [finding.id, finding.title, finding.description, finding.target, note, ...finding.facts.map(([, value]) => value)].join("\n").toLowerCase();
  return words.every((word) => text.includes(word));
}

export function Findings({ selected, onSelect }: { selected: string | null; onSelect: (id: string) => void }) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<VulnerabilitySeverity | null>(null);
  const [status, setStatus] = useState("all");
  const { findings, leads, retest } = useStore();
  const retested = [...retest.values()].filter(({ status }) => status !== "not_retested").length;
  const openLeads = [...leads.values()].filter(isOpen).length;
  const all = [...findings.values()]
    .map((finding) => ({ finding, review: reviewOf(finding.id) }))
    .sort((a, b) => ORDER.indexOf(a.finding.severity) - ORDER.indexOf(b.finding.severity));
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = all.filter(({ finding, review }) =>
    (!severity || finding.severity === severity) &&
    (status === "all" || review.status === status) &&
    matches(finding, review.note, words)
  );
  const counts = ORDER.map((name) => ({ name, count: all.filter(({ finding }) => finding.severity === name).length }))
    .filter(({ name, count }) => count > 0 || name === severity);
  return (
    <section className="panel findings" aria-label="Findings">
      <header>
        <h2>Findings</h2>
        <span className="count" role="status">{shown.length < all.length ? `${shown.length} of ${all.length}` : all.length}</span>
        {retest.size > 0 && (
          <button type="button" className="chip" aria-pressed={selected === RETEST} onClick={() => onSelect(RETEST)}><Repeat2 aria-hidden="true" /> Re-test {retested}/{retest.size}</button>
        )}
        <button type="button" className="chip" aria-pressed={selected === LEADS} onClick={() => onSelect(LEADS)}><Telescope aria-hidden="true" /> Leads{openLeads > 0 && <b className="badge">{openLeads}<span className="sr-only"> to be checked</span></b>}</button>
        <button type="button" className="chip" aria-pressed={selected === SCAN} onClick={() => onSelect(SCAN)}><NotebookPen aria-hidden="true" /> Notes</button>
        <button type="button" className="chip" aria-pressed={selected === REPORT} onClick={() => onSelect(REPORT)}><Download aria-hidden="true" /> Report</button>
      </header>
      {all.length > 0 && (
        <div className="filters">
          <div className="severity-bar" aria-hidden="true">
            {counts.map(({ name, count }) => <span key={name} className={name} style={{ flexGrow: count }} />)}
          </div>
          <div className="actions" role="group" aria-label="Severity">
            {counts.map(({ name, count }) => (
              <button key={name} type="button" className={`chip level ${name}`} aria-pressed={severity === name} onClick={() => setSeverity(severity === name ? null : name)}>
                {count} {name}
              </button>
            ))}
          </div>
          <div className="pair">
            <input type="search" value={search} placeholder="Search" aria-label="Search findings and notes" onChange={({ target }) => setSearch(target.value)} />
            <select value={status} aria-label="Status" onChange={({ target }) => setStatus(target.value)}>
              <option value="all">Any status</option>
              {STATUSES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
        </div>
      )}
      <ul>
        {all.length === 0 && <li className="empty">No findings yet.</li>}
        {all.length > 0 && shown.length === 0 && (
          <li className="empty">
            No finding matches. <button type="button" className="link" onClick={() => { setSearch(""); setSeverity(null); setStatus("all"); }}>Show all</button>
          </li>
        )}
        {shown.map(({ finding, review }) => (
          <li key={finding.id}>
            <button type="button" className={`finding ${finding.severity} is-${review.status}`} aria-current={finding.id === selected} onClick={() => onSelect(finding.id)}>
              <span className="finding-title">{finding.title}</span>
              <span className="finding-meta">
                <b>{finding.severity}</b>
                {finding.cvss != null && ` ${finding.cvss}`}
                {finding.endpoint && ` · ${finding.method ? `${finding.method} ` : ""}${finding.endpoint}`}
              </span>
              {(review.status || review.note.trim() || earlierOf(finding.id).length > 0) && (
                <span className="finding-marks">
                  {earlierOf(finding.id).length > 0 && <span><Repeat2 aria-hidden="true" /> Still there</span>}
                  {review.status && <span className={`mark is-${review.status}`}>{STATUSES.find(([value]) => value === review.status)?.[1]}</span>}
                  {review.note.trim() && <span><NotebookPen aria-hidden="true" /> Note</span>}
                </span>
              )}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Memoized: its Markdown and highlighting must not run again for every update of the scan. */
const FindingBody = memo(function FindingBody({ finding }: { finding: Finding }) {
  const before: [string, string | null][] = [
    ["Description", finding.description],
    ["Impact", finding.impact],
    ["Technical details", finding.technical_analysis],
    ["Evidence", finding.evidence],
    ["Machine-checked evidence", finding.checked.map((line) => `- ${line}`).join("\n")],
    ["Counterevidence", finding.counterevidence],
    ["Assumptions", finding.assumptions],
    ["Why this confidence", finding.confidence_rationale],
    ["What would change the severity", finding.severity_change_conditions],
    ["Potential CVSS", finding.cvss_reasoning],
  ];
  return (
    <>
      {finding.shortened && <p className="hint">This finding is too long to show in full here. The report has all of it.</p>}
      <dl className="facts">
        {finding.facts.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}
      </dl>
      {before.map(([title, content]) => content && <ContentSection key={title} title={title} content={content} />)}
      {finding.cvss_reasons.length > 0 && (
        <details>
          <summary>How the CVSS score came about</summary>
          <dl className="facts">
            {finding.cvss_reasons.map(({ metric, value, reason }) => <div key={metric}><dt>{metric}: {value}</dt><dd>{reason}</dd></div>)}
          </dl>
        </details>
      )}
      <PocBlock description={finding.poc_description} scriptCode={finding.poc_script_code} />
      {finding.code_locations?.map((location, index) => (
        location.fix_before && location.fix_after ? (
          <CodeDiffBlock
            key={index}
            file={location.file}
            startLine={location.start_line}
            endLine={location.end_line}
            before={location.fix_before}
            after={location.fix_after}
          />
        ) : (
          <figure key={index} className="code-place">
            <figcaption>{location.file}{location.start_line ? `:${location.start_line}` : ""}{location.label ? ` · ${location.label}` : ""}</figcaption>
            {location.snippet && <pre>{location.snippet}</pre>}
          </figure>
        )
      ))}
      {finding.remediation_steps && <ContentSection title="How to fix it" content={finding.remediation_steps} />}
      {finding.fix_verification && <ContentSection title="Check of the fix" content={finding.fix_verification} />}
      {finding.more && <ContentSection content={finding.more} />}
    </>
  );
});

export function FindingDetail({ finding, onBack, onAsk }: {
  finding: Finding;
  onBack: () => void;
  onAsk: (finding: Finding, note?: string) => void;
}) {
  const earlier = earlierOf(finding.id);
  const past = !!useStore().state?.past;
  return (
    <section className="panel detail" aria-label="Finding">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
        {!past && <button type="button" className="chip" onClick={() => onAsk(finding)}><MessageCircleQuestion aria-hidden="true" /> Ask about this finding</button>}
      </header>
      <div className="rows">
        <h2 className="detail-title">{finding.title}</h2>
        <p className={`finding-meta ${finding.severity}`}>
          <b>{finding.severity}</b>{finding.cvss != null && ` ${finding.cvss}`} · {finding.id}
        </p>
        {earlier.map(({ id, title, severity }) => (
          <p key={id} className="doubt">Still there since the earlier scan: {title} ({id}{severity.toLowerCase() !== finding.severity && `, then ${severity.toLowerCase()}`})</p>
        ))}
        <ReviewBox id={finding.id} onSend={past ? undefined : (note) => onAsk(finding, note)} />
        <FindingBody finding={finding} />
      </div>
    </section>
  );
}
