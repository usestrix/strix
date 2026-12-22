import { memo } from "react";
import { ArrowLeft, MessageCircleQuestion } from "lucide-react";
import { CodeDiffBlock } from "@/components/vulnerability/CodeDiffBlock";
import { ContentSection } from "@/components/vulnerability/ContentSection";
import { PocBlock } from "@/components/vulnerability/PocBlock";
import type { Vulnerability, VulnerabilitySeverity } from "@/types/issues";
import { useStore } from "./store";

const ORDER: VulnerabilitySeverity[] = ["critical", "high", "medium", "low", "info"];

export function Findings({ selected, onSelect }: { selected: string | null; onSelect: (id: string) => void }) {
  const findings = [...useStore().findings.values()].sort(
    (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)
  );
  const counts = ORDER.map((severity) => ({
    severity,
    count: findings.filter((finding) => finding.severity === severity).length,
  })).filter(({ count }) => count > 0);
  return (
    <section className="panel findings" aria-label="Findings">
      <header><h2>Findings</h2><span className="count">{findings.length}</span></header>
      {counts.length > 0 && (
        <div className="severity-bar" role="img" aria-label={counts.map(({ severity, count }) => `${count} ${severity}`).join(", ")}>
          {counts.map(({ severity, count }) => <span key={severity} className={severity} style={{ flexGrow: count }} />)}
        </div>
      )}
      <ul>
        {findings.length === 0 && <li className="empty">No findings yet.</li>}
        {findings.map((finding) => (
          <li key={finding.id}>
            <button type="button" className={`finding ${finding.severity}`} aria-current={finding.id === selected} onClick={() => onSelect(finding.id)}>
              <span className="finding-title">{finding.title}</span>
              <span className="finding-meta">
                <b>{finding.severity}</b>
                {finding.cvss != null && ` ${finding.cvss}`}
                {finding.endpoint && ` · ${finding.method ? `${finding.method} ` : ""}${finding.endpoint}`}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Memoized: its Markdown and highlighting must not run again for every update of the scan. */
export const FindingDetail = memo(function FindingDetail({ finding, onBack, onAsk }: {
  finding: Vulnerability;
  onBack: () => void;
  onAsk: (finding: Vulnerability) => void;
}) {
  const sections: [string, string | null][] = [
    ["Description", finding.description],
    ["Impact", finding.impact],
    ["Technical details", finding.technical_analysis],
    ["Evidence", finding.evidence],
    ["Assumptions", finding.assumptions],
  ];
  return (
    <section className="panel detail" aria-label="Finding">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
        <button type="button" className="chip" onClick={() => onAsk(finding)}><MessageCircleQuestion aria-hidden="true" /> Ask about this finding</button>
      </header>
      <div className="rows">
        <h2 className="detail-title">{finding.title}</h2>
        <p className={`finding-meta ${finding.severity}`}>
          <b>{finding.severity}</b>
          {finding.cvss != null && ` ${finding.cvss}`}
          {finding.cwe && ` · ${finding.cwe.join(", ")}`}
          {finding.cve && ` · ${finding.cve}`}
          {(finding.endpoint || finding.target) && ` · ${finding.method ?? ""} ${finding.endpoint ?? finding.target}`}
        </p>
        {sections.map(([title, content]) => content && <ContentSection key={title} title={title} content={content} />)}
        <PocBlock description={finding.poc_description} scriptCode={finding.poc_script_code} />
        {finding.remediation_steps && <ContentSection title="How to fix it" content={finding.remediation_steps} />}
        {finding.code_locations?.filter((location) => location.fix_before && location.fix_after).map((location) => (
          <CodeDiffBlock
            key={`${location.file}:${location.start_line}`}
            file={location.file}
            startLine={location.start_line}
            endLine={location.end_line}
            before={location.fix_before!}
            after={location.fix_after!}
          />
        ))}
      </div>
    </section>
  );
});
