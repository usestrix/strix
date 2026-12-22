import type { FormEvent } from "react";
import { ArrowLeft, Download, LoaderCircle } from "lucide-react";
import { buildReport, changed, useStore, type ReportFile, type ReportRequest } from "./store";
import { saveAllReviews, unsavedReviews } from "./reviews";

const FORMATS: [ReportRequest["format"], string, string][] = [
  ["html", "Web page", "One HTML file, not encrypted"],
  ["pdf", "PDF", "Encrypted with a new password unless you turn that off"],
  ["docx", "Word", "Fills your own template, not encrypted"],
];

/** Outside the component: the password of a finished PDF must survive a look at a finding. */
const form = {
  request: { format: "html", include_notes: false, encrypt: true, template: "" } as ReportRequest,
  busy: false,
  error: "",
  file: null as ReportFile | null,
};

function update(part: Partial<typeof form>) {
  Object.assign(form, part);
  changed();
}

/** Outside the document, so the guard against links from the target does not catch it. */
function save(file: ReportFile) {
  const link = document.createElement("a");
  link.href = file.url;
  link.download = file.name;
  link.click();
}

export function Report({ onBack }: { onBack: () => void }) {
  const { state, connection } = useStore();
  const { request, busy, error, file } = form;
  const change = (part: Partial<ReportRequest>) => update({ request: { ...request, ...part }, file: null });

  async function submit(event: FormEvent) {
    event.preventDefault();
    update({ busy: true, error: "", file: null });
    try {
      if (request.include_notes) {
        await saveAllReviews();
        if (unsavedReviews()) throw new Error("Some notes are not saved yet, so the report would miss them.");
      }
      const built = await buildReport(request);
      update({ file: built });
      save(built);
    } catch (reason) {
      update({ error: (reason as Error).message });
    } finally {
      update({ busy: false });
    }
  }

  return (
    <section className="panel detail step" aria-label="Report">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
      </header>
      <form className="rows" onSubmit={(event) => void submit(event)}>
        <h2 className="detail-title">Download the report</h2>
        {state?.scan_state === "running" && !state.past && <p className="hint">The scan is still running. The report holds what it has found so far.</p>}
        <fieldset disabled={busy}>
          <div className="modes" role="radiogroup" aria-label="Format">
            {FORMATS.map(([format, name, about]) => (
              <label key={format} className="mode">
                <input type="radio" name="format" checked={request.format === format} onChange={() => change({ format })} />
                <span>{name}<small>{about}</small></span>
              </label>
            ))}
          </div>
          {request.format === "docx" && (
            <label>
              Path of your Word template on this computer
              <input required value={request.template} placeholder="~/templates/report.docx" onChange={({ target }) => change({ template: target.value })} />
            </label>
          )}
          {request.format === "pdf" && (
            <label className="check">
              <input type="checkbox" checked={request.encrypt} onChange={({ target }) => change({ encrypt: target.checked })} />
              <span>Encrypt with a password<small>The report holds full proof-of-concept detail.</small></span>
            </label>
          )}
          <label className="check">
            <input type="checkbox" checked={request.include_notes} onChange={({ target }) => change({ include_notes: target.checked })} />
            <span>
              Include my notes and status
              {request.format === "docx" && <small>Your template needs the field <code>notes</code>, in each finding or on its own.</small>}
            </span>
          </label>
        </fieldset>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions">
          <button type="submit" className="primary" disabled={busy || connection !== "open"}>
            {busy ? <LoaderCircle className="spin" aria-hidden="true" /> : <Download aria-hidden="true" />} {busy ? "Building…" : "Download"}
          </button>
        </div>
        {file && (
          <div className="sign-in" role="status">
            <p>{file.name} is ready. <button type="button" className="link" onClick={() => save(file)}>Save it again</button> (works for five minutes)</p>
            {file.password && <p>Password: <code>{file.password}</code><br />It is not stored anywhere. Keep it apart from the file.</p>}
            {file.incomplete.length > 0 && <p className="error">The scan could not write these files, so the report may lack something: {file.incomplete.join(", ")}</p>}
          </div>
        )}
      </form>
    </section>
  );
}
