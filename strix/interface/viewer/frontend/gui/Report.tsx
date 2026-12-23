import { useState, type FormEvent } from "react";
import { ArrowLeft, Download, FileText, LoaderCircle } from "lucide-react";
import { FolderPicker } from "./FolderPicker";
import { buildReport, changed, listTemplates, useStore, type ReportFile, type ReportRequest } from "./store";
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
  const [choosing, setChoosing] = useState(false);
  const change = (part: Partial<ReportRequest>) => update({ request: { ...form.request, ...part }, file: null });
  const cut = Math.max(request.template.lastIndexOf("/"), request.template.lastIndexOf("\\")) + 1;

  // The folder of the chosen template can be gone, and the dialog needs a place to start.
  const read = (path: string) => listTemplates(path).catch((reason: Error) => {
    if (path && path === request.template.slice(0, cut)) return listTemplates("");
    throw reason;
  });

  function choose(format: ReportRequest["format"]) {
    change({ format });
    if (format !== "docx" || form.request.template) return;
    // Without it, the template has to be chosen by hand.
    listTemplates("").then(({ last }) => { if (last && !form.request.template) update({ request: { ...form.request, template: last } }); }, () => {});
  }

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
    <>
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
                  <input type="radio" name="format" checked={request.format === format} onChange={() => choose(format)} />
                  <span>{name}<small>{about}</small></span>
                </label>
              ))}
            </div>
            {request.format === "docx" && (
              <div className="template" role="group" aria-label="Word template">
                <FileText aria-hidden="true" />
                <p>
                  <span className="hint">Word template</span>
                  {request.template ? <><strong>{request.template.slice(cut)}</strong> <small>{request.template.slice(0, cut)}</small></> : "None chosen yet"}
                </p>
                <button type="button" onClick={() => setChoosing(true)}>{request.template ? "Change template" : "Choose template"}</button>
              </div>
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
            <button type="submit" className="primary" disabled={busy || connection !== "open" || (request.format === "docx" && !request.template)}>
              {busy ? <LoaderCircle className="spin" aria-hidden="true" /> : <Download aria-hidden="true" />} {busy ? "Building…" : "Download"}
            </button>
          </div>
          {file && (
            <div className="sign-in" role="status">
              <p>{file.name} is ready. <button type="button" className="link" onClick={() => save(file)}>Save it again</button> (works for five minutes)</p>
              {file.password && <p>Password: <code>{file.password}</code><br />It is not stored anywhere. Keep it apart from the file.</p>}
              {file.incomplete.length > 0 && <p className="error">The scan could not write these files, so the report may lack something: {file.incomplete.join(", ")}</p>}
              {file.warnings.map((warning) => <p key={warning} className="error">{warning}</p>)}
            </div>
          )}
        </form>
      </section>
      {/* Not in the form, because the dialog has one of its own. */}
      {choosing && (
        <FolderPicker title="Choose a Word template" start={request.template.slice(0, cut)} read={read} onClose={() => setChoosing(false)} files={({ templates }, { close }) => (
          templates.length
            ? templates.map(({ name, path }) => (
              <li key={path}><button type="button" className="finding" aria-current={path === request.template || undefined} onClick={() => { change({ template: path }); close(); }}><FileText aria-hidden="true" /> {name}</button></li>
            ))
            : <li className="empty">No Word template (.docx) in this folder</li>
        )} />
      )}
    </>
  );
}
