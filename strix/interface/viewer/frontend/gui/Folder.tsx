import { useEffect, useState, type FormEvent } from "react";
import { Folder as FolderIcon } from "lucide-react";
import { FolderPicker } from "./FolderPicker";
import { listFolders, openFolder, useStore } from "./store";
import { fill, texts } from "./texts";

const scans = (count: number) => (count === 1 ? texts.start.one_scan : count ? fill(texts.start.scans, { count }) : texts.start.no_scans);

/** The folder that scans are read from and stored in. It can only change before a scan starts. */
export function Folder({ locked }: { locked: boolean }) {
  const { state } = useStore();
  const current = state?.working_dir ?? "";
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  // A scan that starts in another tab ends the choice.
  useEffect(() => {
    if (locked) setOpen(false);
  }, [locked]);
  return (
    <section className="panel folder" aria-label="Folder for the scans">
      <FolderIcon aria-hidden="true" />
      <p>
        <span className="hint">{texts.start.folder}</span>
        {current ? <strong title={current}>{current}</strong> : <span className="error" role="alert">{texts.start.folder_gone}</span>}
      </p>
      {!locked && <button type="button" onClick={() => { setName(""); setOpen(true); }}>{texts.start.change_folder}</button>}
      {open && !locked && (
        <FolderPicker title={texts.start.choose_folder} start={current} read={listFolders} onClose={() => setOpen(false)} footer={(place, { close, setError }) => {
          const use = (created = "") => {
            setError("");
            openFolder(place.folder, created).then(close, (reason: Error) => setError(reason.message));
          };
          const create = (event: FormEvent) => {
            event.preventDefault();
            if (name.trim()) use(name.trim());
          };
          return (
            <>
              <form className="field-row" onSubmit={create}>
                <input value={name} maxLength={255} onChange={({ target }) => setName(target.value)} aria-label={texts.start.new_folder_name} placeholder={texts.start.new_folder} autoComplete="off" spellCheck={false} />
                <button type="submit" disabled={!name.trim()}>{texts.start.create_folder}</button>
              </form>
              <div className="field-row">
                <p className="hint" role="status"><strong>{place.folder}</strong> {fill(texts.start.folder_has, { scans: scans(place.scans) })}</p>
                <button type="button" className="primary" onClick={() => use()}>{texts.start.use_folder}</button>
              </div>
            </>
          );
        }} />
      )}
    </section>
  );
}
