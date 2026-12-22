import { useEffect, useRef, useState, type FormEvent } from "react";
import { CornerLeftUp, Folder as FolderIcon, X } from "lucide-react";
import { listFolders, openFolder, useStore, type FolderList } from "./store";

const scans = (count: number) => (count === 1 ? "1 scan" : `${count || "no"} scans`);

/** The folder that scans are read from and stored in. It can only change before a scan starts. */
export function Folder({ locked }: { locked: boolean }) {
  const { state } = useStore();
  const current = state?.working_dir ?? "";
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [place, setPlace] = useState<FolderList | null>(null);
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const asked = useRef(0);
  const list = useRef<HTMLUListElement>(null);

  const look = (wanted: string) => {
    const request = ++asked.current;
    setError("");
    listFolders(wanted).then(
      (found) => {
        if (request !== asked.current) return;
        setPlace(found);
        // The button that was chosen is gone, so the list takes over the keyboard.
        if (list.current?.contains(document.activeElement)) list.current.focus();
        setPath(found.folder);
      },
      (reason: Error) => request === asked.current && setError(reason.message),
    );
  };
  useEffect(() => {
    if (!open) return;
    dialog.current?.showModal();
    setName("");
    setPlace(null);
    setPath(current);
    look(current);
  }, [open]);
  // A scan that starts in another tab ends the choice.
  useEffect(() => {
    if (locked) dialog.current?.close();
  }, [locked]);

  const use = (folder: string, created = "") => {
    setError("");
    openFolder(folder, created).then(() => dialog.current?.close(), (reason: Error) => setError(reason.message));
  };
  const go = (event: FormEvent) => {
    event.preventDefault();
    look(path.trim());
  };
  const create = (event: FormEvent) => {
    event.preventDefault();
    if (place && name.trim()) use(place.folder, name.trim());
  };
  return (
    <section className="panel folder" aria-label="Folder for the scans">
      <FolderIcon aria-hidden="true" />
      <p>
        <span className="hint">Scans are stored in</span>
        {current ? <strong title={current}>{current}</strong> : <span className="error" role="alert">This folder no longer exists. Choose another one.</span>}
      </p>
      {!locked && <button type="button" onClick={() => setOpen(true)}>Change folder</button>}
      {open && (
        <dialog ref={dialog} className="panel runs folders" aria-label="Choose a folder" onClose={() => setOpen(false)} onInput={(event) => event.stopPropagation()}>
          <header>
            <h2>Choose a folder</h2>
            <button type="button" className="chip" onClick={() => dialog.current?.close()}><X aria-hidden="true" /> Close</button>
          </header>
          <form className="field-row" onSubmit={go}>
            <input value={path} onChange={({ target }) => setPath(target.value)} aria-label="Path of the folder" autoComplete="off" spellCheck={false} />
            <button type="submit" disabled={!path.trim()}>Go</button>
          </form>
          {error && <p className="error" role="alert">{error}</p>}
          <ul ref={list} tabIndex={-1} aria-label="Folders">
            {!place && !error && <li className="empty">Reading the folder…</li>}
            {place?.parent && <li><button type="button" className="finding" onClick={() => look(place.parent)}><CornerLeftUp aria-hidden="true" /> One level up</button></li>}
            {place?.folders.map((folder) => (
              <li key={folder.path}><button type="button" className="finding" onClick={() => look(folder.path)}><FolderIcon aria-hidden="true" /> {folder.name}</button></li>
            ))}
            {place && place.folders.length === 0 && <li className="empty">There are no folders in here.</li>}
          </ul>
          {place && place.total > place.folders.length && <p className="hint">These are the first {place.folders.length} of {place.total}. Enter the path to open another one.</p>}
          {place && (
            <footer>
              <form className="field-row" onSubmit={create}>
                <input value={name} maxLength={255} onChange={({ target }) => setName(target.value)} aria-label="Name of a new folder" placeholder="New folder in here" autoComplete="off" spellCheck={false} />
                <button type="submit" disabled={!name.trim()}>Create and use</button>
              </form>
              <div className="field-row">
                <p className="hint" role="status"><strong>{place.folder}</strong> has {scans(place.scans)}.</p>
                <button type="button" className="primary" onClick={() => use(place.folder)}>Use this folder</button>
              </div>
            </footer>
          )}
        </dialog>
      )}
    </section>
  );
}
