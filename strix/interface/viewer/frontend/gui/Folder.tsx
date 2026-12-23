import { useEffect, useRef, useState, type FormEvent } from "react";
import { CornerLeftUp, Folder as FolderIcon, X } from "lucide-react";
import { listFolders, openFolder, useStore, type FolderList } from "./store";
import { fill, texts } from "./texts";

const scans = (count: number) => (count === 1 ? texts.start.one_scan : count ? fill(texts.start.scans, { count }) : texts.start.no_scans);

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
        <span className="hint">{texts.start.folder}</span>
        {current ? <strong title={current}>{current}</strong> : <span className="error" role="alert">{texts.start.folder_gone}</span>}
      </p>
      {!locked && <button type="button" onClick={() => setOpen(true)}>{texts.start.change_folder}</button>}
      {open && (
        <dialog ref={dialog} className="panel runs folders" aria-label={texts.start.choose_folder} onClose={() => setOpen(false)} onInput={(event) => event.stopPropagation()}>
          <header>
            <h2>{texts.start.choose_folder}</h2>
            <button type="button" className="chip" onClick={() => dialog.current?.close()}><X aria-hidden="true" /> {texts.start.close}</button>
          </header>
          <form className="field-row" onSubmit={go}>
            <input value={path} onChange={({ target }) => setPath(target.value)} aria-label={texts.start.folder_path} autoComplete="off" spellCheck={false} />
            <button type="submit" disabled={!path.trim()}>{texts.start.go}</button>
          </form>
          {error && <p className="error" role="alert">{error}</p>}
          <ul ref={list} tabIndex={-1} aria-label="Folders">
            {!place && !error && <li className="empty">{texts.start.reading_folder}</li>}
            {place?.parent && <li><button type="button" className="finding" onClick={() => look(place.parent)}><CornerLeftUp aria-hidden="true" /> {texts.start.level_up}</button></li>}
            {place?.folders.map((folder) => (
              <li key={folder.path}><button type="button" className="finding" onClick={() => look(folder.path)}><FolderIcon aria-hidden="true" /> {folder.name}</button></li>
            ))}
            {place && place.folders.length === 0 && <li className="empty">{texts.start.no_folders}</li>}
          </ul>
          {place && place.total > place.folders.length && <p className="hint">{fill(texts.start.first_folders, { shown: place.folders.length, total: place.total })}</p>}
          {place && (
            <footer>
              <form className="field-row" onSubmit={create}>
                <input value={name} maxLength={255} onChange={({ target }) => setName(target.value)} aria-label={texts.start.new_folder_name} placeholder={texts.start.new_folder} autoComplete="off" spellCheck={false} />
                <button type="submit" disabled={!name.trim()}>{texts.start.create_folder}</button>
              </form>
              <div className="field-row">
                <p className="hint" role="status"><strong>{place.folder}</strong> {fill(texts.start.folder_has, { scans: scans(place.scans) })}</p>
                <button type="button" className="primary" onClick={() => use(place.folder)}>{texts.start.use_folder}</button>
              </div>
            </footer>
          )}
        </dialog>
      )}
    </section>
  );
}
