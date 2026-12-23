import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { CornerLeftUp, Folder as FolderIcon, X } from "lucide-react";
import type { FolderList } from "./store";
import { fill, texts } from "./texts";

interface Actions {
  close: () => void;
  setError: (message: string) => void;
}

/** A dialog that walks through the folders of this computer. The caller says what can be chosen there. */
export function FolderPicker<Place extends FolderList>({ title, start, read, onClose, files, footer }: {
  title: string;
  start: string;
  read: (path: string) => Promise<Place>;
  onClose: () => void;
  files?: (place: Place, actions: Actions) => ReactNode;
  footer?: (place: Place, actions: Actions) => ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [place, setPlace] = useState<Place | null>(null);
  const [path, setPath] = useState(start);
  const [error, setError] = useState("");
  const asked = useRef(0);
  const list = useRef<HTMLUListElement>(null);
  const actions = { close: () => dialog.current?.close(), setError };

  const look = (wanted: string) => {
    const request = ++asked.current;
    setError("");
    read(wanted).then(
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
    dialog.current?.showModal();
    look(start);
  }, []);
  const go = (event: FormEvent) => {
    event.preventDefault();
    look(path.trim());
  };
  return (
    <dialog ref={dialog} className="panel runs folders" aria-label={title} onClose={onClose} onInput={(event) => event.stopPropagation()}>
      <header>
        <h2>{title}</h2>
        <button type="button" className="chip" onClick={actions.close}><X aria-hidden="true" /> {texts.start.close}</button>
      </header>
      <form className="field-row" onSubmit={go}>
        <input value={path} onChange={({ target }) => setPath(target.value)} aria-label={texts.start.folder_path} autoComplete="off" spellCheck={false} />
        <button type="submit" disabled={!path.trim()}>{texts.start.go}</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      <ul ref={list} tabIndex={-1} aria-label="Folders">
        {!place && !error && <li className="empty">{texts.start.reading_folder}</li>}
        {place?.parent && <li><button type="button" className="finding" onClick={() => look(place.parent)}><CornerLeftUp aria-hidden="true" /> {texts.start.level_up}</button></li>}
        {place && files?.(place, actions)}
        {place?.folders.map((folder) => (
          <li key={folder.path}><button type="button" className="finding" onClick={() => look(folder.path)}><FolderIcon aria-hidden="true" /> {folder.name}</button></li>
        ))}
        {place && place.folders.length === 0 && <li className="empty">{texts.start.no_folders}</li>}
      </ul>
      {place && place.total > place.folders.length && <p className="hint">{fill(texts.start.first_folders, { shown: place.folders.length, total: place.total })}</p>}
      {place && footer && <footer>{footer(place, actions)}</footer>}
    </dialog>
  );
}
