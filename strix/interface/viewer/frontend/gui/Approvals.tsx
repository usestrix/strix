import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { decide, holdDecisions, mayDecide, useStore, type Approval } from "./store";
import { wordingFor } from "./suggestions";

const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
/** Names and reasons are written by a model: keep them apart from the wording of this page. */
const plain = (text: string, max: number) => {
  const clean = text.replace(INVISIBLE, " ");
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
};

function TimeLeft({ until, onTimeout }: { until: string | null; onTimeout: string }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const left = Math.max(0, Math.round((Date.parse(until ?? "") - now) / 1000));
  if (!Number.isFinite(left) || left > 86400) return null;
  const clock = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  return (
    <span className="time-left" aria-live="off">
      {onTimeout === "allow" ? "Runs" : "Blocked"} without an answer in {clock}
    </span>
  );
}

function Card({ approval, first, takeFocus, onTimeout, onAgent }: {
  approval: Approval;
  first: boolean;
  takeFocus: () => boolean;
  onTimeout: string;
  onAgent: (id: string) => void;
}) {
  const store = useStore();
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState("");
  const action = useRef<HTMLPreElement>(null);
  const [seen, setSeen] = useState(false);
  const checkSeen = () => {
    const pre = action.current;
    if (pre && pre.scrollHeight - pre.scrollTop - pre.clientHeight < 4) setSeen(true);
  };
  const box = useRef<HTMLElement>(null);
  const locked = store.answered.has(approval.approval_id) || !mayDecide();
  const { title, allow, presets } = wordingFor(approval);
  // Counted from when the card is on screen: a hidden tab paints long after the message came in.
  useLayoutEffect(() => {
    holdDecisions();
    checkSeen();
    if (takeFocus()) box.current?.focus();
  }, []);
  const answer = (approved: boolean, text = "") => {
    setError("");
    decide(approval, approved, text).catch((reason: Error) => setError(reason.message));
  };

  return (
    <article ref={box} tabIndex={-1} className="approval" aria-busy={store.answered.has(approval.approval_id)}>
      <header>
        <ShieldAlert aria-hidden="true" />
        <p>
          <button type="button" className="link" onClick={() => onAgent(approval.agent_id)}>
            <bdi>{plain(approval.agent_name || "An agent", 60)}</bdi>
          </button>{" "}
          {title}
        </p>
        <TimeLeft until={approval.expires_at} onTimeout={onTimeout} />
      </header>
      {approval.reason && <p className="reason">Risk check: <bdi>{plain(approval.reason, 400)}</bdi></p>}
      <pre ref={action} tabIndex={0} aria-label="Action" onScroll={checkSeen}>{approval.summary}</pre>
      {approval.truncated && (
        <p className="reason">
          {first
            ? "This action is too long to show in full, so it can only be blocked here."
            : "Shown in full when it is next in line. Until then it can only be blocked."}
        </p>
      )}
      {!approval.truncated && !seen && (
        <p className="unseen">There is more. Scroll to the end of the action to allow it.</p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="actions">
        {!approval.truncated && (
          <button type="button" className="primary" disabled={locked || !seen} onClick={() => answer(true)}>
            {allow}
          </button>
        )}
        <button type="button" disabled={locked} onClick={() => answer(false)}>Block</button>
        <span className="divider">Block and suggest:</span>
        {presets.map((preset) => (
          <button key={preset.label} type="button" className="chip" title={preset.note} disabled={locked} onClick={() => answer(false, preset.note)}>
            {preset.label}
          </button>
        ))}
        <button type="button" className="chip" aria-expanded={note !== null} onClick={() => setNote(note === null ? "" : null)}>
          Own note…
        </button>
      </div>
      {note !== null && (
        <form className="note" onSubmit={(event) => { event.preventDefault(); if (note.trim()) answer(false, note.trim()); }}>
          <input autoFocus maxLength={500} value={note} aria-label="What should the agent do instead?" placeholder="What should the agent do instead?" onChange={(event) => setNote(event.target.value)} />
          <button type="submit" disabled={locked || !note.trim()}>Block with note</button>
        </form>
      )}
    </article>
  );
}

export function Approvals({ onAgent }: { onAgent: (id: string) => void }) {
  const { state } = useStore();
  const pending = state?.pending_approvals ?? [];
  const more = (state?.pending_approval_count ?? 0) - pending.length;
  const [chosen, setChosen] = useState("");
  const section = useRef<HTMLElement>(null);
  const hadFocus = useRef(false);
  // The button that was just pressed goes away with its card. Hand the focus to the next card.
  const takeFocus = () => {
    const lost = hadFocus.current && !section.current?.contains(document.activeElement);
    hadFocus.current = false;
    return lost;
  };
  const current = pending.find((approval) => approval.approval_id === chosen) ?? pending[0];
  return (
    <section
      ref={section}
      className="approvals"
      aria-label="Approvals"
      aria-live="polite"
      onClickCapture={() => { hadFocus.current = true; }}
    >
      {current && (
        <Card
          key={`${current.approval_id}:${current.truncated}`}
          approval={current}
          first={current === pending[0]}
          takeFocus={takeFocus}
          onTimeout={state?.approval_on_timeout ?? "block"}
          onAgent={onAgent}
        />
      )}
      {pending.filter((approval) => approval !== current).map((approval) => (
        <button
          key={approval.approval_id}
          type="button"
          className="queued"
          onClick={() => setChosen(approval.approval_id)}
        >
          <b><bdi>{plain(approval.agent_name || "An agent", 60)}</bdi></b>
          <code>{approval.summary}</code>
        </button>
      ))}
      {more > 0 && <p className="reason">{more} more waiting</p>}
    </section>
  );
}
