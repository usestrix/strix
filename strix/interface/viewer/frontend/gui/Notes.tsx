import { ArrowLeft, MessageCircleQuestion } from "lucide-react";
import { useStore, type Review } from "./store";
import { editReview, flush, MAX_NOTE, reviewOf, SCAN, settle } from "./reviews";

export const STATUSES: [Review["status"], string][] = [
  ["", "Open"],
  ["confirmed", "Confirmed"],
  ["false_positive", "False positive"],
  ["fixed", "Fixed"],
];

const SAVED = { "": "", saving: "Saving…", saved: "Saved", failed: "Not saved", conflict: "Not saved" };

/** Status and note of one finding, or the note of the whole scan. Saves by itself. */
export function ReviewBox({ id, onSend }: { id: string; onSend?: (note: string) => void }) {
  const { state } = useStore();
  const review = reviewOf(id);
  const locked = !!state?.review_error;
  return (
    <section className="review" aria-label="Your notes">
      {id !== SCAN && (
        <div className="actions" role="group" aria-label="Status">
          {STATUSES.map(([status, label]) => (
            <button key={status} type="button" className={`chip mark is-${status}`} aria-pressed={review.status === status} disabled={locked} onClick={() => editReview(id, { status }, 0)}>
              {label}
            </button>
          ))}
        </div>
      )}
      <textarea
        className={id === SCAN ? "wide" : undefined}
        rows={3}
        value={review.note}
        maxLength={MAX_NOTE}
        readOnly={locked}
        aria-label={id === SCAN ? "Notes about this scan" : "Notes about this finding"}
        placeholder={id === SCAN ? "Ideas, open questions, things to check by hand…" : "Your notes about this finding…"}
        onChange={({ target }) => editReview(id, { note: target.value })}
        onBlur={() => void flush(id)}
      />
      {review.other && (
        <div className="conflict" role="alert">
          <p>Another tab changed this in the meantime. It now says:</p>
          <pre>{[STATUSES.find(([status]) => status === review.other?.status)?.[1], review.other.note].filter(Boolean).join("\n")}</pre>
          <div className="actions">
            <button type="button" className="chip" onClick={() => settle(id, true)}>Keep what I typed here</button>
            <button type="button" className="chip" onClick={() => settle(id, false)}>Take the other version</button>
          </div>
        </div>
      )}
      {(state?.review_error || (review.error && !review.other)) && (
        <p className="error" role="alert">
          {state?.review_error || review.error}{" "}
          {!locked && <button type="button" className="link" onClick={() => void flush(id)}>Try again</button>}
        </p>
      )}
      <div className="review-foot">
        <p className="hint">Only you see this. Agents and the model do not get it. <span role="status">{SAVED[review.state]}</span></p>
        {onSend && review.note.trim() && (
          <button type="button" className="chip" onClick={() => onSend(review.note.trim())}>
            <MessageCircleQuestion aria-hidden="true" /> Put into a message
          </button>
        )}
      </div>
    </section>
  );
}

export function ScanNotes({ onBack, onSend }: { onBack: () => void; onSend?: (note: string) => void }) {
  const { reviews, findings } = useStore();
  const withdrawn = [...reviews.values()].filter(({ id, note }) => id !== SCAN && note.trim() && !findings.has(id));
  return (
    <section className="panel detail" aria-label="Notes">
      <header>
        <button type="button" className="chip" onClick={onBack}><ArrowLeft aria-hidden="true" /> Activity</button>
      </header>
      <div className="rows">
        <h2 className="detail-title">Notes about this scan</h2>
        <ReviewBox id={SCAN} onSend={onSend} />
        {withdrawn.length > 0 && (
          <section className="conflict" aria-label="Notes on withdrawn findings">
            <p>Your notes on findings an agent has withdrawn since:</p>
            {withdrawn.map(({ id, note }) => <pre key={id}>{`${id}\n${note}`}</pre>)}
          </section>
        )}
      </div>
    </section>
  );
}
