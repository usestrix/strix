import { changed, saveReview, store, type Review } from "./store";

/** The entry for notes about the scan itself. */
export const SCAN = "scan";
export const MAX_NOTE = 20000;
const PAUSE = 800;

/** What was typed and the server has not confirmed. Kept until it has, whatever goes wrong. */
interface Draft {
  status: Review["status"];
  note: string;
  /** The saved version it was typed on top of. */
  revision: number;
  saving: Promise<void> | null;
  /** Last version sent, to tell this tab's own save from another tab's. */
  sent: Pick<Review, "status" | "note"> | null;
  timer: number;
  error: string;
}

const drafts = new Map<string, Draft>();
const saved = (id: string): Review => store.reviews.get(id) ?? { id, status: "", note: "", revision: 0 };

export interface ReviewView {
  status: Review["status"];
  note: string;
  state: "" | "saving" | "saved" | "failed" | "conflict";
  error: string;
  /** What another tab saved, when both changed the same entry. */
  other: Review | null;
}

export function reviewOf(id: string): ReviewView {
  const draft = drafts.get(id);
  const stored = saved(id);
  if (!draft) return { status: stored.status, note: stored.note, state: stored.revision ? "saved" : "", error: "", other: null };
  const conflict = !draft.saving && stored.revision !== draft.revision;
  return {
    status: draft.status,
    note: draft.note,
    state: conflict ? "conflict" : draft.error ? "failed" : "saving",
    error: draft.error,
    other: conflict ? stored : null,
  };
}

export function editReview(id: string, change: Partial<Pick<Review, "status" | "note">>, wait = PAUSE) {
  const stored = saved(id);
  const draft: Draft = drafts.get(id) ?? { status: stored.status, note: stored.note, revision: stored.revision, saving: null, sent: null, timer: 0, error: "" };
  Object.assign(draft, change);
  drafts.set(id, draft);
  clearTimeout(draft.timer);
  draft.timer = window.setTimeout(() => void flush(id), wait);
  changed();
}

/** Save now. One save at a time per entry, or a tab would run into its own change. */
export async function flush(id: string): Promise<void> {
  const draft = drafts.get(id);
  if (!draft) return;
  clearTimeout(draft.timer);
  if (draft.saving) {
    await draft.saving;
    return flush(id);
  }
  const stored = saved(id);
  if (stored.revision !== draft.revision) {
    if (stored.note === draft.note && stored.status === draft.status) {
      drafts.delete(id);
      return changed();
    }
    // The save had arrived, only its answer was lost with the connection.
    if (stored.note !== draft.sent?.note || stored.status !== draft.sent.status) return changed();
    draft.revision = stored.revision;
  }
  const { status, note } = draft;
  draft.error = "";
  draft.sent = { status, note };
  draft.saving = saveReview({ id, status, note, revision: draft.revision })
    .then((review) => {
      if (review.revision > saved(id).revision) store.reviews.set(id, review);
      draft.revision = review.revision;
      if (draft.note === note && draft.status === status) drafts.delete(id);
    })
    .catch((reason: Error) => { draft.error = reason.message; })
    .finally(() => {
      draft.saving = null;
      changed();
    });
  changed();
  await draft.saving;
}

/** Settle a conflict: put this tab's version on top of the other one, or drop it. */
export function settle(id: string, keepMine: boolean) {
  const draft = drafts.get(id);
  if (!draft) return;
  if (keepMine) {
    draft.revision = saved(id).revision;
    void flush(id);
  } else {
    clearTimeout(draft.timer);
    drafts.delete(id);
    changed();
  }
}

/** After a reconnect: send what could not be saved while the connection was down. */
export function reviewsArrived() {
  for (const [id, draft] of drafts) if (draft.error && !draft.saving) void flush(id);
}

export const saveAllReviews = () => Promise.all([...drafts.keys()].map(flush));
export const unsavedReviews = () => drafts.size > 0;

export function dropUnsavedReviews() {
  for (const draft of drafts.values()) clearTimeout(draft.timer);
  drafts.clear();
}

addEventListener("beforeunload", (event) => {
  if (unsavedReviews()) event.preventDefault();
});
