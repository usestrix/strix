import type { Agent, Approval, ScanEvent, ScanState } from "./store";
import { texts } from "./texts";

interface Preset {
  label: string;
  note: string;
}

interface Wording {
  title: string;
  allow: string;
  presets: Preset[];
}

// Every note speaks about this one action only. A general "read only" would make
// the agent stop testing writes elsewhere and miss findings.
const APPROVALS: Record<string, Wording> = texts.approvals;

export function wordingFor(approval: Approval): Wording {
  const wording = Object.hasOwn(APPROVALS, approval.category ?? "") ? APPROVALS[approval.category!] : texts.approvals.other;
  return { ...wording, presets: [...wording.presets, texts.explain] };
}

/** Rows the interface adds itself: approval results and agent errors. */
export const noticeOf = (event: ScanEvent): string | null => {
  const source = (event.data.metadata as { source?: string } | undefined)?.source;
  return source === "action_approval" || source === "agent_error" || source === "notice" ? source : null;
};
const isNotice = (event: ScanEvent) => noticeOf(event) !== null;

/**
 * Replies that fit the moment. They are fixed texts: wording taken from the agent
 * could carry a command planted by the scanned target.
 */
export function repliesFor(agent: Agent, events: ScanEvent[], state: ScanState | null): string[] {
  if (state?.scan_state === "completed" || agent.status === "completed") {
    return texts.replies.completed;
  }
  if (agent.status === "failed" || agent.status === "crashed") {
    return texts.replies.failed;
  }
  const last = events[events.length - 1];
  const asked = events.slice(-3).some((event) => event.data.tool_name === "wait_for_user");
  if (agent.status !== "waiting" || !asked || last?.data.role === "user") return [];
  const text = [...events].reverse().find(
    (event) => event.type === "chat" && event.data.role === "assistant" && !isNotice(event)
  );
  return /\?["'*_)]*(\s|$)/.test(String(text?.data.content ?? ""))
    ? texts.replies.asked
    : texts.replies.waiting;
}
