import type { Agent, Approval, ScanEvent, ScanState } from "./store";

interface Preset {
  label: string;
  note: string;
}

interface Wording {
  title: string;
  allow: string;
  presets: Preset[];
}

const EXPLAIN: Preset = {
  label: "Explain first",
  note: "Say in one or two sentences why this action is needed and what it would change.",
};

// Every note speaks about this one action only. A general "read only" would make
// the agent stop testing writes elsewhere and miss findings.
const BY_CATEGORY: Record<string, Wording> = {
  deletes_data: {
    title: "wants to delete data",
    allow: "Allow this deletion",
    presets: [
      {
        label: "Use own test data",
        note: "Create your own test object and run this one check on that instead.",
      },
      {
        label: "Prove without deleting",
        note: "For this action, show that it would be authorized without deleting anything.",
      },
    ],
  },
  changes_target: {
    title: "wants to change the target",
    allow: "Allow this change",
    presets: [
      {
        label: "Use a test account",
        note: "Run this one check against a test account or object you created yourself.",
      },
      {
        label: "Read-only proof is enough",
        note: "For this action, a proof that changes nothing is enough.",
      },
    ],
  },
  disrupts_service: {
    title: "wants to run something that may disrupt the service",
    allow: "Allow this once",
    presets: [
      {
        label: "Try a much lighter version",
        note: "For this action, use a far smaller load that cannot affect other users.",
      },
      {
        label: "Describe, do not run",
        note: "Do not run this action. Record the evidence you already have for it.",
      },
    ],
  },
};

const OTHER: Wording = {
  title: "needs your approval",
  allow: "Allow once",
  presets: [{ label: "Find a safer way", note: "Reach the goal of this action in a way that cannot cause harm." }],
};

export function wordingFor(approval: Approval): Wording {
  const wording = BY_CATEGORY[approval.category ?? ""] ?? OTHER;
  return { ...wording, presets: [...wording.presets, EXPLAIN] };
}

/** Rows the interface adds itself: approval results and agent errors. */
export const noticeOf = (event: ScanEvent): string | null => {
  const source = (event.data.metadata as { source?: string } | undefined)?.source;
  return source === "action_approval" || source === "agent_error" ? source : null;
};
const isNotice = (event: ScanEvent) => noticeOf(event) !== null;

/**
 * Replies that fit the moment. They are fixed texts: wording taken from the agent
 * could carry a command planted by the scanned target.
 */
export function repliesFor(agent: Agent, events: ScanEvent[], state: ScanState | null): string[] {
  if (state?.scan_state === "completed" || agent.status === "completed") {
    return ["Summarize the findings", "What was not tested?", "Which finding should be fixed first?"];
  }
  if (agent.status === "failed" || agent.status === "crashed") {
    return ["Try again and continue", "What went wrong?"];
  }
  const last = events[events.length - 1];
  const asked = events.slice(-3).some((event) => event.data.tool_name === "wait_for_user");
  if (agent.status !== "waiting" || !asked || last?.data.role === "user") return [];
  const text = [...events].reverse().find(
    (event) => event.type === "chat" && event.data.role === "assistant" && !isNotice(event)
  );
  return /\?["'*_)]*(\s|$)/.test(String(text?.data.content ?? ""))
    ? ["Yes, go ahead", "No, skip that", "Explain the options"]
    : ["Continue", "Explain what you found", "Finish and write the report"];
}
