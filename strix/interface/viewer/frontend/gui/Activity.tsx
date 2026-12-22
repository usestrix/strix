import { memo, useLayoutEffect, useRef, useState } from "react";
import { ArrowDown, CircleStop, SendHorizontal, ShieldCheck, TriangleAlert } from "lucide-react";
import { getToolIcon, getToolRenderer } from "@/components/live/tool-renderers";
import Markdown from "@/components/live/tool-renderers/Markdown";
import type { ToolRendererProps } from "@/types/events";
import { Guard } from "./Guard";
import { eventsOf, needsSignIn, sendMessage, statusText, stopAgent, useStore, type Agent, type ScanEvent } from "./store";
import { noticeOf, repliesFor } from "./suggestions";

const PAGE = 150;
const MAX_MESSAGE = 12000;

type SetDraft = (update: (current: string) => string) => void;

const text = (value: unknown) => (typeof value === "string" && value ? value : null);

function Tool({ event }: { event: ScanEvent }) {
  const { data } = event;
  const name = String(data.tool_name ?? "tool");
  const connection = text(data.mcp_connection);
  const { icon: Icon, color } = getToolIcon(name, connection);
  const Renderer = getToolRenderer(name, connection);
  return (
    <div className={`row tool ${data.status}`}>
      <span className="row-icon"><Icon className={color} /></span>
      <div className="row-body">
        <Renderer
          toolName={name}
          mcpConnection={connection}
          mcpTool={text(data.mcp_tool)}
          args={(data.args ?? {}) as Record<string, unknown>}
          result={data.result ?? null}
          status={data.status as ToolRendererProps["status"]}
        />
      </div>
    </div>
  );
}

function Content({ event }: { event: ScanEvent }) {
  if (event.type === "tool") return <Tool event={event} />;
  const content = String(event.data.content ?? "");
  const notice = noticeOf(event);
  if (event.data.role === "user") {
    return <div className="row mine"><p>{content}</p></div>;
  }
  if (notice) {
    const Icon = notice === "agent_error" ? TriangleAlert : ShieldCheck;
    return <div className={`row system ${notice}`}><Icon aria-hidden="true" /><p>{content}</p></div>;
  }
  return <div className="row said"><Markdown text={content} /></div>;
}

const Row = memo(function Row({ event }: { event: ScanEvent }) {
  const { content, tool_name, status } = event.data;
  // A new key lets a row that failed half-way try again once its result is there.
  return (
    <Guard key={String(status)} fallback={String(content ?? tool_name ?? "")}>
      <Content event={event} />
    </Guard>
  );
});

function Composer({ agent, events, draft, setDraft }: {
  agent: Agent;
  events: ScanEvent[];
  draft: string;
  setDraft: SetDraft;
}) {
  const { state, connection } = useStore();
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const offline = connection !== "open";
  const submit = async (message: string, fromDraft: boolean) => {
    if (!message.trim() || sending || offline) return;
    setSending(true);
    setError("");
    try {
      await sendMessage(agent.id, message.trim());
      if (fromDraft) setDraft((current) => (current === message ? "" : current));
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setSending(false);
    }
  };
  const hint =
    needsSignIn(agent)
      ? "Sign in above first. A message makes the agents try again at once."
      : agent.status === "budget_paused"
      ? "The agent is paused. A message resumes it, and the scan spends money again."
      : agent.approval_pending
        ? "The agent reads this after the open approval is decided."
        : agent.status === "running"
          ? "Interrupts the current step. The agent answers and then goes on."
          : "Enter sends, Shift + Enter starts a new line.";
  return (
    <form className="composer" onSubmit={(event) => { event.preventDefault(); void submit(draft, true); }}>
      <div className="actions">
        {repliesFor(agent, events, state).map((reply) => (
          <button key={reply} type="button" className="chip" disabled={sending || offline} onClick={() => void submit(reply, false)}>
            {reply}
          </button>
        ))}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="field">
        <textarea
          id="composer"
          rows={1}
          value={draft}
          maxLength={MAX_MESSAGE}
          placeholder={`Message ${agent.name || "the agent"}`}
          aria-label={`Message ${agent.name || "the agent"}`}
          aria-describedby="composer-hint"
          onChange={({ target }) => setDraft(() => target.value)}
          onKeyDown={(event) => {
            if (event.key !== "Enter" || event.shiftKey || event.nativeEvent.isComposing) return;
            event.preventDefault();
            void submit(draft, true);
          }}
        />
        <button type="submit" className="primary" aria-label="Send" disabled={sending || offline || !draft.trim()}>
          <SendHorizontal />
        </button>
      </div>
      <p id="composer-hint" className="hint">{hint}</p>
    </form>
  );
}

export function Activity({ agent, draft, setDraft }: {
  agent: Agent;
  draft: string;
  setDraft: SetDraft;
}) {
  const past = !!useStore().state?.past;
  const all = eventsOf(agent.id);
  const [chatOnly, setChatOnly] = useState(false);
  // null follows the newest rows; an event id pins the first row while someone reads further up.
  const [start, setStart] = useState<string | null>(null);
  const heightBefore = useRef(0);
  const [error, setError] = useState("");
  const list = useRef<HTMLDivElement>(null);
  const shown = chatOnly ? all.filter((event) => event.type === "chat") : all;
  const pinned = start === null ? -1 : shown.findIndex((event) => event.id === start);
  const from = pinned >= 0 ? pinned : Math.max(0, shown.length - PAGE);
  const visible = shown.slice(from);
  const following = start === null;

  useLayoutEffect(() => {
    if (following && list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [all, following, chatOnly]);
  useLayoutEffect(() => {
    if (!list.current || !heightBefore.current) return;
    list.current.scrollTop += list.current.scrollHeight - heightBefore.current;
    heightBefore.current = 0;
  }, [start]);

  // The card above already says so, with a button.
  const problem = error || (needsSignIn(agent) ? "" : agent.error_message);
  const stoppable = ["running", "waiting", "budget_paused"].includes(agent.status);
  return (
    <section className="panel activity" aria-label="Activity">
      <header>
        <h2>{agent.name || agent.id}</h2>
        <span className={`status ${agent.status}`}>{statusText(agent)}</span>
        <button type="button" className="chip" aria-pressed={chatOnly} onClick={() => { setStart(null); setChatOnly(!chatOnly); }}>Messages only</button>
        {stoppable && (
          <button
            type="button"
            className="chip danger"
            onClick={() => {
              if (confirm(`Stop ${agent.name || "this agent"} and the agents it started?`)) {
                setError("");
                stopAgent(agent.id).catch((reason: Error) => setError(reason.message));
              }
            }}
          >
            <CircleStop aria-hidden="true" /> Stop agent
          </button>
        )}
      </header>
      {problem && <p className="error" role="alert">{problem}</p>}
      <div
        ref={list}
        className="rows"
        tabIndex={0}
        role="log"
        aria-live="off"
        aria-label={`Activity of ${agent.name || agent.id}`}
        onScroll={({ currentTarget: box }) => {
          const atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
          setStart((current) => (atEnd ? null : current ?? visible[0]?.id ?? null));
        }}
      >
        {from > 0 && (
          <button type="button" className="chip earlier" onClick={() => {
            heightBefore.current = list.current?.scrollHeight ?? 0;
            setStart(shown[Math.max(0, from - PAGE * 2)].id);
          }}>
            Show earlier activity
          </button>
        )}
        {visible.length === 0 && <p className="empty">Nothing here yet.</p>}
        {visible.map((event) => <Row key={event.id} event={event} />)}
      </div>
      {!following && (
        <button type="button" className="latest" onClick={() => setStart(null)}>
          <ArrowDown aria-hidden="true" /> Latest
        </button>
      )}
      {!past && <Composer agent={agent} events={all} draft={draft} setDraft={setDraft} />}
    </section>
  );
}
