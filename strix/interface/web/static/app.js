// Everything shown here can come from the scanned target: only ever use textContent.
"use strict";

const PROTOCOL_VERSION = 3;
// A card that just appeared or moved cannot be allowed yet, so a click meant for
// the card that was there before never approves another request.
const ALLOW_DELAY = 700;
const TOKEN_KEY = "amberowl-token";
const $ = (id) => document.getElementById(id);

const collections = { agents: new Map(), vulnerabilities: new Map() };
let socket = null;
let nextRequest = 1;
const refusals = new Map();
let approvalTimer = 0;
let retryDelay = 1000;
let quitting = false;

function takeToken() {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
    history.replaceState(null, "", "/");
  }
  return sessionStorage.getItem(TOKEN_KEY);
}

function show(id, text) {
  $(id).textContent = text;
  $(id).hidden = !text;
}

const notice = (text) => show("notice", text);

function connection(text, connected = false) {
  $("connection").textContent = text;
  $("quit").hidden = !connected;
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function command(type, payload, onRefused) {
  const requestId = String(nextRequest++);
  if (onRefused) refusals.set(requestId, onRefused);
  socket.send(JSON.stringify({ version: PROTOCOL_VERSION, type, request_id: requestId, payload }));
}

function renderList(id, rows, empty) {
  $(id).replaceChildren(...(rows.length ? rows : [element("li", empty)]));
}

function row(left, right, alert) {
  const item = document.createElement("li");
  item.append(element("span", left), element("span", right));
  if (alert) item.className = "alert";
  return item;
}

function renderCollections() {
  renderList("agents", [...collections.agents.values()].map((agent) => row(
    agent.name || agent.id,
    agent.approval_pending ? "needs approval" : String(agent.status || "").replaceAll("_", " "),
    agent.approval_pending || ["failed", "crashed"].includes(agent.status),
  )), "No agents yet");
  renderList("findings", [...collections.vulnerabilities.values()].map((finding) => row(
    finding.title || finding.id,
    String(finding.severity || ""),
    ["critical", "high"].includes(String(finding.severity).toLowerCase()),
  )), "No findings yet");
}

function approvalCard(approval) {
  const card = element("div", "", "approval");
  card.dataset.key = approvalKey(approval);
  const heading = `${approval.agent_name || "An agent"} needs approval`
    + (approval.reason ? `: ${approval.reason}` : "");
  card.append(element("p", heading), element("pre", approval.summary || ""));
  const decide = (approved) => {
    card.dataset.sent = "yes";
    for (const button of card.querySelectorAll("button")) button.disabled = true;
    command("approval.decide", { approval_id: approval.approval_id, approved }, () => {
      delete card.dataset.sent;
      for (const button of card.querySelectorAll("button")) button.disabled = false;
    });
  };
  const block = element("button", "Block");
  block.addEventListener("click", () => decide(false));
  card.append(block);
  if (approval.truncated) {
    card.append(element("p", "The action is too long to show in full, so it can only be blocked here for now."));
  } else {
    const allow = element("button", "Allow once", "primary");
    allow.addEventListener("click", () => decide(true));
    card.append(allow);
  }
  return card;
}

const approvalKey = (approval) => `${approval.approval_id}:${approval.truncated}`;

function renderApprovals(approvals, count = approvals.length) {
  const more = count - approvals.length;
  show("more-approvals", more > 0 ? `${more} more waiting` : "");
  const shown = [...$("approvals").children];
  const wanted = approvals.map(approvalKey);
  if (shown.length === wanted.length && shown.every((card, i) => card.dataset.key === wanted[i])) return;
  const existing = new Map(shown.map((card) => [card.dataset.key, card]));
  $("approvals").replaceChildren(...approvals.map((item) => existing.get(approvalKey(item)) || approvalCard(item)));
  for (const button of $("approvals").querySelectorAll(".primary")) button.disabled = true;
  clearTimeout(approvalTimer);
  approvalTimer = setTimeout(() => {
    for (const button of $("approvals").querySelectorAll(".approval:not([data-sent]) .primary")) button.disabled = false;
  }, ALLOW_DELAY);
}

function renderState(state) {
  $("scan-state").textContent = state.scan_state || "–";
  const more = state.target_count - state.targets.length;
  $("targets").textContent = state.targets.join(", ") + (more > 0 ? ` and ${more} more` : "") || "–";
  $("model").textContent = state.model || "–";
  const cost = Number(state.usage && state.usage.cost);
  $("cost").textContent = state.subscription ? "Subscription" : Number.isFinite(cost) ? `$${cost.toFixed(2)}` : "–";
  notice(state.error || "");
  renderApprovals(state.pending_approvals || [], state.pending_approval_count);
}

function applyCollection(type, payload) {
  const items = collections[payload.collection];
  if (!items) return;
  if (type === "collection_bootstrap") {
    if (payload.cursor === 0) items.clear();
    for (const item of payload.items) items.set(item.id, item);
  } else {
    for (const operation of payload.operations) {
      if (operation.op === "delete") items.delete(operation.id);
      else items.set(operation.item.id, operation.item);
    }
  }
  if (payload.done) renderCollections();
}

function receive(message) {
  const { type, payload } = message;
  if (type === "hello") {
    retryDelay = 1000;
    connection("Connected", true);
  } else if (type === "state") {
    renderState(payload.state);
  } else if (type.startsWith("collection_")) {
    applyCollection(type, payload);
  } else if (type === "command_result") {
    const onRefused = refusals.get(message.request_id);
    refusals.delete(message.request_id);
    show("command-error", payload.ok ? "" : payload.error.message);
    if (!payload.ok && onRefused) onRefused();
    if (payload.ok && payload.command === "app.quit") {
      quitting = true;
      connection("Stopping the scan…");
    }
  }
}

function connect() {
  const token = takeToken();
  if (!token) {
    connection("Not connected");
    notice("Open the link printed in the terminal to connect.");
    return;
  }
  socket = new WebSocket(`ws://${location.host}/ws`);
  socket.addEventListener("open", () => socket.send(JSON.stringify({ token })));
  socket.addEventListener("message", (event) => receive(JSON.parse(event.data)));
  socket.addEventListener("close", (event) => {
    renderApprovals([]);
    refusals.clear();
    if (quitting || event.code === 1001) {
      connection("Scan ended. You can close this tab.");
    } else if (event.code === 4401) {
      sessionStorage.removeItem(TOKEN_KEY);
      connection("Not connected");
      notice("This link is no longer valid. Open the one printed in the terminal.");
    } else if (event.code === 4429) {
      connection("Not connected");
      notice("Too many tabs are open. Close one and reload.");
    } else {
      connection("Connection lost, trying again…");
      setTimeout(connect, retryDelay);
      retryDelay = Math.min(retryDelay * 2, 15000);
    }
  });
}

$("quit").addEventListener("click", () => {
  if (confirm("Stop the scan and quit amberowl?")) command("app.quit", {});
});
addEventListener("hashchange", () => location.reload());
renderCollections();
connect();
