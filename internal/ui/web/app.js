// adim ui: the PO's GUI. It shows only what adimd renders, inserts every
// string as text, and every approval sends the exact hash it showed.
import { el, nodes, text } from "./dom.js";
import { api, auditOf, startSession } from "./api.js";
import { timeline } from "./timeline.js";
import { action, button, workers } from "./actions.js";
import { review } from "./review.js";

const $ = (id) => document.getElementById(id);
const state = {
  selected: null, // null, "new" or an engagement id
  tab: "timeline",
  engagements: [],
  snapshot: "",
  busy: false,
  overrides: new Set(),
  events: null,
};

function setStatus(msg, bad) {
  const s = $("status");
  text(s, msg || "");
  s.className = "status" + (bad ? " bad" : "");
}

// ctx is what the cards need from the app.
const ctx = {
  refresh: () => refresh(true),
  error: (err) => setStatus(err.message, true),
  tab: (t) => { state.tab = t; return refresh(true); },
  jump: (seq) => jump(seq),
  overrides: state.overrides,
};

function composer(mode) {
  const form = $("composer");
  const ta = $("composer-text");
  form.className = mode ? "composer" : "composer hidden";
  if (!mode) return;
  ta.placeholder = mode.placeholder;
  text($("composer-send"), mode.label);
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    const v = ta.value.trim();
    if (!v || state.busy) return;
    state.busy = true;
    try {
      await mode.send(v);
      ta.value = "";
      await refresh(true);
    } catch (err) {
      setStatus(err.message, true);
    } finally {
      state.busy = false;
    }
  };
}

function renderSidebar() {
  $("engagements").replaceChildren(...state.engagements.map((e) =>
    el("li", { class: e.id === state.selected ? "selected" : "", on: { click: () => select(e.id) } },
      el("span", { class: "id" }, e.id),
      el("span", { class: "sub" }, e.repo, el("span", { class: "badge " + e.state }, e.state)))));
}

async function renderNew() {
  const repos = await api("GET", "/v1/repos");
  const repo = el("select", { id: "repo" }, repos.length ? repos.map((r) => el("option", { value: r }, r)) : el("option", { value: "" }, "no git repos under ADIM_REPOS"));
  const commit = el("input", { placeholder: "HEAD", id: "commit" });
  $("view").replaceChildren(...nodes(
    el("h1", {}, "New engagement"),
    el("div", { class: "meta" }, "Pick a repo, then describe what you want done. A PM agent will plan it and ask you before anything runs."),
    el("div", { class: "card" },
      el("div", { class: "row" }, el("span", { class: "field" }, "repo"), repo, el("span", { class: "field" }, "commit"), commit))));
  composer({
    placeholder: "Describe what you want done…", label: "Create",
    send: async (brief) => {
      if (!repo.value) throw new Error("pick a repo");
      const e = await api("POST", "/v1/engagements", { repo: repo.value, commit: commit.value.trim() });
      await api("PUT", `/v1/engagements/${e.id}/brief`, { brief });
      await select(e.id);
    },
  });
}

function tabs(e) {
  const tab = (name, label, enabled) => el("button", {
    class: "tab" + (state.tab === name ? " active" : ""), type: "button", disabled: !enabled, id: "tab-" + name,
    on: { click: () => { state.tab = name; refresh(true); } },
  }, label);
  const verifyBtn = button("Verify log", "", verify, ctx);
  verifyBtn.id = "verify";
  let closeBtn = null;
  if (e.state !== "closed") {
    closeBtn = button("Close", "", async () => {
      if (!window.confirm(`Close ${e.id}? Every container stops and the sandboxes are archived.`)) return;
      await api("POST", `/v1/engagements/${e.id}/close`);
    }, ctx);
    closeBtn.id = "close";
  }
  return el("div", { class: "tabs" },
    tab("timeline", "Timeline", true),
    tab("review", "Review", Boolean(e.review)),
    el("span", { class: "spacer" }),
    verifyBtn, closeBtn);
}

async function verify() {
  const resp = await fetch("/local/verify", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: "{}" });
  const r = await resp.json();
  if (!r.ok) throw new Error("audit log check failed: " + (r.error || resp.status));
  let msg = `audit log OK: ${r.entries} entries`;
  if (r.witness) msg += `; consistent with ${r.witness.anchors} witness anchor(s), last at #${r.witness.last_seq}`;
  setStatus(msg);
  state.verified = msg;
}

async function renderEngagement(id, force) {
  const [e, entries] = await Promise.all([api("GET", `/v1/engagements/${id}`), auditOf(id)]);
  if (state.tab === "review" && !e.review) state.tab = "timeline";
  const reviewed = state.tab === "review" ? await review(e, ctx) : null;
  const snap = JSON.stringify([state.tab, e, entries.length, reviewed && reviewed.key]);
  if (snap === state.snapshot && !force) return;
  state.snapshot = snap;
  const act = await action(e, ctx);
  $("view").replaceChildren(...nodes(
    el("h1", { class: "mono" }, e.id),
    el("div", { class: "meta" },
      el("span", { class: "badge " + e.state, id: "state" }, e.state),
      el("span", {}, e.repo + " @ " + e.commit.slice(0, 12)),
      e.iteration ? el("span", { id: "iteration" }, "iteration " + e.iteration) : null,
      e.promotion ? el("span", { class: "mono", id: "promoted" }, "promoted to " + e.promotion.branch) : null),
    tabs(e),
    state.tab === "review" ? reviewed.nodes : [act.card, workers(e, ctx), timeline(entries)]));
  if (e.state === "draft" && !e.brief) {
    composer({ placeholder: "Write the brief…", label: "Set brief", send: (brief) => api("PUT", `/v1/engagements/${id}/brief`, { brief }) });
  } else {
    composer(act.compose || null);
  }
}

// jump shows a timeline card, from a citation in the PM's report.
async function jump(seq) {
  state.tab = "timeline";
  await refresh(true);
  const card = document.getElementById("seq-" + seq);
  if (!card) return;
  card.scrollIntoView({ block: "center" });
  card.classList.add("flash");
  setTimeout(() => card.classList.remove("flash"), 1600);
}

// --- navigation and live updates ------------------------------------------

function follow(id) {
  if (state.events) state.events.close();
  state.events = null;
  if (!id || id === "new") return;
  const es = new EventSource("/api/v1/events?engagement=" + encodeURIComponent(id));
  let pending = null;
  es.addEventListener("entry", () => {
    clearTimeout(pending);
    pending = setTimeout(() => refresh(false), 150);
  });
  state.events = es;
}

async function select(id) {
  state.selected = id;
  state.tab = "timeline";
  state.snapshot = "";
  state.overrides.clear();
  follow(id);
  await refresh(true);
}

async function refresh(force) {
  try {
    state.engagements = ((await api("GET", "/v1/engagements")) || []).sort((a, b) => (a.id < b.id ? 1 : -1));
    renderSidebar();
    if (state.selected === "new") {
      if (state.snapshot !== "new") {
        state.snapshot = "new";
        await renderNew();
      }
    } else if (state.selected) {
      await renderEngagement(state.selected, force);
    } else if (state.snapshot !== "empty") {
      state.snapshot = "empty";
      $("view").replaceChildren(el("div", { class: "hint" }, "Pick an engagement, or start a new one."));
      composer(null);
    }
    if (!$("status").classList.contains("bad") && !state.verified) setStatus("connected to adimd");
  } catch (err) {
    setStatus(err.status === 401 ? "no session: open the link adim ui printed" : err.message, true);
  }
}

async function main() {
  $("new").addEventListener("click", () => select("new"));
  // Clicking the status line dismisses an error or a check result.
  $("status").addEventListener("click", () => { state.verified = null; setStatus("connected to adimd"); });
  try {
    await startSession();
  } catch (err) {
    setStatus(err.message, true);
    return;
  }
  await refresh(true);
  // The event stream drives the selected engagement; this keeps the list
  // and the clocks fresh.
  setInterval(() => { if (!state.busy) refresh(false); }, 5000);
}

main();
