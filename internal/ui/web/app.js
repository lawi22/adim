// adim ui: the PO's GUI. It shows only what adimd renders, inserts every
// string as text, and every approval sends the exact hash it showed.
import { el, text } from "./dom.js";
import { api, auditOf, startSession } from "./api.js";

const $ = (id) => document.getElementById(id);
const state = { selected: null, engagements: [], snapshot: "", busy: false };

// --- who wrote what -------------------------------------------------------

// who labels an audit entry's author. Agents' words are tainted.
function who(e) {
  const d = e.data || {};
  if (e.actor === "po") return { label: "you", cls: "you" };
  if (e.actor.startsWith("pm:")) return { label: "PM agent · tainted", cls: "tainted" };
  if (e.actor.startsWith("worker:")) return { label: "worker · tainted", cls: "tainted" };
  if (e.event === "access.denied" && d.reported_by === "agent") return { label: "agent report · tainted", cls: "tainted" };
  return { label: e.actor, cls: "" };
}

const titles = {
  "engagement.created": "Engagement created",
  "brief.set": "Brief",
  "pm.approved": "PM approved",
  "proposal.submitted": "Proposal",
  "manifest.approved": "Proposal approved",
  "manifest.denied": "Proposal denied",
  "worker.provisioned": "Started",
  "worker.terminated": "Stopped",
  "worker.suspended": "Suspended",
  "worker.resumed": "Resumed",
  "engagement.started": "Workers running",
  "engagement.in_review": "In review",
  "inputs.snapshot": "Inputs handed over",
  "access.denied": "Denied",
  "check.result": "Check",
  "report.submitted": "PM report",
  "amendment.submitted": "Amendment",
  "amendment.approved": "Amendment approved",
  "amendment.denied": "Amendment denied",
  "iteration.rejected": "Rejected",
  "engagement.promoted": "Promoted",
  "engagement.closed": "Closed",
};

// body renders the parts of an entry worth reading, as text.
function body(e) {
  const d = e.data || {};
  const line = (label, v) => (v === undefined || v === null || v === "" ? null : el("div", {}, el("span", { class: "field" }, label + ": "), String(v)));
  switch (e.event) {
    case "engagement.created": return [line("repo", d.repo), line("commit", (d.commit || "").slice(0, 12))];
    case "brief.set": return el("div", { class: "body" }, d.brief);
    case "pm.approved": return [line("model", d.model), line("budget", d.token_budget), line("time", d.ttl_minutes + " min")];
    case "proposal.submitted":
      return [
        line("workers", (d.workers || []).join(", ")),
        d.rationale ? el("div", { class: "body tainted-text" }, d.rationale) : null,
        line("proposal sha256", d.manifests_sha256),
      ];
    case "manifest.denied": return line("reason", d.reason);
    case "worker.provisioned": return [line("worker", d.worker), line("role", d.role), line("model", d.model), line("budget", d.token_budget)];
    case "worker.terminated": return [line("worker", d.worker), line("reason", d.reason), line("exit", d.exit_code)];
    case "worker.suspended": case "worker.resumed": return [line("worker", d.worker), line("reason", d.reason)];
    case "access.denied":
      return [line("worker", d.worker), line("what", [d.tool, d.resource].filter(Boolean).join(" ")), el("div", { class: d.reported_by === "agent" ? "body tainted-text" : "body" }, d.reason)];
    case "check.result":
      return el("div", {}, el("span", { class: d.status === "pass" ? "pass" : d.status === "fail" ? "fail" : "" }, (d.status || "").toUpperCase() + " "), d.check, d.summary ? " — " + d.summary : "");
    case "report.submitted": return line("claims", `${d.claims} (${d.uncited} uncited, ${d.unresolved} unresolved)`);
    case "iteration.rejected": return el("div", { class: "body" }, d.feedback);
    case "engagement.promoted": return [line("branch", d.branch), line("commit", (d.commit || "").slice(0, 12))];
    default: {
      const s = JSON.stringify(d);
      return s && s !== "{}" ? el("pre", {}, s) : null;
    }
  }
}

function card(e) {
  const w = who(e);
  return el("div", { class: "card" },
    el("div", { class: "head" },
      el("span", {}, el("span", { class: "title" }, titles[e.event] || e.event), " ", el("span", { class: "who " + w.cls }, w.label)),
      el("span", { class: "when" }, "#" + e.seq + " · " + new Date(e.ts).toLocaleTimeString())),
    body(e));
}

// timeline folds runs of model calls into one line.
function timeline(entries) {
  const out = [];
  let calls = 0;
  const flush = () => { if (calls) out.push(el("div", { class: "folded" }, calls + " model call" + (calls > 1 ? "s" : ""))); calls = 0; };
  for (const e of entries) {
    if (e.event === "model.call") { calls++; continue; }
    flush();
    out.push(card(e));
  }
  flush();
  return out;
}

// --- views ----------------------------------------------------------------

function setStatus(msg, bad) {
  const s = $("status");
  text(s, msg || "");
  s.className = "status" + (bad ? " bad" : "");
}

function composer(placeholder, label, onSend) {
  const form = $("composer");
  const ta = $("composer-text");
  form.className = onSend ? "composer" : "composer hidden";
  ta.placeholder = placeholder || "";
  text($("composer-send"), label || "Send");
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    const v = ta.value.trim();
    if (!v || !onSend || state.busy) return;
    state.busy = true;
    try {
      await onSend(v);
      ta.value = "";
    } catch (err) {
      setStatus(err.message, true);
    } finally {
      state.busy = false;
    }
  };
}

function renderSidebar() {
  const ul = $("engagements");
  ul.replaceChildren(...state.engagements.map((e) =>
    el("li", { class: e.id === state.selected ? "selected" : "", on: { click: () => select(e.id) } },
      el("span", { class: "id" }, e.id),
      el("span", { class: "sub" }, e.repo, el("span", { class: "badge " + e.state }, e.state)))));
}

async function renderNew() {
  state.snapshot = "new";
  const repos = await api("GET", "/v1/repos");
  const repo = el("select", { id: "repo" }, repos.length ? repos.map((r) => el("option", { value: r }, r)) : el("option", { value: "" }, "no git repos under ADIM_REPOS"));
  const commit = el("input", { placeholder: "HEAD", id: "commit" });
  $("view").replaceChildren(
    el("h1", {}, "New engagement"),
    el("div", { class: "meta" }, "Pick a repo, then describe what you want done. A PM agent will plan it and ask you before anything runs."),
    el("div", { class: "card" },
      el("div", { class: "row" }, el("span", { class: "field" }, "repo"), repo, el("span", { class: "field" }, "commit"), commit)));
  composer("Describe what you want done…", "Create", async (brief) => {
    if (!repo.value) throw new Error("pick a repo");
    const e = await api("POST", "/v1/engagements", { repo: repo.value, commit: commit.value.trim() });
    await api("PUT", `/v1/engagements/${e.id}/brief`, { brief });
    await refreshList();
    await select(e.id);
  });
}

// actionCard is what the engagement waits on from the PO, if M9 handles it.
async function actionCard(e) {
  if (e.state === "draft" && e.brief && !(e.pm && ["pending", "running", "suspended"].includes(e.pm.state))) {
    const v = await api("GET", `/v1/engagements/${e.id}/pm`);
    const start = el("button", { class: "primary", type: "button" }, "Start PM");
    start.addEventListener("click", async () => {
      start.disabled = true;
      try {
        await api("POST", `/v1/engagements/${e.id}/pm/approve`, { manifest_sha256: v.manifest_sha256 });
        await refresh();
      } catch (err) {
        setStatus(err.message, true);
        start.disabled = false;
      }
    });
    return el("div", { class: "card action" },
      el("div", { class: "head" }, el("span", { class: "title" }, "Start the PM"), el("span", { class: "who" }, "rendered by the broker")),
      el("div", { class: "hint" }, "The PM reads the brief and the code, proposes workers, follows them through review and reports. It cannot write code, and everything it proposes still needs you."),
      el("pre", {}, v.blast_radius),
      el("div", { class: "row" }, start, el("span", { class: "hint mono" }, "approves manifest " + v.manifest_sha256.slice(0, 16) + "…")));
  }
  if (e.state === "proposed") {
    return el("div", { class: "card action" },
      el("div", { class: "title" }, "The proposal is waiting for your decision"),
      el("div", { class: "hint" }, "Review and approve it with `adim approve " + e.id + "` (approving in the GUI comes in M10)."));
  }
  if (e.state === "in_review") {
    return el("div", { class: "card action" },
      el("div", { class: "title" }, "Ready for review"),
      el("div", { class: "hint" }, "Run `adim review " + e.id + "`, then promote or reject (in the GUI in M10)."));
  }
  return null;
}

async function renderEngagement(id) {
  const [e, entries] = await Promise.all([api("GET", `/v1/engagements/${id}`), auditOf(id)]);
  const snap = JSON.stringify([e, entries.length]);
  if (snap === state.snapshot) return;
  state.snapshot = snap;
  const action = await actionCard(e);
  $("view").replaceChildren(
    el("h1", { class: "mono" }, e.id),
    el("div", { class: "meta" },
      el("span", { class: "badge " + e.state }, e.state),
      el("span", {}, e.repo + " @ " + e.commit.slice(0, 12)),
      e.iteration ? el("span", {}, "iteration " + e.iteration) : null,
      e.pm ? el("span", {}, "PM " + e.pm.state) : null),
    action,
    timeline(entries));
  if (e.state === "draft" && !e.brief) {
    composer("Write the brief…", "Set brief", async (brief) => {
      await api("PUT", `/v1/engagements/${id}/brief`, { brief });
      await refresh();
    });
  } else {
    composer(null);
  }
}

// --- navigation and polling -----------------------------------------------

async function select(id) {
  state.selected = id;
  state.snapshot = "";
  renderSidebar();
  await refresh();
}

async function refreshList() {
  state.engagements = (await api("GET", "/v1/engagements")) || [];
  state.engagements.sort((a, b) => (a.id < b.id ? 1 : -1));
  renderSidebar();
}

async function refresh() {
  try {
    await refreshList();
    if (state.selected === "new") {
      if (state.snapshot !== "new") await renderNew();
    } else if (state.selected) {
      await renderEngagement(state.selected);
    } else {
      state.snapshot = "";
      $("view").replaceChildren(el("div", { class: "hint" }, "Pick an engagement, or start a new one."));
      composer(null);
    }
    setStatus("connected to adimd");
  } catch (err) {
    setStatus(err.status === 401 ? "no session: open the link adim ui printed" : err.message, true);
  }
}

async function main() {
  $("new").addEventListener("click", () => select("new"));
  try {
    await startSession();
  } catch (err) {
    setStatus(err.message, true);
    return;
  }
  await refresh();
  setInterval(() => { if (!state.busy) refresh(); }, 2000);
}

main();
