// The timeline: every audit entry of an engagement as a card, labeled
// with who wrote it. Agents' words are marked tainted.
import { el } from "./dom.js";

// --- who wrote what -------------------------------------------------------

// who labels an audit entry's author. Agents' words are tainted.
export function who(e) {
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
  return el("div", { class: "card", id: "seq-" + e.seq },
    el("div", { class: "head" },
      el("span", {}, el("span", { class: "title" }, titles[e.event] || e.event), " ", el("span", { class: "who " + w.cls }, w.label)),
      el("span", { class: "when" }, "#" + e.seq + " · " + new Date(e.ts).toLocaleTimeString())),
    body(e));
}

// timeline folds runs of model calls into one line.
export function timeline(entries) {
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

