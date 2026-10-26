// Cards for what an engagement waits on from the PO. Each shows what the
// broker rendered, and each approval sends the exact hash it showed.
import { el } from "./dom.js";
import { api } from "./api.js";

// button runs fn once per click, disabling itself meanwhile.
export function button(label, cls, fn, ctx) {
  const b = el("button", { class: cls || "", type: "button" }, label);
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await fn();
      await ctx.refresh();
    } catch (err) {
      ctx.error(err);
    } finally {
      b.disabled = false;
    }
  });
  return b;
}

const short = (h) => (h || "").slice(0, 16) + "…";

function startPM(e, v, ctx) {
  return el("div", { class: "card action", id: "start-pm" },
    el("div", { class: "head" }, el("span", { class: "title" }, "Start the PM"), el("span", { class: "who" }, "rendered by the broker")),
    el("div", { class: "hint" }, "The PM reads the brief and the code, proposes workers, follows them through review and reports. It cannot write code, and everything it proposes still needs you."),
    el("pre", {}, v.blast_radius),
    el("div", { class: "row" },
      button("Start PM", "primary", () => api("POST", `/v1/engagements/${e.id}/pm/approve`, { manifest_sha256: v.manifest_sha256 }), ctx),
      el("span", { class: "hint mono" }, "approves manifest " + short(v.manifest_sha256))));
}

function proposal(e, v, ctx) {
  return el("div", { class: "card action", id: "proposal" },
    el("div", { class: "head" }, el("span", { class: "title" }, "Proposal #" + e.proposal.number + ": " + v.workers.map((w) => w.worker).join(", ")),
      el("span", { class: "who" }, "rendered by the broker")),
    v.rationale ? [el("div", { class: "field" }, "Rationale (written by the proposer; it grants nothing):"), el("div", { class: "body tainted-text" }, v.rationale)] : null,
    v.workers.map((w) => el("pre", {}, w.blast_radius)),
    el("div", { class: "row" },
      button("Approve", "primary", () => api("POST", `/v1/engagements/${e.id}/approve`, { manifests_sha256: v.manifests_sha256 }), ctx),
      el("span", { class: "hint mono" }, "approves proposal " + short(v.manifests_sha256)),
      el("span", { class: "hint" }, "To deny it, write your reason below.")));
}

function amendment(e, v, ctx) {
  return el("div", { class: "card action", id: "amendment" },
    el("div", { class: "head" }, el("span", { class: "title" }, `Amendment #${v.number} for ${v.worker}`),
      el("span", { class: "who" }, `${v.worker} is ${v.worker_state}, ${v.tokens_used} tokens used`)),
    v.rationale ? el("div", { class: "body tainted-text" }, v.rationale) : null,
    el("ul", {}, v.changes.map((c) => el("li", {}, el("span", { class: "mono" }, c.field), `: ${c.old} → ${c.new} `, el("span", { class: "hint" }, "(" + c.when + ")")))),
    el("pre", {}, v.blast_radius),
    el("div", { class: "row" },
      button("Approve amendment", "primary", () => api("POST", `/v1/engagements/${e.id}/amendment/approve`, { manifest_sha256: v.manifest_sha256 }), ctx),
      el("span", { class: "hint" }, "To deny it, write your reason below.")));
}

function timeLeft(deadline) {
  const ms = new Date(deadline) - Date.now();
  if (!deadline || isNaN(ms)) return "";
  if (ms <= 0) return "time up";
  const m = Math.floor(ms / 60000);
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min left` : `${m} min left`;
}

// workers is the panel of an engagement's workers and the PM.
export function workers(e, ctx) {
  const all = Object.values(e.workers || {}).sort((a, b) => (a.name < b.name ? -1 : 1));
  if (e.pm) all.push(e.pm);
  if (!all.length) return null;
  const live = (w) => w.state === "running" || w.state === "suspended";
  return el("div", { class: "card", id: "workers" },
    el("div", { class: "title" }, "Workers"),
    el("table", { class: "workers" },
      el("tr", {}, ["name", "role", "state", "model", "tokens", "calls", "time", ""].map((h) => el("th", {}, h))),
      all.map((w) => el("tr", {},
        el("td", { class: "mono" }, w.name), el("td", {}, w.role), el("td", {}, el("span", { class: "badge " + w.state }, w.state)),
        el("td", { class: "mono" }, w.model), el("td", {}, `${w.tokens_used}/${w.token_budget}`), el("td", {}, w.calls),
        el("td", {}, live(w) ? timeLeft(w.deadline) : w.exit_code !== undefined && w.exit_code !== null ? "exit " + w.exit_code : ""),
        el("td", {}, w.name !== "pm" && w.state === "running"
          ? button("Suspend", "", () => api("POST", `/v1/engagements/${e.id}/workers/${w.name}/suspend`), ctx) : null,
        w.name !== "pm" && live(w)
          ? button("Terminate", "", async () => {
            if (!window.confirm(`Terminate ${w.name}? Its workspace stays for review.`)) return;
            await api("POST", `/v1/engagements/${e.id}/workers/${w.name}/terminate`);
          }, ctx) : null)))));
}

// action returns the card for what the engagement waits on, and the
// composer mode that goes with it.
export async function action(e, ctx) {
  if (e.amendment) {
    const v = await api("GET", `/v1/engagements/${e.id}/amendment`);
    return { card: amendment(e, v, ctx), compose: { placeholder: "Why you deny the amendment…", label: "Deny amendment", send: (reason) => api("POST", `/v1/engagements/${e.id}/amendment/deny`, { reason }) } };
  }
  if (e.state === "draft" && e.brief && !(e.pm && ["pending", "running", "suspended"].includes(e.pm.state))) {
    const v = await api("GET", `/v1/engagements/${e.id}/pm`);
    return { card: startPM(e, v, ctx) };
  }
  if (e.state === "draft" && e.denial) {
    return { card: el("div", { class: "card" }, el("div", { class: "title" }, "You denied the proposal"), el("div", { class: "body" }, e.denial), el("div", { class: "hint" }, "The PM is revising it.")) };
  }
  if (e.state === "proposed") {
    const v = await api("GET", `/v1/engagements/${e.id}/proposal`);
    return { card: proposal(e, v, ctx), compose: { placeholder: "Why you deny the proposal…", label: "Deny", send: (reason) => api("POST", `/v1/engagements/${e.id}/deny`, { reason }) } };
  }
  if (e.state === "in_review") {
    const ready = e.review && e.review.state === "done";
    return {
      card: el("div", { class: "card action", id: "review-ready" },
        el("div", { class: "title" }, ready ? "Ready for your review" : "The broker is checking the work…"),
        ready ? el("div", { class: "row" }, button("Open review", "primary", async () => ctx.tab("review"), ctx)) : null),
      compose: ready ? { placeholder: "Feedback for the next iteration…", label: "Reject", send: (feedback) => api("POST", `/v1/engagements/${e.id}/reject`, { feedback }) } : null,
    };
  }
  return {};
}
