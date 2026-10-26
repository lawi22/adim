// The review screen: the broker's checks, what was refused, the PM's
// report with its citations resolved, the diffs, and the promotion.
import { el } from "./dom.js";
import { api } from "./api.js";
import { button } from "./actions.js";

function checks(v) {
  if (!v.checks) return el("div", { class: "card" }, "Not checked yet.");
  if (v.checks.state === "checking") return el("div", { class: "card" }, "The broker is still checking this iteration…");
  if (v.checks.state === "error") return el("div", { class: "card" }, el("span", { class: "fail" }, "The checks could not run: "), v.checks.error);
  return el("div", { class: "card", id: "checks" },
    el("div", { class: "head" }, el("span", { class: "title" }, "Checks"), el("span", { class: "who" }, "run by the broker; evidence, not proof")),
    (v.results || []).map((r) => el("div", { class: "check" },
      el("span", { class: "check-status " + r.status }, r.status.toUpperCase()), " ", el("span", { class: "mono" }, r.name), " — ", r.summary,
      (r.findings || []).length ? el("ul", {}, r.findings.map((f) => el("li", { class: "mono" }, `${f.path || ""}${f.line ? ":" + f.line : ""} ${f.rule}${f.detail ? ": " + f.detail : ""}`))) : null,
      r.status === "fail" && r.output ? el("pre", { class: "tainted-text" }, r.output.split("\n").slice(-30).join("\n")) : null)),
    el("div", { class: "hint mono" }, "checks " + v.checks.checks_sha256));
}

function denials(v) {
  return el("div", { class: "card", id: "denials" },
    el("div", { class: "head" }, el("span", { class: "title" }, "Denied attempts"), el("span", { class: "who tainted" }, "reasons are tainted")),
    v.denials.length ? el("ul", {}, v.denials.map((d) => el("li", {},
      el("span", { class: "mono" }, "#" + d.seq + " " + d.worker + " "), [d.tool, d.resource].filter(Boolean).join(" "), ": ", d.reason,
      el("span", { class: "hint" }, " (reported by " + d.reported_by + ")")))) : el("div", { class: "hint" }, "None."));
}

function report(v, ctx) {
  const r = v.report;
  if (!r) return null;
  return el("div", { class: "card", id: "report" },
    el("div", { class: "head" }, el("span", { class: "title" }, "PM report"),
      el("span", { class: "who tainted" }, `written by the PM, tainted · ${r.claims.length} claims, ${r.uncited} uncited, ${r.unresolved} unresolved`)),
    el("div", { class: "body tainted-text" }, r.summary),
    el("ol", {}, r.claims.map((c) => el("li", { class: "claim" },
      el("span", { class: "flag " + (c.flag ? "bad" : "ok") }, c.flag ? c.flag.toUpperCase() : "cited"), " ", c.text,
      el("div", { class: "cites" }, c.cites.map((ci) => ci.resolved
        ? el("button", { class: "cite", type: "button", on: { click: () => ctx.jump(ci.seq) } }, `#${ci.seq} ${ci.event} by ${ci.actor}${ci.worker ? " (" + ci.worker + ")" : ""}`)
        : el("span", { class: "cite bad" }, `#${ci.seq}: not an entry of this engagement`)))))));
}

function diff(text) {
  return el("pre", { class: "diff" }, text.split("\n").map((l) =>
    el("div", { class: l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : "" }, l || " ")));
}

function files(v) {
  if (!v.files) return null;
  return el("div", { class: "card", id: "files" },
    el("div", { class: "head" }, el("span", { class: "title" }, `Changes (${v.files.length})`), el("span", { class: "who tainted" }, "written by agents; tainted until you promote")),
    v.files.length ? v.files.map((f) => [
      el("div", { class: "file" }, el("span", { class: "mono" }, f.status + " " + f.path), el("span", { class: "hint" }, " " + f.worker)),
      diff(f.diff),
      f.truncated ? el("div", { class: "hint" }, "diff truncated") : null,
    ]) : el("div", { class: "hint" }, "No changes."));
}

// promote offers promotion of exactly the review shown. Failed checks
// need an override each; the path policy cannot be overridden.
function promote(e, v, ctx) {
  if (e.state !== "in_review" || !v.checks || v.checks.state !== "done") return null;
  const failed = (v.results || []).filter((r) => r.status === "fail");
  const blocked = failed.some((r) => r.name === "path_policy");
  const boxes = failed.filter((r) => r.name !== "path_policy").map((r) => {
    const box = el("input", { type: "checkbox", id: "override-" + r.name });
    box.checked = ctx.overrides.has(r.name);
    box.addEventListener("change", () => { box.checked ? ctx.overrides.add(r.name) : ctx.overrides.delete(r.name); update(); });
    return { name: r.name, box };
  });
  const go = button("Promote", "primary", async () => {
    if (!window.confirm(`Promote ${e.id} iteration ${v.iteration} to branch adim/${e.id}?`)) return;
    await api("POST", `/v1/engagements/${e.id}/promote`, {
      iteration: v.iteration, checks_sha256: v.checks.checks_sha256, overrides: boxes.filter((b) => b.box.checked).map((b) => b.name),
    });
  }, ctx);
  go.id = "promote";
  function update() { go.disabled = blocked || boxes.some((b) => !b.box.checked); }
  update();
  return el("div", { class: "card action", id: "promotion" },
    el("div", { class: "title" }, "Promote"),
    blocked ? el("div", { class: "fail" }, "The path policy failed: this iteration cannot be promoted. Reject it, or close the engagement.") : null,
    boxes.length ? [el("div", { class: "hint" }, "These checks failed. Tick each one you accept:"),
      boxes.map((b) => el("label", { class: "override" }, b.box, " accept failed ", el("span", { class: "mono" }, b.name)))] : null,
    el("div", { class: "row" }, go, el("span", { class: "hint" }, `creates branch adim/${e.id} from ${e.commit.slice(0, 12)}; nothing else in the repo changes`)),
    el("div", { class: "hint" }, "To reject this iteration instead, write your feedback below."));
}

export async function review(e, ctx) {
  const v = await api("GET", `/v1/engagements/${e.id}/review`);
  return { key: JSON.stringify([v.checks, v.report ? v.report.claims.length : 0, v.denials.length]), nodes: [promote(e, v, ctx), checks(v), report(v, ctx), denials(v), files(v)] };
}
