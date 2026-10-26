// The app talks only to its own origin; adim ui adds the PO token.

export async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch("/api" + path, opts);
  const raw = await resp.text();
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = null; }
  if (!resp.ok) {
    const err = new Error((data && data.error) || resp.status + " " + resp.statusText);
    err.status = resp.status;
    throw err;
  }
  return data;
}

// auditOf returns an engagement's audit entries, oldest first.
export async function auditOf(id) {
  const resp = await fetch("/api/v1/audit?engagement=" + encodeURIComponent(id), { credentials: "same-origin" });
  if (!resp.ok) throw new Error("audit log: " + resp.status);
  const raw = await resp.text();
  return raw.split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));
}

// startSession trades the secret from the link adim ui printed for a
// cookie, then removes it from the address bar.
export async function startSession() {
  const m = location.hash.match(/^#s=([0-9a-f]+)$/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  const resp = await fetch("/session", {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret: m[1] }),
  });
  if (!resp.ok) throw new Error("this link is not valid for this adim ui session");
}
