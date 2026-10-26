// Every node the app builds goes through el: strings become text nodes,
// never markup, so nothing an agent wrote can inject HTML (invariant 11).

const allowedAttrs = new Set(["type", "placeholder", "disabled", "rows", "title", "for", "id", "value", "selected"]);

export function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
    else if (k === "value") node.value = v;
    else if (allowedAttrs.has(k)) node.setAttribute(k, v === true ? "" : String(v));
    else throw new Error("el: attribute " + k + " is not allowed");
  }
  append(node, children);
  return node;
}

function append(node, children) {
  for (const c of children) {
    if (c === undefined || c === null || c === false) continue;
    if (Array.isArray(c)) append(node, c);
    else if (c instanceof Node) node.appendChild(c);
    else node.appendChild(document.createTextNode(String(c)));
  }
}

// text replaces a node's content with plain text.
export function text(node, s) {
  node.textContent = String(s);
}

// nodes flattens arrays and drops empty values, for replaceChildren,
// which takes nodes and strings only. Strings become text nodes.
export function nodes(...children) {
  const out = [];
  const add = (c) => {
    if (c === undefined || c === null || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else if (c instanceof Node) out.push(c);
    else out.push(document.createTextNode(String(c)));
  };
  children.forEach(add);
  return out;
}
