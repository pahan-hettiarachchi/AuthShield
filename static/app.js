const list = document.getElementById("accounts");
const search = document.getElementById("search");
const csrf = document.getElementById("csrf").value;

// textContent (never innerHTML) stops account names from injecting HTML
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

const cards = new Map(); // id -> card state, so buttons are not rebuilt every second

function createCard(a) {
  const title = el("h2", { textContent: a.name });
  const badge = el("span", { className: "period-badge", textContent: `${a.period}s` });
  const head = el("div", { className: "card-head" }, title, badge);
  const code = el("p", { className: "code" });
  const bar = el("progress", { max: a.period });
  const left = el("p", { className: "hint timer" });
  const meta = el("div", { className: "card-meta" }, left);
  const copy = el("button", { type: "button", textContent: "Copy" });

  let copyTimer = null;
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      copy.textContent = "Copied";
      copy.classList.add("is-copied");
    } catch {
      copy.textContent = "Copy failed";
    }
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copy.textContent = "Copy";
      copy.classList.remove("is-copied");
    }, 2000);
  };

  const remove = el("form", { method: "post", action: `/delete/${a.id}` },
    el("input", { type: "hidden", name: "csrf", value: csrf }),
    el("button", { className: "danger-ghost", textContent: "Delete" }));
  remove.onsubmit = () => confirm(`Delete ${a.name}?`);

  const node = el("article", { className: "card" },
    head, code, bar, meta,
    el("div", { className: "row" }, copy, remove));
  list.append(node);
  return { node, title, badge, code, bar, left, name: a.name };
}

const empty = el("p", {
  className: "empty",
  textContent: "No accounts to show. Add a test key or otpauth:// link below.",
});
list.append(empty);

function applyFilter() {
  const term = search.value.trim().toLowerCase();
  let visible = 0;
  for (const c of cards.values()) {
    const match = c.name.toLowerCase().includes(term);
    c.node.hidden = !match;
    if (match) visible++;
  }
  empty.hidden = visible > 0;
}

async function refresh() {
  const response = await fetch("/api/codes");
  if (response.status === 401) return location.reload();
  const data = await response.json();
  const seen = new Set();

  for (const a of data) {
    seen.add(a.id);
    if (!cards.has(a.id)) cards.set(a.id, createCard(a));
    const c = cards.get(a.id);
    c.name = a.name;
    c.title.textContent = a.name;
    c.badge.textContent = `${a.period}s`;
    c.code.textContent = a.code;
    c.bar.max = a.period;
    c.bar.value = a.remaining;
    c.left.textContent = `${a.remaining}s remaining`;
    c.node.dataset.low = a.remaining <= 5 ? "true" : "false";
  }

  for (const [id, c] of cards) {
    if (!seen.has(id)) {
      c.node.remove();
      cards.delete(id);
    }
  }

  applyFilter();
}

search.oninput = applyFilter;
refresh();
setInterval(refresh, 1000);