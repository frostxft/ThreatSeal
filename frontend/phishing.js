const el = (id) => document.getElementById(id);
const add = (parent, tag, text, cls) => {
  const item = document.createElement(tag);
  item.textContent = text;
  if (cls) item.className = cls;
  parent.append(item);
  return item;
};

async function get(path, options) {
  const response = await fetch("/v1/email" + path, options);
  if (!response.ok) throw new Error("The email check is unavailable or the input is invalid.");
  return response.json();
}

const inspection = el("email-inspection");
const status = el("email-status");
const input = el("raw-message");
const form = el("email-form");
const liveBtn = el("email-live-btn");
let listRequest = 0;
let detailRequest = 0;
let loadedSample = null;
let selectedId = null;

function setSelected(id, live) {
  selectedId = id;
  liveBtn.setAttribute("aria-pressed", String(live));
  for (const btn of el("email-flags").querySelectorAll("button")) {
    btn.setAttribute("aria-pressed", String(!live && btn.dataset.id === id));
  }
}

function openLiveCheck() {
  ++detailRequest;
  setSelected(null, true);
  form.hidden = false;
  inspection.hidden = true;
  inspection.replaceChildren();
  el("live-status").textContent = "";
  input.focus();
}

function pill(parent, item) {
  add(parent, "span", item.verdict + " · " + item.score, "email-pill " + item.verdict);
  if (item.duplicate_count > 1) add(parent, "span", "×" + item.duplicate_count, "email-pill");
  if (item.synthetic) add(parent, "span", "Synthetic", "email-pill");
}

function show(item) {
  inspection.replaceChildren();
  add(inspection, "h2", item.subject || item.display_name || item.sender || "Email inspection");
  pill(inspection, item);
  add(inspection, "p", [item.display_name, item.sender, item.ts?.replace("T", " ")].filter(Boolean).join(" · "));
  const auth = item.auth_status === "not_present_in_source"
    ? "CERT does not include SPF, DKIM or DMARC headers."
    : item.auth_status === "header_claims_unverified"
      ? "The message supplies authentication claims. They have not been independently verified."
      : "No SPF, DKIM or DMARC claims were present.";
  add(inspection, "p", auth);
  if (item.recipients_preview.length) {
    add(inspection, "p", "Recipients · " + item.recipients_preview.join(", "));
  }
  if (item.linked_case_url?.startsWith("/?actor=")) {
    const link = add(inspection, "a", "Open linked investigation", "email-case-link");
    link.href = item.linked_case_url;
  }
  if (item.reasons.length) {
    const reasons = add(inspection, "ul", "");
    for (const reason of item.reasons) add(reasons, "li", reason.explanation + " (+" + reason.points + ")");
  } else {
    add(inspection, "p", "No configured signals matched this message.");
  }
}

async function openFlag(item) {
  const request = ++detailRequest;
  setSelected(item.id, false);
  form.hidden = true;
  inspection.hidden = false;
  inspection.textContent = "Loading email details…";
  try {
    const result = await get("/" + encodeURIComponent(item.id));
    if (request === detailRequest) show(result);
  } catch (error) {
    if (request === detailRequest) {
      inspection.textContent = error.message;
      status.textContent = error.message;
    }
  }
}

async function refresh() {
  const request = ++listRequest;
  const queue = el("email-flags");
  queue.replaceChildren();
  status.textContent = "Loading email alerts…";
  try {
    const items = await get("/flags?source=" + el("email-source").value);
    if (request !== listRequest) return;
    status.textContent = items.length ? items.length + " messages in this view" : "No messages in this view.";
    for (const item of items) {
      const row = add(queue, "button", "");
      row.type = "button";
      row.dataset.id = item.id;
      row.setAttribute("aria-pressed", String(item.id === selectedId));
      add(row, "strong", item.subject || item.display_name || item.sender || item.id);
      pill(row, item);
      add(row, "small", item.top_reason || "No configured signals");
      row.addEventListener("click", () => openFlag(item));
    }
  } catch (error) {
    if (request === listRequest) status.textContent = error.message;
  }
}

function switchView(email) {
  el("case-view").hidden = email;
  el("email-view").hidden = !email;
  el("cases-tab").setAttribute("aria-pressed", String(!email));
  el("email-tab").setAttribute("aria-pressed", String(email));
  const url = new URL(location.href);
  if (email) url.searchParams.set("view", "email");
  else url.searchParams.delete("view");
  history.replaceState(null, "", url);
  if (email) refresh();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const request = ++detailRequest;
  const liveStatus = el("live-status");
  const button = form.querySelector('[type="submit"]');
  const raw = input.value;
  const isFixture = loadedSample === raw;
  liveStatus.textContent = "Checking email…";
  button.disabled = true;
  try {
    const item = await get("/analyze", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({raw_eml: raw}),
    });
    if (request === detailRequest) {
      inspection.hidden = false;
      show({...item, synthetic: isFixture});
    }
    liveStatus.textContent = "Check complete";
  } catch (error) {
    liveStatus.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

try {
  const fixtures = await get("/samples");
  for (const [id, title] of [
    ["ceo", "CEO fraud"], ["lookalike", "Lookalike + SPF fail"], ["newsletter", "Benign newsletter"],
  ]) {
    const sample = fixtures.find((item) => item.id === id);
    if (!sample?.raw_eml) continue;
    const button = add(el("email-loaders"), "button", title);
    button.type = "button";
    button.addEventListener("click", () => {
      input.value = loadedSample = sample.raw_eml;
      input.focus();
    });
  }
  el("views").hidden = false;
  el("cases-tab").addEventListener("click", () => switchView(false));
  el("email-tab").addEventListener("click", () => switchView(true));
  liveBtn.addEventListener("click", openLiveCheck);
  el("email-source").addEventListener("change", refresh);
  const initialEmail = new URL(location.href).searchParams.get("view") === "email";
  if (initialEmail) switchView(true);
} catch {
  // A checkpoint 1 or policy-disabled server has no email routes.
}
