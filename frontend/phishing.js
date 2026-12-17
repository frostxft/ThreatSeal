import { get, postJson } from "./api.js";

const el = (id) => document.getElementById(id);

function add(parent, tag, text, cls) {
  const item = document.createElement(tag);
  if (cls) item.className = cls;
  if (text !== null && text !== undefined) item.textContent = String(text);
  parent.append(item);
  return item;
}

const views = el("views");
const casesTab = el("cases-tab");
const emailTab = el("email-tab");
const caseView = el("case-view");
const emailView = el("email-view");
const sourceFilters = el("email-source-filters");
const status = el("email-status");
const queue = el("email-flags");
const inspection = el("email-inspection");
const liveBtn = el("email-live-btn");
const livePane = el("email-live-pane");
const liveClose = el("email-live-close");
const liveResult = el("email-live-result");
const liveStatus = el("live-status");
const loaders = el("email-loaders");
const form = el("email-form");
const input = el("raw-message");

let activeSource = "all";
let listRequest = 0;
let detailRequest = 0;
let loadedSample = null;
let selectedId = null;
let liveMode = false;

function syncQueueSelection() {
  if (!queue) return;
  for (const btn of queue.querySelectorAll("button")) {
    btn.setAttribute("aria-pressed", String(!liveMode && btn.dataset.id === selectedId));
  }
}

function setLiveMode(enabled) {
  liveMode = enabled;
  if (liveBtn) liveBtn.setAttribute("aria-pressed", String(enabled));
  if (livePane) livePane.hidden = !enabled;
  if (inspection) inspection.hidden = enabled;
  syncQueueSelection();
  if (enabled) {
    ++detailRequest;
    if (liveStatus) liveStatus.textContent = "";
    if (input) input.focus();
  }
}

function appendBadges(parent, item) {
  const verdict = String(item.verdict || "low").toLowerCase();
  const verdictText = verdict.toUpperCase() + " · " + (item.score ?? 0);
  add(parent, "span", verdictText, "email-badge email-badge--" + verdict);
  if (item.duplicate_count > 1) {
    add(parent, "span", "×" + item.duplicate_count, "email-badge email-badge--dup");
  }
  if (item.synthetic) {
    add(parent, "span", "SYNTHETIC", "email-badge email-badge--synthetic");
  }
}

function renderAuthStrip(parent, item) {
  const section = add(parent, "div", "", "email-auth");
  add(section, "h3", "Authentication claims", "email-section-title");
  const grid = add(section, "div", "", "auth-strip");
  const claims = item.headers?.auth || {};
  const isCertMissing = item.auth_status === "not_present_in_source";

  for (const proto of ["spf", "dkim", "dmarc"]) {
    const raw = String(claims[proto] || "not_present").toLowerCase();
    let label = "NOT PRESENT";
    let stateCls = "auth-cell--muted";

    if (isCertMissing) {
      label = "NOT PRESENT IN CERT SOURCE";
      stateCls = "auth-cell--muted";
    } else if (raw === "pass") {
      label = "PASS (UNVERIFIED)";
      stateCls = "auth-cell--ok";
    } else if (raw === "fail" || raw === "softfail") {
      label = raw.toUpperCase();
      stateCls = "auth-cell--err";
    }

    const cell = add(grid, "div", "", "auth-cell " + stateCls);
    add(cell, "span", proto.toUpperCase(), "auth-cell__proto");
    add(cell, "span", label, "auth-cell__state");
  }

  const note = isCertMissing
    ? "Not present in CERT source — CERT r4.2 omits SPF, DKIM, and DMARC headers."
    : item.auth_status === "header_claims_unverified"
      ? "Header claims supplied by the message are unverified."
      : "No SPF, DKIM, or DMARC claims were present.";
  add(section, "p", note, "email-auth__note");
}

function renderInspection(target, item) {
  if (!target) return;
  target.replaceChildren();

  const card = add(target, "div", "", "email-detail");
  const head = add(card, "div", "", "email-detail__head");
  add(
    head,
    "h2",
    item.subject || item.display_name || item.sender || "Email inspection",
    "email-detail__title",
  );
  const badges = add(head, "div", "", "email-badges");
  appendBadges(badges, item);

  const metaParts = [
    item.display_name,
    item.sender,
    item.ts ? String(item.ts).replace("T", " ") : null,
    item.workstation,
  ].filter(Boolean);
  const metaRow = add(card, "div", "", "email-meta");
  if (metaParts.length) {
    add(metaRow, "span", metaParts.join(" · "), "email-meta__text");
  }
  if (item.id) {
    add(metaRow, "code", item.id, "guid");
  }

  renderAuthStrip(card, item);

  if (Array.isArray(item.recipients_preview) && item.recipients_preview.length) {
    const rec = add(card, "p", "", "email-recipients");
    add(rec, "span", "RECIPIENTS ", "email-recipients__label");
    add(rec, "span", item.recipients_preview.join(", "));
  }

  if (typeof item.linked_case_url === "string" && item.linked_case_url.startsWith("/?actor=")) {
    const actionRow = add(card, "div", "", "email-detail__actions");
    const link = add(actionRow, "a", "Open linked investigation →", "btn btn--outline btn--sm");
    link.href = item.linked_case_url;
  }

  const reasonsSec = add(card, "div", "", "email-section");
  add(reasonsSec, "h3", "Matched signals", "email-section-title");
  if (Array.isArray(item.reasons) && item.reasons.length) {
    const list = add(reasonsSec, "ul", "", "email-reasons");
    for (const reason of item.reasons) {
      const li = add(list, "li", "", "email-reason");
      add(li, "span", reason.explanation || reason.code || "Matched signal", "email-reason__text");
      add(li, "span", "(+" + (reason.points ?? 0) + ")", "email-reason__pts");
    }
  } else {
    add(reasonsSec, "p", "No configured signals matched this message.", "email-muted");
  }

  if (Array.isArray(item.urls) && item.urls.length) {
    const urlSec = add(card, "div", "", "email-section");
    add(urlSec, "h3", "Extracted URLs (inert)", "email-section-title");
    const list = add(urlSec, "ul", "", "email-artifacts");
    for (const entry of item.urls) {
      const li = add(list, "li", "", "email-artifact");
      const rawUrl = typeof entry === "string" ? entry : entry.url || entry.raw || "";
      add(li, "code", rawUrl, "email-artifact__code");
      if (entry && typeof entry === "object") {
        const notes = [];
        if (entry.visible_domain) notes.push("visible: " + entry.visible_domain);
        if (entry.scheme) notes.push("scheme: " + entry.scheme);
        if (notes.length) {
          add(li, "span", notes.join(" · "), "email-artifact__note");
        }
      }
    }
  }

  if (Array.isArray(item.attachments) && item.attachments.length) {
    const attSec = add(card, "div", "", "email-section");
    add(attSec, "h3", "Attachments", "email-section-title");
    const list = add(attSec, "ul", "", "email-artifacts");
    for (const name of item.attachments) {
      const li = add(list, "li", "", "email-artifact");
      add(li, "code", String(name), "email-artifact__code");
    }
  }
}

async function openFlag(item) {
  const request = ++detailRequest;
  selectedId = item.id;
  setLiveMode(false);
  inspection.replaceChildren();
  add(inspection, "p", "Loading email details…", "empty-note");
  try {
    const result = await get("email/" + encodeURIComponent(item.id));
    if (request !== detailRequest || liveMode) return;
    renderInspection(inspection, {
      ...result,
      duplicate_count: result.duplicate_count ?? item.duplicate_count,
    });
  } catch (error) {
    if (request === detailRequest && !liveMode) {
      inspection.replaceChildren();
      add(inspection, "p", error.detail || error.message, "empty-note");
      if (status) status.textContent = error.detail || error.message;
    }
  }
}

async function refresh() {
  const request = ++listRequest;
  queue.replaceChildren();
  if (status) status.textContent = "Loading email alerts…";
  try {
    const items = await get("email/flags?source=" + encodeURIComponent(activeSource));
    if (request !== listRequest) return;
    if (status) {
      status.textContent = items.length
        ? items.length + " message" + (items.length === 1 ? "" : "s") + " in this view"
        : "No messages in this view.";
    }
    for (const item of items) {
      const row = add(queue, "button", "", "email-row");
      row.type = "button";
      row.dataset.id = item.id;
      row.setAttribute("aria-pressed", String(!liveMode && item.id === selectedId));

      add(row, "strong", item.subject || item.display_name || item.sender || item.id, "email-row__title");
      const badges = add(row, "div", "", "email-badges");
      appendBadges(badges, item);
      add(row, "small", item.top_reason || "No configured signals", "email-row__reason");
      row.addEventListener("click", () => openFlag(item));
    }
  } catch (error) {
    if (request === listRequest && status) {
      status.textContent = error.detail || error.message;
    }
  }
}

function switchView(email) {
  if (caseView) caseView.hidden = email;
  if (emailView) emailView.hidden = !email;
  if (casesTab) casesTab.setAttribute("aria-pressed", String(!email));
  if (emailTab) emailTab.setAttribute("aria-pressed", String(email));
  const url = new URL(location.href);
  if (email) url.searchParams.set("view", "email");
  else url.searchParams.delete("view");
  history.replaceState(null, "", url);
  if (email) refresh();
}

if (form) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const request = ++detailRequest;
    const submitBtn = form.querySelector('[type="submit"]');
    const raw = input?.value || "";
    if (!raw.trim()) {
      if (liveStatus) liveStatus.textContent = "Paste a raw email or load a fixture first.";
      return;
    }
    const isFixture = loadedSample === raw;
    if (liveStatus) liveStatus.textContent = "Analyzing email…";
    if (submitBtn) submitBtn.disabled = true;
    try {
      const item = await postJson("email/analyze", { raw_eml: raw });
      if (request === detailRequest && liveResult) {
        renderInspection(liveResult, { ...item, synthetic: isFixture });
      }
      if (liveStatus) liveStatus.textContent = "Analysis complete.";
    } catch (error) {
      if (liveStatus) liveStatus.textContent = error.detail || error.message;
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

try {
  const fixtures = await get("email/samples");
  if (loaders) {
    loaders.replaceChildren();
    for (const [id, title] of [
      ["ceo", "CEO fraud"],
      ["lookalike", "Lookalike + SPF fail"],
      ["newsletter", "Benign newsletter"],
    ]) {
      const sample = Array.isArray(fixtures) ? fixtures.find((item) => item.id === id) : null;
      if (!sample?.raw_eml) continue;
      const button = add(loaders, "button", title, "btn btn--ghost btn--sm");
      button.type = "button";
      button.addEventListener("click", () => {
        if (input) {
          input.value = loadedSample = sample.raw_eml;
          input.focus();
        }
      });
    }
  }

  if (views) views.hidden = false;
  if (casesTab) casesTab.addEventListener("click", () => switchView(false));
  if (emailTab) emailTab.addEventListener("click", () => switchView(true));
  if (liveBtn) liveBtn.addEventListener("click", () => setLiveMode(!liveMode));
  if (liveClose) liveClose.addEventListener("click", () => setLiveMode(false));

  if (sourceFilters) {
    for (const pill of sourceFilters.querySelectorAll("button[data-source]")) {
      pill.addEventListener("click", () => {
        const next = pill.dataset.source || "all";
        if (next === activeSource) return;
        activeSource = next;
        for (const other of sourceFilters.querySelectorAll("button[data-source]")) {
          other.setAttribute("aria-pressed", String(other.dataset.source === activeSource));
        }
        refresh();
      });
    }
  }

  if (new URL(location.href).searchParams.get("view") === "email") {
    switchView(true);
  }
} catch {
  // Policy-disabled or checkpoint 1 server exposes no email routes; keep #views hidden.
}
