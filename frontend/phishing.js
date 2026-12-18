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

const overview = el("email-overview");
let activeKind = "all";
const IMP_CATS = new Set(["impersonation", "lookalike"]);
const SUS_CATS = new Set(["auth_header", "lure_content", "behavioral"]);
const hasImp = (item) => (item.categories || []).some((c) => IMP_CATS.has(c));
const hasSus = (item) => (item.categories || []).some((c) => SUS_CATS.has(c));

function renderOverview(items) {
  if (!overview) return;
  overview.replaceChildren();
  const flagged = items.filter((i) => (i.score || 0) > 0);
  const susCount = flagged.filter(hasSus).length;
  const impCount = flagged.filter(hasImp).length;

  const cards = [
    {
      kind: "suspicious",
      cls: "email-stat-card",
      count: susCount,
      title: "Suspicious emails",
      desc: "Messages that aren’t what they seem — bad links, spoofed auth, lures, risky files, or unusual external mail.",
    },
    {
      kind: "impersonation",
      cls: "email-stat-card imp",
      count: impCount,
      title: "Impersonation",
      desc: "Someone posing as someone else — fake executive/brand names, lookalike domains, or another user’s account.",
    },
  ];
  for (const c of cards) {
    const btn = add(overview, "button", "", c.cls);
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(activeKind === c.kind));
    const head = add(btn, "strong", "");
    add(head, "span", String(c.count), "email-stat-num");
    head.append(document.createTextNode(c.title));
    add(btn, "small", c.desc);
    btn.addEventListener("click", () => {
      activeKind = activeKind === c.kind ? "all" : c.kind;
      refresh();
    });
  }
}

function plainEmailReason(r) {
  const ev = r.evidence || {};
  switch (r.code) {
    case "ad_unknown_internal_sender": return {title:"Unknown internal sender", detail:r.explanation};
    case "ad_sender_mismatch": return {title:"Employee name with a different mailbox", detail:r.explanation};
    case "ad_departed_sender": return {title:"Sender marked departed in LDAP", detail:r.explanation};
    case "crypto_wallet_lure": return {title:"Wallet address with crypto or ransom language", detail:r.explanation};
    case "sender_lookalike":
      return {
        title: "Fake lookalike domain",
        detail: ev.host ? `Sent from “${ev.host}”, which mimics a real company domain.` : r.explanation,
      };
    case "recipient_lookalike":
      return { title: "Lookalike recipient domain", detail: r.explanation };
    case "brand_external":
      return {
        title: "Pretending to be an internal team",
        detail: `Uses “${Array.isArray(ev) ? ev.join(", ") : "a company name"}” as the display name, but came from an outside address.`,
      };
    case "vip_external":
      return {
        title: "Pretending to be a manager or executive",
        detail: `Uses ${ev.display_name || "a company leader"}’s name, but came from an outside address (${ev.sender_domain || "external"}).`,
      };
    case "multiple_from":
      return { title: "Multiple sender addresses", detail: "This email includes more than one From header — a common spoofing trick." };
    case "reply_mismatch":
      return {
        title: "Replies go to a different domain",
        detail: ev.reply_to ? `Hitting Reply sends your answer to ${ev.reply_to} instead of ${ev.from}.` : r.explanation,
      };
    case "reply_suspicious":
      return {
        title: "Replies redirected to personal webmail",
        detail: `Replies go to ${typeof ev === "string" ? ev : "an outside webmail/lookalike domain"} instead of the sender.`,
      };
    case "return_mismatch":
      return { title: "Bounce address differs from sender", detail: "Return-Path doesn’t match From (sometimes normal for bulk mailers)." };
    case "spf_fail":
    case "dkim_fail":
    case "dmarc_fail": {
      const m = r.code.split("_")[0].toUpperCase();
      return { title: `Failed ${m} security check`, detail: `The email’s header says ${m} failed (unverified header claim).` };
    }
    case "risky_file":
      return {
        title: "Risky attachment",
        detail: `Includes ${Array.isArray(ev) ? ev.join(", ") : "a blocked file type"} (programs or macro files can carry malware).`,
      };
    case "masked_link":
      return {
        title: "Disguised link",
        detail: ev.visible_text && ev.host ? `Shows “${ev.visible_text}” but actually sends you to ${ev.host}.` : r.explanation,
      };
    case "dangerous_link":
      return { title: "Dangerous script or data link", detail: "Contains a link that tries to run script/data instead of opening a web page." };
    case "link_lookalike":
      return { title: "Link mimics a real website", detail: ev.host ? `Links to “${ev.host}”, which resembles a protected domain.` : r.explanation };
    case "suspicious_link":
      return {
        title: "Unencrypted or login-themed external link",
        detail: ev.url ? `Links to ${ev.url} (unencrypted HTTP or login/verification domain).` : r.explanation,
      };
    case "literal_link":
      return { title: "Link uses a raw IP address", detail: ev.host ? `Points to ${ev.host} instead of a normal domain name.` : r.explanation };
    case "short_link":
      return { title: "Shortened link hides destination", detail: ev.host ? `Uses ${ev.host} so you can’t tell where it goes.` : r.explanation };
    case "urgency":
    case "credentials":
    case "financial":
      return {
        title: r.code === "urgency" ? "Pressures you to act fast" : r.code === "credentials" ? "Asks for a password or login" : "Mentions a payment or bank change",
        detail: Array.isArray(ev) ? `Matched phrases: ${ev.join(", ")}.` : r.explanation,
      };
    case "cross_account":
      return { title: "Sent right after someone else used that PC", detail: r.explanation };
    case "broad_mail":
      return {
        title: "Sent to many people at once",
        detail: `${ev.recipients || "6+"} recipients${ev.external_domains?.length ? " including " + ev.external_domains.slice(0, 4).join(", ") : ""}.`,
      };
    case "domain_novel":
      return {
        title: "First-time outside email with attachment",
        detail: `Sent after work hours to ${Array.isArray(ev) ? ev.join(", ") : "a new domain"} — never emailed before by this account.`,
      };
    case "self_external":
      return { title: "Attachment sent to a personal-looking email", detail: `Outside recipient matches the sender’s name (${Array.isArray(ev) ? ev.join(", ") : ""}).` };
    default:
      return { title: r.code.replaceAll("_", " "), detail: r.explanation };
  }
}

function sampleToEml(sample) {
  if (sample.raw_eml) return sample.raw_eml;
  const p = sample.payload || {};
  const lines = [];
  const from = p.display_name ? `${p.display_name} <${p.from_addr}>` : p.from_addr;
  if (from) lines.push(`From: ${from}`);
  if (p.reply_to) lines.push(`Reply-To: ${p.reply_to}`);
  if (p.return_path) lines.push(`Return-Path: ${p.return_path}`);
  if (p.auth_results && typeof p.auth_results === "object") {
    const claims = Object.entries(p.auth_results).map(([k, v]) => `${k}=${v}`).join("; ");
    if (claims) lines.push(`Authentication-Results: fixture.invalid; ${claims}`);
  } else if (typeof p.auth_results === "string") {
    lines.push(`Authentication-Results: ${p.auth_results}`);
  }
  lines.push(`Subject: ${p.subject || sample.title || "Sample email"}`);
  lines.push("");
  lines.push(p.body || "[Synthetic demo fixture]");
  return lines.join("\n");
}

function syncQueueSelection() {
  if (!queue) return;
  for (const btn of queue.querySelectorAll("button")) {
    btn.setAttribute("aria-pressed", String(!liveMode && btn.dataset.id === selectedId));
  }
}

function setLiveMode(enabled) {
  if (enabled) {
    const url = new URL(location.href);
    url.searchParams.delete("id");
    history.replaceState(null, "", url);
  }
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
  if (hasImp(item)) add(parent, "span", "Impersonation", "email-badge");
  if (hasSus(item)) add(parent, "span", "Suspicious", "email-badge");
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

  // Plain-English headline summary
  const plainReasons = (item.reasons || []).map((r) => ({ ...r, ...plainEmailReason(r) }));
  if (plainReasons.length) {
    const topTitles = plainReasons.slice(0, 3).map((r) => r.title.toLowerCase());
    const verdictIntro =
      item.verdict === "high" ? "High risk:" : item.verdict === "medium" ? "Worth checking:" : "Low risk:";
    const joined =
      topTitles.length === 1
        ? topTitles[0]
        : topTitles.slice(0, -1).join(", ") + " and " + topTitles[topTitles.length - 1];
    const extra = plainReasons.length > 3 ? ` (+${plainReasons.length - 3} more)` : "";
    add(card, "div", `${verdictIntro} ${joined}${extra}.`, "email-summary-box");
  } else {
    add(card, "div", "No configured signals matched the available evidence.", "email-summary-box");
  }

  // At-a-glance email details
  const hdr = item.headers || {};
  const meta = [];
  const fromStr = [item.display_name, item.sender].filter(Boolean).join(" <") + (item.display_name && item.sender ? ">" : "");
  if (fromStr) meta.push(["From", fromStr, false]);
  if (hdr.reply_to && hdr.reply_to !== item.sender) meta.push(["Replies go to", hdr.reply_to, true]);
  if (hdr.return_path && hdr.return_path !== item.sender) meta.push(["Return-Path", hdr.return_path, false]);
  if (item.ts) meta.push(["Time", item.ts.replace("T", " "), false]);
  if (meta.length) {
    const dl = add(card, "dl", "", "email-meta-grid");
    for (const [k, v, warn] of meta) {
      add(dl, "dt", k);
      add(dl, "dd", v, warn ? "email-meta-warn" : "");
    }
  }

  const metaParts = [
    item.workstation,
  ].filter(Boolean);
  const metaRow = add(card, "div", "", "email-meta");
  const labels = {
    verified_member: "Verified AD",
    service_mailbox: "Service Mailbox",
    not_in_directory: "Not in AD",
    name_email_mismatch: "Name/Email Mismatch",
    departed_member: "Departed (LDAP)",
    external: "External",
  };
  if (labels[item.ad_status])
    add(metaRow, "span", "Active Directory · " + labels[item.ad_status], "email-badge");
  if (item.linked_actor) {
    const link = add(metaRow, "a", "View AD profile", "btn btn--outline btn--sm");
    link.href =
      "/?view=ad&actor=" +
      encodeURIComponent(item.source === "cert" ? item.sender : item.linked_actor);
  }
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
    for (const reason of plainReasons) {
      const li = add(list, "li", "", "email-reason");
      const text = add(li, "div", "", "email-reason__text");
      add(text, "strong", reason.title);
      add(text, "div", reason.detail, "email-muted");
      add(li, "span", "(+" + (reason.points ?? 0) + ")", "email-reason__pts");
    }
  } else {
    add(reasonsSec, "p", "No configured signals matched this message.", "email-muted");
  }

  if (item.body_preview) {
    add(card, "h3", "Message body (read-only text)");
    add(card, "pre", item.body_preview, "email-body-box");
  } else if (item.source === "cert") {
    add(
      card,
      "p",
      "Message body not stored — CERT r4.2 contains only keyword tokens, and ThreatSeal retains metadata only for privacy.",
      "email-body-note",
    );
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
  const url = new URL(location.href);
  url.searchParams.set("id", item.id);
  history.replaceState(null, "", url);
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
    const rawItems = await get("email/flags?limit=200&source=" + encodeURIComponent(activeSource));
    if (request !== listRequest) return;
    renderOverview(rawItems);
    const items = rawItems
      .filter((item) => {
        if (activeKind === "impersonation") return (item.score || 0) > 0 && hasImp(item);
        if (activeKind === "suspicious") return (item.score || 0) > 0 && hasSus(item);
        return true;
      })
      .slice(0, 50);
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

casesTab.addEventListener("click", () => switchView(false));

try {
  const fixtures = await get("email/samples");
  if (loaders) {
    loaders.replaceChildren();
    for (const [id, title] of [
      ["combined", "IT Support spoof"],
      ["credential", "Credential reset"],
      ["ceo", "CEO fraud"],
      ["lookalike", "Lookalike + SPF fail"],
      ["newsletter", "Benign newsletter"],
    ]) {
      const sample = Array.isArray(fixtures) ? fixtures.find((item) => item.id === id) : null;
      if (!sample) continue;
      const button = add(loaders, "button", title, "btn btn--ghost btn--sm");
      button.type = "button";
      button.addEventListener("click", () => {
        if (input) {
          input.value = loadedSample = sampleToEml(sample);
          input.focus();
        }
      });
    }
  }

  if (views) views.hidden = false;
  emailTab.hidden = false;
  for (const link of document.querySelectorAll('[data-enter="email"]')) link.hidden = false;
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
    const id = new URL(location.href).searchParams.get("id");
    if (id) openFlag({ id });
  }
} catch {
  // Policy-disabled or checkpoint 1 server exposes no email routes; keep #views hidden.
}
