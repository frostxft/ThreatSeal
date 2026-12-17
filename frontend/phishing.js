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
const overview = el("email-overview");
const kindSelect = el("email-kind");
let listRequest = 0;
let detailRequest = 0;
let loadedSample = null;
let selectedId = null;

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
  const activeKind = kindSelect?.value || "all";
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
      if (kindSelect) {
        kindSelect.value = kindSelect.value === c.kind ? "all" : c.kind;
      }
      refresh();
    });
  }
}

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
  const row = add(parent, "div", "", "email-pill-row");
  const vLabel = item.verdict === "high" ? "High risk" : item.verdict === "medium" ? "Medium risk" : "Low risk";
  add(row, "span", vLabel + " · " + item.score, "email-pill " + item.verdict);
  if (hasImp(item)) add(row, "span", "Impersonation", "email-pill kind-imp");
  if (hasSus(item)) add(row, "span", "Suspicious", "email-pill kind-sus");
  if (item.duplicate_count > 1) add(row, "span", "×" + item.duplicate_count, "email-pill");
  if (item.synthetic) add(row, "span", "Synthetic", "email-pill");
}

function plainEmailReason(r) {
  const ev = r.evidence || {};
  switch (r.code) {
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

function show(item) {
  inspection.replaceChildren();
  add(inspection, "h2", item.subject || item.display_name || item.sender || "Email inspection");
  pill(inspection, item);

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
    add(inspection, "div", `${verdictIntro} ${joined}${extra}.`, "email-summary-box");
  } else {
    add(inspection, "div", "Looks clean — no suspicious or impersonation signs matched.", "email-summary-box");
  }

  // At-a-glance email details
  const hdr = item.headers || {};
  const meta = [];
  const fromStr = [item.display_name, item.sender].filter(Boolean).join(" <") + (item.display_name && item.sender ? ">" : "");
  if (fromStr) meta.push(["From", fromStr, false]);
  if (hdr.reply_to && hdr.reply_to !== item.sender) meta.push(["Replies go to", hdr.reply_to, true]);
  if (hdr.return_path && hdr.return_path !== item.sender) meta.push(["Return-Path", hdr.return_path, false]);
  if (item.ts) meta.push(["Time", item.ts.replace("T", " "), false]);
  if (item.recipients_preview?.length) meta.push(["To / Domains", item.recipients_preview.join(", "), false]);
  if (item.attachments?.length) meta.push(["Attachments", item.attachments.join(", "), true]);
  if (meta.length) {
    const dl = add(inspection, "dl", "", "email-meta-grid");
    for (const [k, v, warn] of meta) {
      add(dl, "dt", k);
      add(dl, "dd", v, warn ? "email-meta-warn" : "");
    }
  }

  // Visual security-check strip
  const authRow = add(inspection, "div", "", "email-auth-row");
  add(authRow, "strong", "Security checks:");
  if (item.auth_status === "not_present_in_source") {
    add(authRow, "span", "Not included in CERT logs", "email-pill auth-none");
  } else {
    const authMap = hdr.auth || {};
    for (const m of ["spf", "dkim", "dmarc"]) {
      const val = authMap[m] || "not_present";
      const cls = val === "pass" ? "auth-pass" : val === "fail" || val === "softfail" ? "auth-fail" : "auth-none";
      const text = val === "not_present" ? `${m.toUpperCase()}: —` : `${m.toUpperCase()}: ${val.toUpperCase()}`;
      add(authRow, "span", text, "email-pill " + cls);
    }
    if (item.auth_status === "header_claims_unverified") {
      add(authRow, "small", "(from email header — unverified)");
    }
  }

  if (item.linked_case_url?.startsWith("/?actor=")) {
    const link = add(inspection, "a", "Open linked investigation →", "email-case-link");
    link.href = item.linked_case_url;
  }

  if (plainReasons.length) {
    add(inspection, "h3", "Why it was flagged (" + plainReasons.length + ")");
    const list = add(inspection, "ul", "", "email-reason-list");
    for (const r of plainReasons) {
      const li = add(list, "li", "", "sev-" + (r.severity || "low"));
      const head = add(li, "strong", "");
      add(head, "span", r.title);
      add(head, "span", "+" + r.points);
      add(li, "small", r.detail);
    }
  }

  if (item.body_preview) {
    add(inspection, "h3", "Message body (read-only text)");
    add(inspection, "pre", item.body_preview, "email-body-box");
  } else if (item.source === "cert") {
    add(
      inspection,
      "p",
      "Message body not stored — CERT r4.2 contains only keyword tokens, and ThreatSeal retains metadata only for privacy.",
      "email-body-note",
    );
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
    const rawItems = await get("/flags?limit=200&source=" + el("email-source").value);
    if (request !== listRequest) return;
    renderOverview(rawItems);
    const kind = kindSelect?.value || "all";
    const items = rawItems
      .filter((item) => {
        if (kind === "impersonation") return (item.score || 0) > 0 && hasImp(item);
        if (kind === "suspicious") return (item.score || 0) > 0 && hasSus(item);
        return true;
      })
      .slice(0, 50);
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

try {
  const fixtures = await get("/samples");
  const featured = [
    ["combined", "IT Support spoof"],
    ["ceo", "CEO fraud"],
    ["lookalike", "Lookalike + SPF fail"],
    ["credential", "Credential reset"],
    ["newsletter", "Benign newsletter"],
  ];
  for (const [id, title] of featured) {
    const sample = fixtures.find((item) => item.id === id);
    if (!sample) continue;
    const button = add(el("email-loaders"), "button", title);
    button.type = "button";
    button.addEventListener("click", () => {
      input.value = loadedSample = sampleToEml(sample);
      input.focus();
    });
  }
  el("views").hidden = false;
  el("cases-tab").addEventListener("click", () => switchView(false));
  el("email-tab").addEventListener("click", () => switchView(true));
  liveBtn.addEventListener("click", openLiveCheck);
  el("email-source").addEventListener("change", refresh);
  if (kindSelect) kindSelect.addEventListener("change", refresh);
  const initialEmail = new URL(location.href).searchParams.get("view") === "email";
  if (initialEmail) switchView(true);
} catch {
  // A checkpoint 1 or policy-disabled server has no email routes.
}
