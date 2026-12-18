import { adminFetch, get, postJson, recordView } from "./api.js";
import { requireAdmin } from "./admin-session.js";
const el = (id) => document.getElementById("vt-" + id);
const vault = "vault/docs",
  audit = "audit/";
let selected,
  revision = 0;
function add(parent, tag, text = "", cls = "") {
  const node = document.createElement(tag);
  node.className = cls;
  node.textContent = text;
  parent.append(node);
  return node;
}
function report(error) {
  el("notice").textContent = error.detail || error.message;
}
function button(parent, label, run, feedback = report) {
  const b = add(parent, "button", label, "btn btn--outline btn--sm");
  b.type = "button";
  b.onclick = async () => {
    b.disabled = true;
    try {
      await run();
    } catch (e) {
      feedback(e);
    } finally {
      b.disabled = false;
    }
  };
  return b;
}
function input(parent, label, value = "", type = "text") {
  const l = add(parent, "label", label);
  const field = add(l, "input");
  field.type = type;
  field.value = value;
  return field;
}
function line(parent) {
  return add(parent, "div", "", "vt-line");
}
function showDocument(doc) {
  const panel = el("document");
  panel.replaceChildren();
  const path = vault + "/" + encodeURIComponent(doc.doc_id) + "/";
  add(panel, "small", doc.classification + " · " + doc.home_branch);
  add(panel, "h2", doc.title);
  add(
    panel,
    "p",
    doc.file_name +
      " · " +
      doc.size_bytes +
      " bytes · Owner " +
      doc.owner_actor,
  );
  add(panel, "code", "SHA-256 " + doc.content_sha256);

  const summaryBox = add(panel, "dl", "", "vt-kv");
  const kvRow = (label, value) => {
    add(summaryBox, "dt", label);
    add(summaryBox, "dd", value);
  };
  const directList = [
    doc.owner_actor + " (owner)",
    ...doc.allowed_actors.filter((a) => a !== doc.owner_actor),
  ].join(", ");
  kvRow("Allowed users", directList);
  kvRow(
    "Allowed roles",
    doc.classification === "internal"
      ? "All active employees"
      : doc.allowed_roles.join(", ") || "Owner / granted users only",
  );
  const ruleText =
    doc.classification === "restricted" || doc.require_dual_approval
      ? "Requires MFA verified + a second active privileged approver (e.g. AMM0014)."
      : doc.classification === "confidential"
        ? "Requires ACL/role access. High-risk CP1 insiders (score ≥ 15) automatically need MFA + dual approval."
        : "Open to any active, non-quarantined employee.";
  kvRow("Access rule", ruleText);
  kvRow("At-rest security", "Hybrid PQC (ML-KEM-768 + X25519 + AES-256-GCM) · zero plaintext on disk");

  add(panel, "h3", "Test file access (4-layer check)");
  const fields = line(panel);
  const actor = input(fields, "Open as user", doc.owner_actor);
  actor.placeholder = "e.g. ARD0509, RKD0604, FBA0348";
  const second = input(fields, "Second approver");
  second.placeholder = "e.g. AMM0014";
  const options = line(panel);
  const mfa = input(options, "MFA verified", "", "checkbox");
  const strict = input(options, "Strict offboarding", "", "checkbox");
  const actions = line(panel);
  const result = add(panel, "div");
  result.setAttribute("role", "status");
  let version = 0;
  function clear() {
    version++;
    result.replaceChildren();
  }
  for (const field of [actor, second, mfa, strict]) field.oninput = clear;
  async function open(simulate_tamper) {
    clear();
    const current = version;
    const response = await adminFetch("/v1/" + path + "open", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        actor: actor.value.trim().toUpperCase(),
        mfa_verified: mfa.checked,
        strict_ad_lifecycle: strict.checked,
        second_approver: second.value.trim() || null,
        simulate_tamper,
      }),
    });
    const data = await response.json();
    if (current !== version || !result.isConnected) return;
    if (!data.reasons)
      throw Error(
        typeof data.detail === "string"
          ? data.detail
          : "Check employee ID and approval fields.",
      );
    clear();
    add(
      result,
      "strong",
      response.status + (response.ok ? " ALLOWED" : " BLOCKED"),
      response.ok ? "vt-ok" : "vt-bad",
    );
    const list = add(result, "ul");
    for (const reason of data.reasons) add(list, "li", reason);
    const r = data.risk_context;
    if (r.peak_score != null)
      add(
        result,
        "p",
        `CP1 score ${r.peak_score} · ${r.cp2_email_alert_count} email alerts · ${r.quarantined ? "Quarantined" : r.leaver ? "Departed" : "Active"} · ${r.adaptive_step_up ? "Step-up required" : "Standard policy"}`,
      );
    if (response.ok) {
      add(result, "pre", data.content_text);
      button(result, "Hide text", clear);
    } else add(result, "a", "Review in API security →").href = "/?view=api";
  }
  const openBtn = button(actions, "Open document", () => open(false));
  openBtn.className = "btn btn--solid";
  button(actions, "Test tamper (1 byte)", () => open(true));
  button(actions, "Verify signature", async () => {
    clear();
    await postJson(path + "verify", {});
    add(
      result,
      "strong",
      "ML-DSA-65 signature and AES-GCM tag verified",
      "vt-ok",
    );
  });
  const acl = add(panel, "details");
  acl.open = true;
  add(acl, "summary", "Grant or revoke user access");
  add(
    acl,
    "p",
    "Direct grants · " +
      (doc.allowed_actors.join(", ") || "None") +
      " · Roles · " +
      (doc.allowed_roles.join(", ") || "None"),
  );
  if (doc.classification === "internal")
    add(
      acl,
      "p",
      "All active employees have internal access. Removing a direct grant leaves role and internal access in place.",
    );
  const edit = line(acl),
    target = input(edit, "Employee ID");
  target.placeholder = "e.g. RKD0604";
  for (const action of ["Grant", "Revoke"])
    button(edit, action, async () => {
      if (!target.value.trim()) throw Error("Enter an employee ID.");
      if (!(await requireAdmin())) return;
      await postJson(path + "acl", {
        [action.toLowerCase() + "_actor"]: target.value.trim(),
      });
      await refresh();
      el("notice").textContent = "Permissions updated.";
    });
  const share = line(panel);
  const dest = add(add(share, "label", "Destination branch"), "select");
  for (const name of ["CORPORATE", "SCRANTON", "NASHUA", "STAMFORD"])
    if (name !== doc.home_branch) dest.add(new Option(name, name));
  button(share, "Share via Comms", async () => {
    clear();
    await postJson(path + "share", {
      sender_actor: actor.value.trim(),
      to_branch: dest.value,
    });
    add(result, "a", "Encrypted reference sent · Open Secure comms →").href =
      "/?view=comms";
    await posture();
  });
  const footerLinks = line(panel);
  add(
    footerLinks,
    "a",
    "Check API endpoint access for users →",
  ).href = "/?view=check";
}
async function library(token) {
  const docs = await get(vault);
  if (token !== revision) return;
  const list = el("list");
  list.replaceChildren();
  function pick(doc) {
    selected = doc.doc_id;
    for (const b of list.children)
      b.setAttribute("aria-pressed", String(b.dataset.key === selected));
    showDocument(doc);
  }
  for (const doc of docs) {
    const b = button(list, "", () => pick(doc));
    b.className = "vt-card";
    b.dataset.key = doc.doc_id;
    add(b, "small", doc.classification + " · " + doc.home_branch);
    add(b, "strong", doc.title);
    add(
      b,
      "code",
      doc.owner_actor + " · " + doc.content_sha256.slice(0, 14) + "…",
    );
  }
  if (docs.length) pick(docs.find((d) => d.doc_id === selected) || docs[0]);
}
el("upload").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  try {
    const doc = await postJson(vault, Object.fromEntries(new FormData(form)));
    selected = doc.doc_id;
    form.reset();
    form.closest("details").open = false;
    await refresh();
    el("notice").textContent =
      "Encrypted with Hybrid PQC · SHA-256 registered in API Security · " +
      doc.content_sha256;
  } catch (e) {
    report(e);
  }
};
function table(id, headers, rows) {
  const box = el(id);
  box.replaceChildren();
  if (!rows.length) {
    add(box, "p", "No matching records.");
    return;
  }
  const t = add(box, "table"),
    h = add(add(t, "thead"), "tr"),
    body = add(t, "tbody");
  for (const title of headers) add(h, "th", title);
  for (const cells of rows) {
    const row = add(body, "tr");
    for (const cell of cells) {
      const td = add(row, "td");
      if (cell?.href) add(td, "a", cell.name).href = cell.href;
      else td.textContent = cell || "—";
    }
  }
}
const utc = (s) => s.slice(0, 19).replace("T", " ");
async function ledger(token) {
  const params = new URLSearchParams(new FormData(el("filters")));
  const [cases, events] = await Promise.all([
    get(audit + "custody"),
    get(audit + "events?" + params),
  ]);
  if (token !== revision) return;
  table(
    "cases",
    ["Case ID", "Suspect", "Status", "Custodian", "Updated UTC"],
    cases.map((c) => [
      { name: c.case_id, href: "/?actor=" + encodeURIComponent(c.actor) },
      c.actor,
      c.status,
      c.custodian_name + " · " + c.custodian_id,
      utc(c.updated_at_utc),
    ]),
  );
  table(
    "events",
    [
      "Time UTC",
      "Event",
      "Performed by",
      "Target / Case",
      "Outcome",
      "Summary",
    ],
    events.map((e) => [
      utc(e.ts_utc),
      e.event_type,
      [e.actor_name, e.actor_id, e.actor_role].filter(Boolean).join(" · "),
      [e.target_id, e.case_id].filter(Boolean).join(" · "),
      e.outcome,
      e.summary,
    ]),
  );
}
async function posture() {
  const p = await get("overview/posture");
  const strip = el("strip");
  strip.replaceChildren();
  for (const [title, count] of [
    ["CP1 · Insider", p.cp1.cases + " cases"],
    ["CP2 · Email", p.cp2.email_alerts + " alerts"],
    ["CP3 · Secure comms", p.cp3.messages + " envelopes"],
    [
      "CP4 · Vault",
      p.cp4.documents + " docs · " + (p.audit.ok ? "Verified" : "Broken chain"),
    ],
  ]) {
    const box = add(strip, "div");
    add(box, "small", title);
    add(box, "strong", count);
  }
  showVerification(p.audit);
}
function showVerification(r) {
  el("result").textContent = r.ok
    ? `VERIFIED · ${r.checked_count} entries · SHA-256 + ML-DSA-65 · head ${r.head_sha256?.slice(0, 20) || "genesis"}`
    : "BROKEN · sequence " + r.first_broken_seq;
  el("result").className = r.ok ? "vt-ok" : "vt-bad";
}
async function refresh() {
  const token = ++revision;
  el("notice").textContent = "";
  try {
    await Promise.all([
      posture(),
      el("ledger").hidden ? library(token) : ledger(token),
    ]);
  } catch (e) {
    report(e);
  }
}
function erase() {
  revision++;
  el("document").replaceChildren();
  el("upload").reset();
}
for (const id of ["docs", "audit"])
  el(id).onclick = () => {
    erase();
    el("library").hidden = id === "audit";
    el("ledger").hidden = id !== "audit";
    for (const key of ["docs", "audit"])
      el(key).setAttribute("aria-pressed", String(key === id));
    refresh();
  };
el("verify").onclick = () =>
  get("audit/verify").then(showVerification).catch(report);
el("filters").onsubmit = (e) => {
  e.preventDefault();
  refresh();
};
el("refresh").onclick = refresh;
document.addEventListener("desk-view", (e) => {
  if (e.detail === "vault") refresh();
  else erase();
  if (e.detail === "cases")
    document
      .querySelector(".vt-custody")
      ?.dispatchEvent(new Event("case-open"));
});
document.addEventListener("analyst-change", () => {
  if (!document.getElementById("vault-view").hidden) {
    erase();
    refresh();
  }
});
window.addEventListener("pagehide", erase);

export function custodyBar(actor) {
  const bar = document.createElement("div");
  bar.className = "vt-custody";
  const path = "audit/custody/" + encodeURIComponent(actor);
  function warn(error) {
    add(bar, "p", error.detail || error.message, "vt-bad");
  }
  async function load() {
    const data = await get(path),
      c = data.custody;
    bar.replaceChildren();
    const controls = line(bar);
    const who = c.custodian_id
      ? (c.custodian_name || c.custodian_id) + " (" + c.custodian_id + ")"
      : "Unassigned";
    add(
      controls,
      "strong",
      c.case_id + " · " + c.status.replaceAll("_", " ") + " · " + who,
    );
    let me = null;
    try {
      me = JSON.parse(sessionStorage.getItem("threatseal.admin"))?.actor || null;
    } catch {
      /* ignore */
    }
    if (c.custodian_id && me && c.custodian_id !== me) {
      add(
        bar,
        "small",
        "Currently investigated by " + who + " — use Transfer to take over.",
      );
    }
    async function change(action, payload) {
      if (!(await requireAdmin())) return;
      await postJson(path + "/" + action, payload);
      await load();
      document.dispatchEvent(new Event("custody-change"));
    }
    if (!c.custodian_id)
      button(controls, "Claim", () => change("claim", {}), warn);
    else {
      button(
        controls,
        "Transfer",
        () => {
          const to_actor = prompt("New privileged analyst ID")?.trim();
          if (!to_actor) return;
          const reason = prompt("Reason for handover")?.trim();
          if (reason) return change("transfer", { to_actor, reason });
        },
        warn,
      );
      button(
        controls,
        "Status / Note",
        () => {
          const status = prompt(
            "open, in_review, escalated or closed",
            c.status,
          );
          if (!status) return;
          const note = prompt("Case note (optional)", "");
          if (note !== null) return change("status", { status, note });
        },
        warn,
      );
    }
    button(
      controls,
      "Export Custody Packet",
      async () => {
        const r = await adminFetch("/v1/" + path + "/export");
        if (!r.ok) throw Error("Packet unavailable. Verify the audit chain.");
        const a = document.createElement("a");
        a.href = URL.createObjectURL(await r.blob());
        a.download = c.case_id + ".json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 3000);
        await load();
      },
      warn,
    );
    const timeline = add(bar, "details");
    add(timeline, "summary", "Custody timeline");
    for (const e of data.related_audit_events) {
      const history = JSON.parse(e.details_json).history;
      add(
        timeline,
        "p",
        [
          utc(e.ts_utc),
          e.actor_id,
          e.summary,
          history?.to_custodian,
          history?.status_after,
          history?.note,
        ]
          .filter(Boolean)
          .join(" · "),
      );
    }
  }
  async function viewed() {
    if (
      document.getElementById("desk-app").hidden ||
      document.getElementById("case-view").hidden
    )
      return;
    await recordView("case.viewed", actor);
    await load();
  }
  bar.addEventListener("case-open", () => viewed().catch(warn));
  viewed().catch(warn);
  return bar;
}
