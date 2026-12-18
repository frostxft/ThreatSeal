import { get, postJson } from "./api.js";
import { updateQuarantine } from "./admin-session.js";
const el = (id) => document.getElementById("check-" + id);
const account = el("account"),
  actor = el("actor"),
  search = el("search"),
  endpoint = el("endpoint"),
  toggle = el("toggle"),
  send = el("send");
let users = [],
  current = null,
  active = false,
  sensitiveHash = "11dee357b0f6478c28b2cab3d77138f9d73042e8c246f84f49eeaffd78f6785c",
  loadVersion = 0,
  statusVersion = 0,
  requestVersion = 0;
const paths = [
  "users/{actor}/profile",
  "admin/export",
  "hr/salaries/205",
  "export/customers.csv",
  "treasury/transfer",
  "files/download/7ESLQOMY.zip",
];
function field(parent, tag, text, cls = "") {
  const node = document.createElement(tag);
  node.className = cls;
  node.textContent = text;
  parent.append(node);
  return node;
}
function options(select, rows) {
  select.replaceChildren(
    ...rows.map((u) => new Option(u.display_name + " · " + u.actor, u.actor)),
  );
}
function payload() {
  const id = current.actor;
  const path = endpoint.value;
  const p = {
    actor: id,
    method: path === "treasury/transfer" ? "POST" : "GET",
    endpoint: "/api/v1/" + path.replace("{actor}", id),
    pc: el("pc").value.trim() || current.usual_pc || null,
    mfa_verified: el("mfa").checked,
    strict_ad_lifecycle: el("strict").checked,
    synthetic: true,
  };
  if (path === paths[0]) p.object_owner = id;
  if (path === paths[2]) {
    p.object_owner = id === "FBA0348" ? "JLM0364" : "FBA0348";
    p.object_id = "205";
  }
  if (path === paths[3]) p.response_bytes = 48 * 1048576;
  if (path === paths[5]) {
    p.file_name = "7ESLQOMY.zip";
    p.file_hash = sensitiveHash;
  }
  if (el("tamper").checked) {
    p.expected_payload_sha256 = "a".repeat(64);
    p.payload_sha256 = "b".repeat(64);
  }
  return p;
}
function preview() {
  ++requestVersion;
  send.disabled = !current;
  el("response").textContent = "Awaiting request";
  el("result").textContent = "Send a request to inspect the gate decision.";
  if (!current) {
    el("request").textContent = "Choose an employee";
    return;
  }
  const p = payload();
  const headers = {
    Host: "api.dtaa.internal",
    "X-Actor": p.actor,
    "X-Token-Owner": p.actor,
    "X-Object-Owner": p.object_owner,
    "X-Object-Id": p.object_id,
    "X-PC": p.pc,
    "X-Response-Bytes": p.response_bytes,
    "X-MFA-Verified": p.mfa_verified,
    "X-Payload-SHA256": p.payload_sha256,
    "X-File-Name": p.file_name,
    "X-File-Hash": p.file_hash,
    "X-Strict-AD-Lifecycle": p.strict_ad_lifecycle,
    "X-Expected-Payload-SHA256": p.expected_payload_sha256,
  };
  el("request").textContent = [
    p.method + " " + p.endpoint + " HTTP/1.1",
    ...Object.entries(headers)
      .filter(([, v]) => v != null)
      .map(([k, v]) => k + ": " + v),
  ].join("\r\n");
}
function by(name, id, role) {
  if (!id) return "unrecorded administrator";
  if (id === "analyst") return "analyst";
  return name + " (" + id + ", " + role + ")";
}
function utc(s) {
  return new Date(s).toISOString().slice(0, 19).replace("T", " ") + " UTC";
}
async function status() {
  const version = ++statusVersion;
  const state = el("state"),
    list = el("audit").querySelector("ol");
  toggle.disabled = true;
  list.replaceChildren();
  state.textContent = current ? "Checking quarantine…" : "No matching employee";
  if (!current) return;
  try {
    const data = await get(
      "api-sec/quarantine/" + encodeURIComponent(current.actor),
    );
    if (version !== statusVersion) return;
    active = data.active;
    const q = data.current;
    state.replaceChildren();
    if (q) {
      field(state, "strong", "QUARANTINED", "check-deny");
      field(
        state,
        "span",
        " by " +
          by(q.quarantined_by_name, q.quarantined_by, q.quarantined_by_role) +
          " at " +
          utc(q.quarantined_at),
      );
      field(state, "p", q.reason);
    } else field(state, "strong", "ACTIVE / ALLOWED", "check-ok");
    toggle.textContent = active
      ? "Release quarantine"
      : "Cut access (Quarantine)";
    toggle.disabled = false;
    for (const row of data.history)
      field(
        list,
        "li",
        utc(row.ts) +
          " · " +
          row.action +
          " by " +
          by(row.admin_name, row.admin_actor, row.admin_role) +
          " · " +
          row.reason,
      );
    if (!data.history.length)
      field(list, "li", "No quarantine actions recorded.");
  } catch (e) {
    state.textContent = e.message;
  }
}
function select(id) {
  current = users.find((u) => u.actor === id);
  actor.value = account.value = id || "";
  const url = new URL(location.href);
  if (id) url.searchParams.set("actor", id);
  else url.searchParams.delete("actor");
  history.replaceState(null, "", url);
  el("profile").textContent = current
    ? [
        current.role,
        current.department,
        current.usual_pc || "No usual PC",
        "Lifecycle · " + (current.leaver ? "Departed" : "Active"),
      ].join("   /   ")
    : "";
  el("pc").value = "";
  el("pc").placeholder = current?.usual_pc || "Use usual workstation";
  endpoint.options[0].textContent =
    "GET /api/v1/users/" + (id || "{actor}") + "/profile";
  preview();
  status();
}
for (const path of paths)
  endpoint.add(
    new Option(
      (path === paths[4] ? "POST" : "GET") +
        " /api/v1/" +
        path +
        (path === paths[3] ? " (48 MB)" : ""),
      path,
    ),
  );
search.oninput = () => {
  const q = search.value.trim().toLowerCase();
  const rows = users.filter((u) =>
    (u.display_name + " " + u.actor).toLowerCase().includes(q),
  );
  options(account, rows);
  select(rows.find((u) => u === current)?.actor || rows[0]?.actor);
};
account.onchange = () => select(account.value);
actor.onchange = () => {
  search.value = "";
  options(account, users);
  select(actor.value);
};
el("builder").oninput = preview;
toggle.onclick = async () => {
  const target = current;
  toggle.disabled = true;
  try {
    const changed = await updateQuarantine(
      target.actor,
      active,
      "Access suspended from Check status",
    );
    if (current === target) {
      if (changed) preview();
      await status();
    }
  } catch (e) {
    if (current === target) {
      field(el("state"), "p", e.message);
      toggle.disabled = false;
    }
  }
};
el("builder").onsubmit = async (e) => {
  e.preventDefault();
  if (!current) return;
  const version = ++requestVersion;
  send.disabled = true;
  const result = el("result");
  result.textContent = "Checking…";
  el("response").textContent = "";
  try {
    const data = await postJson("authorize", payload());
    if (version !== requestVersion) return;
    result.replaceChildren();
    field(
      result,
      "strong",
      data.allowed ? "200 ALLOWED" : "403 BLOCKED (deny)",
      data.allowed ? "check-ok" : "check-deny",
    );
    field(result, "span", "  " + data.latency_ms + " ms");
    field(result, "p", data.reason, "check-headline");
    if (data.reasons.length) {
      const list = field(result, "ul", "", "check-reasons");
      for (const reason of data.reasons) {
        const li = field(list, "li");
        const title = reason.plain_title || "";
        const detail = reason.plain_summary || reason.explanation || "";
        const text = title && detail && !detail.startsWith(title) ? `${title} — ${detail}` : detail || title;
        field(li, "span", text);
        if (reason.points) {
          field(li, "span", " (+" + reason.points + ")", "check-pts");
        }
      }
    }
    el("request").textContent = data.raw_http_request.trimEnd();
    el("response").textContent = data.raw_http_response;
    await status();
  } catch (e) {
    if (version === requestVersion) result.textContent = e.detail || e.message;
  } finally {
    if (version === requestVersion) send.disabled = false;
  }
};
document.addEventListener("check-open", async () => {
  const version = ++loadVersion;
  send.disabled = toggle.disabled = true;
  const id = new URL(location.href).searchParams.get("actor")?.toUpperCase();
  try {
    const [data, hashes] = await Promise.all([
      get("directory?limit=1000"),
      get("api-sec/hashes").catch(() => []),
    ]);
    if (version !== loadVersion || el("view").hidden) return;
    const match = Array.isArray(hashes)
      ? hashes.find((h) => h.name === "Q4-Executive-Compensation-2026.xlsx") || hashes[0]
      : null;
    if (match?.sha256) sensitiveHash = match.sha256;
    users = data.users;
    search.value = "";
    options(account, users);
    options(actor, users);
    select(id || users[0]?.actor);
  } catch (e) {
    send.disabled = toggle.disabled = true;
    el("state").textContent = e.message;
  }
});

window.addEventListener("focus", () => {
  if (!el("view").hidden && current && !toggle.disabled) status();
});
