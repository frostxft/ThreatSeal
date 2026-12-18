import { get, postJson } from "./api.js";
const dialog = document.querySelector("#admin-modal");
const entries = document.querySelector("#admin-entries");
const key = "threatseal.admin";
let admin = null;
try {
  admin = JSON.parse(sessionStorage.getItem(key));
} catch {
  /* tab storage unavailable */
}
function render() {
  for (const btn of document.querySelectorAll("[data-admin-session]")) {
    btn.textContent = admin
      ? "Admin: " + admin.display_name + " (" + admin.actor + ")"
      : "Analyst: Sign in";
    btn.title = btn.textContent;
  }
  document.querySelector("#admin-out").hidden = !admin;
}
function save(user) {
  if (admin) postJson("audit/session", {event_type:"dashboard.sign_out"}).catch(() => console.warn("Sign-out audit failed"));
  admin = user;
  try {
    if (user)
      sessionStorage.setItem(
        key,
        JSON.stringify({ actor: user.actor, display_name: user.display_name }),
      );
    else sessionStorage.removeItem(key);
  } catch {
    /* keep in memory */
  }
  if (user) postJson("audit/session", {event_type:"dashboard.sign_in"}).catch(() => console.warn("Sign-in audit failed"));
  render();
  dialog.close();
  document.dispatchEvent(new Event("analyst-change"));
}
export function requireAdmin() { return admin || choose(); }
function choose() {
  dialog.showModal();
  entries.textContent = "Loading privileged accounts…";
  get("directory?status=privileged&limit=1000")
    .then(({ users }) => {
      entries.replaceChildren();
      if (!users.length)
        entries.textContent = "No privileged accounts available.";
      for (const user of users) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent =
          user.display_name + " · " + user.actor + " · " + user.role;
        btn.onclick = () => save(user);
        entries.append(btn);
      }
    })
    .catch(
      () =>
        (entries.textContent = "Directory unavailable. Close and try again."),
    );
  return new Promise((resolve) =>
    dialog.addEventListener("close", () => resolve(admin), { once: true }),
  );
}
for (const btn of document.querySelectorAll("[data-admin-session]"))
  btn.onclick = choose;
document.querySelector("#admin-out").onclick = () => save(null);
render();

export async function updateQuarantine(actor, release, reason) {
  const user = admin || (await choose());
  if (!user) return false;
  const response = await fetch(
    "/v1/api-sec/quarantine/" + encodeURIComponent(actor),
    {
      method: release ? "DELETE" : "POST",
      headers: {
        "X-Admin-Actor": user.actor,
        "Content-Type": "application/json",
      },
      body: release
        ? undefined
        : JSON.stringify({ reason: reason || "Quarantined by analyst" }),
    },
  );
  if (!response.ok)
    throw Error("Unable to update quarantine. Check your admin selection.");
  return true;
}
