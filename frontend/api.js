export async function get(path) {
  const response = await adminFetch("/v1/" + path);
  if (!response.ok) {
    const error = Error(
      "Unable to load this view. Refresh the page or check the local server.",
    );
    error.status = response.status;
    try {
      const data = await response.json();
      if (typeof data?.detail === "string") error.detail = data.detail;
    } catch {
      // Ignore non-JSON error bodies.
    }
    throw error;
  }
  return response.json();
}

export async function postJson(path, body) {
  const response = await adminFetch("/v1/" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const error = Error(
      "Request failed. Check the input or local server and try again.",
    );
    error.status = response.status;
    try {
      const data = await response.json();
      if (typeof data?.detail === "string") error.detail = data.detail;
    } catch {
      // Ignore non-JSON error bodies.
    }
    throw error;
  }
  return response.json();
}

export function adminFetch(path, options = {}) {
  const headers = new Headers(options.headers);
  try {
    const actor = JSON.parse(sessionStorage.getItem("threatseal.admin"))?.actor;
    if (actor && !headers.has("X-Admin-Actor"))
      headers.set("X-Admin-Actor", actor);
  } catch {
    /* Anonymous session */
  }
  return fetch(path, { ...options, headers });
}

const recent = new Map();
export function recordView(event_type, target_id) {
  let actor = "";
  try {
    actor = sessionStorage.getItem("threatseal.admin") || "";
  } catch {
    /* Anonymous */
  }
  const key = actor + "/" + event_type + "/" + target_id;
  if (Date.now() - (recent.get(key) || 0) < 10000) return;
  recent.set(key, Date.now());
  return postJson("audit/session", { event_type, target_id }).catch(() => {
    recent.delete(key);
    console.warn("Audit view unavailable");
  });
}
