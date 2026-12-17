export async function get(path) {
  const response = await fetch("/v1/" + path);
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
  const response = await fetch("/v1/" + path, {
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
