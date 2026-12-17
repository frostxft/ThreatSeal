export async function get(path) {
  const response = await fetch("/v1/" + path);
  if (!response.ok) {
    const error = Error(
      "Unable to load this view. Refresh the page or check the local server.",
    );
    error.status = response.status;
    throw error;
  }
  return response.json();
}
