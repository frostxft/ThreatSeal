export async function get(path) {
  const response = await fetch("/v1/" + path);
  if (!response.ok)
    throw Error(
      "Unable to load this view. Refresh the page or check the local server.",
    );
  return response.json();
}
