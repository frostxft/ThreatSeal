import { get } from "./api.js";

const PAGE_SIZE = 200;
const MS_PER_DAY = 86400000;

export function eventRange(path, day, makeRow, options = {}) {
  const section = document.createElement("section");
  section.className = "range-section";
  section.setAttribute("aria-label", "Activity date range");

  const heading = document.createElement("h3");
  heading.className = "section-label";
  heading.textContent = "Inspect activity range";

  const form = document.createElement("form");
  form.className = "range-form";

  const makeField = (text, idSuffix) => {
    const label = document.createElement("label");
    label.className = "range-field";

    const caption = document.createElement("span");
    caption.className = "field-label";
    caption.textContent = text;

    const input = document.createElement("input");
    input.type = "date";
    input.className = "input-line input-line--date";
    input.required = true;
    input.value = day;
    input.name = idSuffix;

    label.append(caption, input);
    form.append(label);
    return input;
  };

  const from = makeField("From", "from");
  const to = makeField("To", "to");

  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "btn btn--outline btn--sm";
  submit.textContent = "View event range";
  form.append(submit);

  const status = document.createElement("p");
  status.className = "status-line";
  status.setAttribute("role", "status");

  const results = document.createElement("div");
  results.className = "range-results";

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    results.replaceChildren();

    const start = from.value;
    const end = to.value;
    const startMs = Date.parse(start);
    const endMs = Date.parse(end);
    const days = (endMs - startMs) / MS_PER_DAY + 1;

    if (!start || !end || Number.isNaN(days) || days < 1 || days > 60) {
      status.textContent = "Choose an inclusive range of 1 to 60 days.";
      return;
    }

    submit.disabled = true;
    status.textContent = "Loading events…";

    try {
      const data = await get(
        path + "/events?" + new URLSearchParams({ from: start, to: end }),
      );
      const events = Array.isArray(data?.events) ? data.events : [];
      options.onRangeLoaded?.(data);

      status.textContent = events.length
        ? events.length.toLocaleString() +
          " events from " +
          start +
          " to " +
          end
        : "No recorded activity from " + start + " to " + end + ".";

      let offset = 0;
      const more = document.createElement("button");
      more.type = "button";
      more.className = "btn btn--outline btn--sm range-more";
      more.textContent = "Show next " + PAGE_SIZE + " events";

      const renderPage = () => {
        more.remove();
        const page = events.slice(offset, offset + PAGE_SIZE);
        for (const item of page) {
          results.append(makeRow(item, false));
        }
        offset += page.length;
        if (offset < events.length) {
          more.textContent = "Show next 200 events";
          results.append(more);
        }
      };

      more.addEventListener("click", renderPage);
      if (events.length) renderPage();
    } catch (error) {
      status.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });

  section.append(heading, form, status, results);
  return [section];
}
