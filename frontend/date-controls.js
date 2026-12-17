import { get } from "./api.js";

export function eventRange(path, day, makeRow) {
  const form = document.createElement("form");
  form.className = "row";
  const field = (text) => {
    const label = document.createElement("label");
    label.textContent = text + " ";
    const input = document.createElement("input");
    input.type = "date";
    input.required = true;
    input.value = day;
    label.append(input);
    form.append(label);
    return input;
  };
  const from = field("From");
  const to = field("To");
  const submit = document.createElement("button");
  submit.textContent = "View event range";
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  const results = document.createElement("div");
  form.append(submit);
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    results.replaceChildren();
    const start = from.value;
    const end = to.value;
    const days = (Date.parse(end) - Date.parse(start)) / 86400000 + 1;
    if (days < 1 || days > 60) {
      status.textContent = "Choose an inclusive range of 1 to 60 days.";
      return;
    }
    submit.disabled = true;
    status.textContent = "Loading events…";
    try {
      const data = await get(path + "/events?" + new URLSearchParams({from: start, to: end}));
      status.textContent = data.events.length
        ? data.events.length.toLocaleString() + " events from " + start + " to " + end
        : "No recorded activity from " + start + " to " + end;
      let offset = 0;
      const more = document.createElement("button");
      more.type = "button";
      more.textContent = "Show next 200 events";
      const render = () => {
        more.remove();
        const page = data.events.slice(offset, offset + 200);
        results.append(...page.map((item) => makeRow(item, false)));
        offset += page.length;
        if (offset < data.events.length) results.append(more);
      };
      more.onclick = render;
      render();
    } catch (error) {
      status.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  };
  return [form, status, results];
}
