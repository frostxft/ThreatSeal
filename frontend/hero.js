/* Full-viewport hero entry & mobile menu overlay controller */

const hero = document.getElementById("hero-view");
const desk = document.getElementById("desk-app");
const form = document.getElementById("hero-form");
const queryInput = document.getElementById("hero-query");
const toggle = document.getElementById("heroMenuToggle");
const menu = document.getElementById("mobileMenu");

function setMenuOpen(open) {
  if (!toggle || !menu) return;
  const wasOpen = menu.classList.contains("is-open");
  toggle.setAttribute("aria-expanded", String(open));
  toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  menu.classList.toggle("is-open", open);
  menu.setAttribute("aria-hidden", String(!open));
  menu.inert = !open;
  document.body.classList.toggle("menu-open", open);
  if (!open && wasOpen) toggle.focus();
}

function enterDesk(target = "cases", searchText = "") {
  if (!hero || !desk) return;
  setMenuOpen(false);
  hero.hidden = true;
  desk.hidden = false;
  document.body.classList.add("in-desk");

  const url = new URL(location.href);
  url.searchParams.set("desk", "1");
  history.replaceState(null, "", url);

  if (searchText) {
    const deskSearch = document.getElementById("search");
    if (deskSearch) {
      deskSearch.value = searchText;
      deskSearch.dispatchEvent(new Event("input", { bubbles: true }));
    }
  }

  desk.dispatchEvent(new Event("desk-open"));

  if (target === "ad" || target === "check" || target === "comms") {
    document.getElementById(target+"-tab").click();
  } else if (target === "api") {
    document.getElementById("api-tab").click();
  } else if (target === "email") {
    const emailTab = document.getElementById("email-tab");
    if (emailTab) emailTab.click();
  } else {
    const casesTab = document.getElementById("cases-tab");
    if (casesTab && casesTab.getAttribute("aria-pressed") !== "true") {
      casesTab.click();
    }
  }

  if (target === "audit") {
    const auditBtn = document.getElementById("audit-chain-btn");
    if (auditBtn) auditBtn.click();
  }
}

// Synchronously skip the hero when deep-linking directly into a case, email view, or desk.
const initialParams = new URLSearchParams(location.search);
if (
  initialParams.has("actor") ||
  initialParams.has("view") ||
  initialParams.has("desk")
) {
  if (hero) hero.hidden = true;
  if (desk) desk.hidden = false;
  document.body.classList.add("in-desk");
}

if (toggle && menu) {
  toggle.addEventListener("click", () => {
    setMenuOpen(toggle.getAttribute("aria-expanded") !== "true");
  });
  menu.addEventListener("click", (event) => {
    if (event.target === menu) setMenuOpen(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.classList.contains("is-open")) {
      setMenuOpen(false);
    }
  });
  const mq = window.matchMedia("(min-width: 901px)");
  mq.addEventListener("change", (event) => {
    if (event.matches && menu.classList.contains("is-open")) {
      setMenuOpen(false);
    }
  });
}

document.querySelectorAll("[data-enter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    enterDesk(btn.dataset.enter, btn.form === form ? queryInput.value.trim() : "");
  });
});

if (form) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    enterDesk("cases", queryInput.value.trim());
  });
}
