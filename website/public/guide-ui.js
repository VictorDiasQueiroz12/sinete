// Only the neutral docs entry negotiates language. Explicit locale URLs
// never redirect. Nothing here uses the visitor's IP or sends preferences out.
(() => {
  if (matchMedia("(max-width: 40rem)").matches) {
    document.querySelector(".guide-menu").open = false;
  }

  const search = document.querySelector("#guide-filter");
  if (search) {
    const normalize = (text) => text.toLowerCase().normalize("NFKD").replace(/\p{M}/gu, "");
    const guides = [...document.querySelectorAll("[data-guide]")].map((item) => [item, normalize(item.dataset.guide)]);
    const status = document.querySelector(".no-guides");
    const noMatches = document.querySelector("#no-guide-matches").textContent;
    search.addEventListener("input", () => {
      const terms = normalize(search.value.trim()).split(/\s+/);
      let found = false;
      for (const [item, text] of guides) {
        const matches = terms.every((term) => text.includes(term));
        item.hidden = !matches;
        found ||= matches;
      }
      status.textContent = found ? "" : noMatches;
    });
    document.querySelector(".guide-filter").hidden = false;
  }

  const key = "sinete.docs.language";
  const choices = new Map(
    [...document.querySelectorAll("[data-language]")].map((link) => [link.dataset.language, link]),
  );

  function matchingChoice(tag) {
    const parts = tag.toLowerCase().split("-");
    const primary = parts[0];
    if (primary === "zh") {
      if (parts.some((part) => ["hant", "tw", "hk", "mo"].includes(part))) return undefined;
      return choices.get("zh-hans");
    }
    return choices.get(primary === "pt" ? "pt-br" : primary);
  }

  for (const [locale, link] of choices) {
    link.addEventListener("click", () => {
      link.hash = location.hash;
      try {
        localStorage.setItem(key, locale);
      } catch {
        // Language links remain usable when storage is disabled.
      }
    });
  }

  if (!document.body.hasAttribute("data-detect-language")) return;
  let chosen;
  try {
    chosen = choices.get(localStorage.getItem(key));
  } catch {
    // Fall back to the browser language list.
  }
  if (!chosen) {
    const preferences = navigator.languages?.length ? navigator.languages : [navigator.language];
    chosen = preferences.filter(Boolean).map(matchingChoice).find(Boolean);
  }
  if (chosen && chosen.dataset.language !== "en") {
    const target = new URL(chosen.href);
    target.hash = location.hash;
    location.replace(target);
  }
})();
