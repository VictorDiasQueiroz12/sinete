const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const code = readFileSync(join(__dirname, "public", "guide-ui.js"), "utf8");
const locales = ["en", "es", "fr", "pl", "pt-br", "ro", "uk", "de", "zh-hans", "ja"];

function run({ languages = [], saved = null, neutral = true, blocked = false, compact = false } = {}) {
  const handlers = {};
  const location = { hash: "#roles", redirects: [], replace(url) { this.redirects.push(url.href); } };
  const links = locales.map((locale) => ({
    dataset: { language: locale },
    href: `https://example.invalid/project/docs/${locale}/start.html`,
    addEventListener(name, handler) { assert.equal(name, "click"); handlers[locale] = handler; },
  }));
  const storage = new Map([["sinete.docs.language", saved]]);
  const localStorage = {
    getItem(name) { if (blocked) throw new Error("Storage blocked"); return storage.get(name); },
    setItem(name, value) { if (blocked) throw new Error("Storage blocked"); storage.set(name, value); },
  };
  const menu = { open: true };
  runInNewContext(code, {
    document: {
      querySelector: (selector) => selector === ".guide-menu" ? menu : null,
      querySelectorAll: () => links,
      body: { hasAttribute: () => neutral },
    },
    navigator: { languages }, localStorage, location, URL,
    matchMedia: () => ({ matches: compact }),
  });
  return { redirects: location.redirects, handlers, storage, menu, links };
}

test("matches all supported languages in preference order under a path prefix", () => {
  const cases = { "es-MX": "es", "fr-CA": "fr", "pl-PL": "pl", "pt-PT": "pt-br", "ro-RO": "ro",
    "uk-UA": "uk", "de-AT": "de", "zh-CN": "zh-hans", "ja-JP": "ja" };
  for (const [tag, locale] of Object.entries(cases)) {
    assert.deepEqual(run({ languages: ["it-IT", tag, "en-US"] }).redirects,
      [`https://example.invalid/project/docs/${locale}/start.html#roles`]);
  }
  assert.deepEqual(run({ languages: ["en-GB", "es-ES"] }).redirects, []);
});

test("filters guide headings locally and restores the list when cleared", () => {
  let onInput;
  const items = ["Hospedagem e implantação Configure Helm", "Revisar a auditoria"].map((guide) => ({
    hidden: false, dataset: { guide },
  }));
  const search = { value: "", addEventListener(event, listener) { assert.equal(event, "input"); onInput = listener; } };
  const filter = { hidden: true };
  const status = { textContent: "" };
  const elements = { "#guide-filter": search, ".guide-filter": filter, ".no-guides": status,
    "#no-guide-matches": { textContent: "Nenhum guia encontrado." } };
  runInNewContext(code, {
    document: {
      querySelector: (selector) => elements[selector],
      querySelectorAll: (selector) => selector === "[data-guide]" ? items : [],
      body: { hasAttribute: () => false },
    },
    matchMedia: () => ({ matches: false }),
  });
  assert.equal(filter.hidden, false);
  search.value = "IMPLANTACAO helm";
  onInput();
  assert.deepEqual(items.map((item) => item.hidden), [false, true]);
  search.value = "unrelated";
  onInput();
  assert.deepEqual(items.map((item) => item.hidden), [true, true]);
  assert.equal(status.textContent, "Nenhum guia encontrado.");
  search.value = "";
  onInput();
  assert.deepEqual(items.map((item) => item.hidden), [false, false]);
  assert.equal(status.textContent, "");
});

test("uses English when nothing matches, including unsupported traditional Chinese", () => {
  assert.deepEqual(run({ languages: ["zh-Hant", "zh-TW", "zh-HK", "it-IT"] }).redirects, []);
});

test("an explicit choice wins, and direct localized URLs never redirect", () => {
  assert.deepEqual(run({ languages: ["fr-FR"], saved: "en" }).redirects, []);
  assert.deepEqual(run({ languages: ["fr-FR"], saved: "de" }).redirects,
    ["https://example.invalid/project/docs/de/start.html#roles"]);
  const localized = run({ languages: ["fr-FR"], saved: "de", neutral: false });
  assert.deepEqual(localized.redirects, []);
  localized.handlers["pt-br"]();
  assert.equal(localized.storage.get("sinete.docs.language"), "pt-br");
  assert.equal(localized.links.find((link) => link.dataset.language === "pt-br").hash, "#roles");
});

test("compact guide menus start collapsed without changing desktop menus", () => {
  assert.equal(run({ compact: true }).menu.open, false);
  assert.equal(run().menu.open, true);
});

test("storage is optional and an unknown saved value cannot redirect", () => {
  const blocked = run({ languages: ["ja-JP"], blocked: true });
  assert.equal(blocked.redirects.length, 1);
  assert.doesNotThrow(() => blocked.handlers.ja());
  assert.deepEqual(run({ languages: ["en-US"], saved: "https://other.invalid/" }).redirects, []);
});
