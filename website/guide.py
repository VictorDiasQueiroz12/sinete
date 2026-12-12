"""Render the localized guide pages from reviewed copy and a shared link map."""

from html import escape
from json import loads
from pathlib import Path
from string import Template

from reference import COMMIT


HERE = Path(__file__).resolve().parent
LANGUAGES = {
    "en": ("en", "English"),
    "es": ("es", "Español"),
    "fr": ("fr", "Français"),
    "pl": ("pl", "Polski"),
    "pt-br": ("pt-BR", "Português"),
    "ro": ("ro", "Română"),
    "uk": ("uk", "Українська"),
    "de": ("de", "Deutsch"),
    "zh-hans": ("zh-Hans", "简体中文"),
    "ja": ("ja", "日本語"),
}
REPO = "https://github.com/ryro-hq/sinete"
ASSETS = f"{REPO}/releases/download/v0.1.0-alpha.8"
IMAGE = "ghcr.io/ryro-hq/sinete@sha256:0e07dd811dd1e7ddddc2c4641632dfca6bda719102672b9a6392161fed8986a7"
SOURCE = f"{REPO}/blob/b53948d2922958adca6a9d6080415bc7b055b73b"
UPGRADE = f"{SOURCE}/docs/upgrade.md#010-alpha8-to-010-alpha9"
LINKS = {
    "compose": "hosting.html#compose",
    "helm": "hosting.html#helm",
    "compose_agent": f"{REPO}/blob/{COMMIT}/deploy/custody-gateway/README.md#enable-certificate-use-from-the-agent",
    "helm_agent": f"{REPO}/blob/{COMMIT}/deploy/helm/sinete-custody/README.md#enable-certificate-use-from-the-agent",
    "archive": f"{REPO}/archive/{COMMIT}.tar.gz",
    "lab": "certificates.html#local-lab",
    "lab_history": f"{REPO}/blob/{COMMIT}/deploy/local-sso/README.md#certificates-and-history",
    "oidc": "access.html#operator",
    "import": "certificates.html#console-import",
    "alpha8_pair": "pairing.html#preview-install",
    "recovery": "pairing.html#recover-device",
    "sample": "access.html#oidc-sample",
    "native": UPGRADE,
    "pilot": f"{REPO}/issues/138",
    "ledger": "audit.html#verify-command",
    "native_event": f"{SOURCE}/docs/protocol/protocol.md#post-agentnativesign",
    "releases": f"{REPO}/releases/tag/v0.1.0-alpha.8",
    "checksums": f"{ASSETS}/SHA256SUMS",
    "windows": f"{ASSETS}/sinete-windows-x86_64-preview.zip",
    "mac": f"{ASSETS}/sinete-macos-arm64-preview.zip",
    "linux_gnu": f"{ASSETS}/sinete-v0.1.0-alpha.8-x86_64-unknown-linux-gnu.tar.gz",
    "linux_musl": f"{ASSETS}/sinete-v0.1.0-alpha.8-x86_64-unknown-linux-musl.tar.gz",
    "plan": f"{REPO}/issues/135",
    "walkthrough": "/index.html#walkthrough",
    "demo": "/demo-sign-in.html",
    "downloads": "downloads.html",
    "pairing": "pairing.html",
    "certificates": "certificates.html",
    "access": "access.html",
    "audit": "audit.html",
}
# Section IDs and destinations shared by every locale; only copy is translated.
PAGES = {
    "start": (("installation", ("compose", "helm", "downloads")),
              ("roles", ()), ("demo", ("walkthrough", "demo"))),
    "hosting": (("compose", ("archive", "oidc", "compose_agent")), ("helm", ("archive", "oidc", "helm_agent")),
                 ("managed", ("plan",))),
    "access": (("operator", ("sample",)), ("sign-in", ("certificates", "pairing"))),
    "certificates": (("first-certificate", ("lab", "import", "archive")),
                     ("native-grants", ("native", "pairing"))),
    "pairing": (("install", ("downloads", "alpha8_pair")), ("pair", ()),
                ("release", ("certificates",)), ("recovery", ("recovery", "pilot"))),
    "audit": (("review", ("lab_history",)), ("verify", ("ledger",)),
              ("native-evidence", ("native_event", "native"))),
    "downloads": (("windows", ("windows",)), ("other", ("mac", "linux_gnu", "linux_musl")),
                  ("verify", ("checksums", "releases")), ("source", ("native", "pilot"))),
}
ROLE_PAGES = ("hosting", "certificates", "pairing", "audit")
LABELS = ("skip", "docs", "guides", "contents", "language", "next_guide", "english_source", "release_status")
# Attach release data to the localized action it belongs to. No commands in translation files.
DETAILS = {
    ("hosting", "compose"): ("compose", (
        ("compose-plan", None), ("compose-files", "compose_files"), ("compose-roles", None),
        ("compose-migrate", "compose:0"), ("compose-policy", "compose:1"), ("compose-start", "compose:2"),
    )),
    ("hosting", "helm"): ("helm", (
        ("helm-network", None), ("helm-secrets", "helm_files"), ("helm-values", None),
        ("helm-migrate", "helm:0"), ("helm-policy", "helm:1"), ("helm-start", "helm:2"),
        ("helm-check", None),
    )),
    ("access", "operator"): ("oidc", (("oidc-provider", None), ("oidc-sample", "oidc"))),
    ("certificates", "first-certificate"): ("certificate", (("local-lab", "lab:0"), ("console-import", None))),
    ("pairing", "install"): ("preview", (("preview-install", None),)),
    ("pairing", "recovery"): ("recovery", (("recover-device", None),)),
    ("audit", "verify"): ("verify", (("verify-command", "ledger"),)),
    ("downloads", "verify"): ("download", (("check-file", "verify-download"), ("published-digests", "checksums"))),
}


def procedure(copy, locale, slug, section, reference):
    if (slug, section) not in DETAILS:
        return ""
    name, steps = DETAILS[slug, section]
    text = copy["procedures"][name]
    if len(text) != len(steps) or any(len(row) != 2 or not all(row) for row in text):
        raise ValueError(f"Invalid procedure {name} for {locale}")
    first, second = map(escape, copy["table"])
    items = []
    for (anchor, key), (title, body) in zip(steps, text):
        caption = escape(title, quote=True)
        example = ""
        if key in {"compose_files", "helm_files"}:
            cells = [
                f'<tr><th scope="row"><code>{escape(row)}</code></th><td>'
                + " ".join(f"<code>{escape(file)}</code>" for file in names) + "</td></tr>"
                for row, names in reference[key]
            ]
            table = "".join(cells)
            example = (f'<table class="guide-matrix" aria-label="{caption}">'
                       f'<thead><tr><th scope="col">{first}</th><th scope="col">{second}</th></tr></thead>'
                       f'<tbody>{table}</tbody></table>')
        elif key:
            ref, _, index = key.partition(":")
            snippet = reference[ref] if not index else reference[ref][int(index)]
            example = f'<pre tabindex="0" aria-label="{caption}"><code>{escape(snippet)}</code></pre>'
            if key == "checksums":
                example = f'<details class="guide-config"><summary>{caption}</summary>{example}</details>'
        items.append(f'<li id="{anchor}"><h3>{caption}</h3><p>{escape(body)}</p>{example}</li>')
    return f'<ol class="procedure">{"".join(items)}</ol>'


def rows(data, slug):
    """Check that section order and link labels match the shared guide map."""
    intro, *blocks = data
    if len(intro) != 2 or len(blocks) != len(PAGES[slug]):
        raise ValueError(f"Unexpected structure for {slug}")
    for block, (_, links) in zip(blocks, PAGES[slug]):
        if len(block) != 2 + len(links):
            raise ValueError(f"Wrong number of paragraphs or link labels in {slug}")
    if any(not isinstance(text, str) or not text.strip() for row in data for text in row):
        raise ValueError(f"Missing copy in {slug}")
    return intro, blocks


def render(template, directory, locale, copy, slug, reference, *, detect=False):
    """Render one guide or its English fallback with language detection."""
    base = "../" if detect else "../../"
    guide_base = "" if detect else "../"
    default_file = "index.html" if slug == "start" else f"{slug}.html"
    lang, language_name = LANGUAGES[locale]
    labels = dict(zip(LABELS, map(escape, copy["labels"])))
    if len(labels) != len(LABELS) or len(copy["labels"]) != len(LABELS):
        raise ValueError(f"Missing labels in {locale}")
    translations = copy["pages"]
    (title, intro), blocks = rows(translations[slug], slug)
    names = {key: escape(translations[key][0][0]) for key in PAGES}

    def guide_path(slug):
        return "index.html" if detect and slug == "start" else f"{slug}.html"

    def href(key):
        url = LINKS[key]
        if url.startswith("/"):
            return f"{base}{url[1:]}"
        return url

    def link(url, label, attrs="", decoration=""):
        return f'<a href="{escape(url, quote=True)}"{attrs}>{escape(label)}{decoration}</a>'

    def locale_path(key):
        return f"{guide_base}{key}/{slug}.html"

    if len(copy["roles"]) != len(ROLE_PAGES):
        raise ValueError(f"Missing roles in {locale}")
    role_cards = "".join(
        f'<li><a href="{guide_path(key)}"><strong>{escape(role)}</strong>{names[key]}</a></li>'
        for role, key in zip(copy["roles"], ROLE_PAGES)
    )
    content, toc = [], []
    for (section, keys), (heading, paragraph, *text) in zip(PAGES[slug], blocks):
        toc.append(f'<li>{link(f"#{section}", heading)}</li>')
        refs = []
        for key, name in zip(keys, text):
            url = href(key)
            english = "/blob/" in url or key in {"walkthrough", "demo", "plan", "pilot", "releases"}
            note = f' <span class="source-language">{labels["english_source"]}</span>' if english and locale != "en" else ""
            attrs = ' hreflang="en"' if english else ""
            refs.append(f"<li>{link(url, name, attrs)}{note}</li>")
        section_content = ""
        if refs:
            section_content += f'<ul class="guide-links">{"".join(refs)}</ul>'
        section_content += procedure(copy, locale, slug, section, reference)
        if section == "roles":
            section_content += f'<ul class="role-shelf" role="list">{role_cards}</ul>'
        content.append(f'<section id="{section}"><h2>{escape(heading)}</h2><p>{escape(paragraph)}</p>{section_content}</section>')

    slugs = list(PAGES)
    position = slugs.index(slug)
    next_link = ""
    if position + 1 < len(slugs):
        key = slugs[position + 1]
        next_link = f'<p class="guide-next">{labels["next_guide"]} <a href="{guide_path(key)}">{names[key]} <span aria-hidden="true">→</span></a></p>'
    alternates = [
        f'<link rel="alternate" hreflang="{tag}" href="{locale_path(key)}">'
        for key, (tag, _) in LANGUAGES.items()
    ]
    alternates.append(f'<link rel="alternate" hreflang="x-default" href="{guide_base}{default_file}">')
    guides = []
    for key in PAGES:
        text = [row[0] for row in translations[key]]
        for (guide, _), (name, _) in DETAILS.items():
            if guide == key:
                text.extend(row[0] for row in copy["procedures"][name])
        terms = escape(" ".join(text), quote=True)
        current = ' aria-current="page"' if key == slug else ""
        guides.append(f'<li data-guide="{terms}"><a href="{guide_path(key)}"{current}>{names[key]}</a></li>')
    languages = []
    for key, (tag, name) in LANGUAGES.items():
        attrs = f' lang="{tag}" hreflang="{tag}" data-language="{key}"'
        check = ""
        if key == locale:
            attrs += ' aria-current="page"'
            check = f'<svg class="icon" aria-hidden="true"><use href="{base}icons.svg#check"/></svg>'
        languages.append(f'<li>{link(locale_path(key), name, attrs, check)}</li>')
    page = template.substitute(
        **labels, base=base, lang=lang, language_name=escape(language_name), title=escape(title), intro=escape(intro),
        home=guide_path("start"), alternate="\n  ".join(alternates),
        detect=" data-detect-language" if detect else "", release=escape(copy["status"]),
        image=f'<p><code>{link(LINKS["releases"], IMAGE)}</code></p>' if slug == "hosting" else "",
        guides_list="".join(guides), toc="".join(toc), languages="".join(languages), content="\n".join(content), next_link=next_link,
        filter=escape(copy["search"][0], quote=True), no_matches=escape(copy["search"][1]),
    )
    filename = guide_path(slug)
    (directory / filename).write_text(page, encoding="utf-8")


def build_guides(output):
    """Build the language-neutral entries and all localized guides."""
    directory = output / "docs"
    template = Template((HERE / "guide.html").read_text(encoding="utf-8"))
    reference = loads((HERE / "reference-alpha8.json").read_text(encoding="utf-8"))
    if reference["commit"] != COMMIT:
        raise ValueError("Regenerate the alpha.8 reference from the pinned source")
    reference["checksums"] = (HERE / "checksums-alpha8.txt").read_text(encoding="utf-8").strip()
    reference["ledger"] = (
        "sinete ledger verify \\\n"
        "  --database-url-file /path/to/reader-db-url \\\n"
        "  --database-ca-file /path/to/postgres-ca.crt"
    )
    reference["verify-download"] = (
        "# Windows · PowerShell\n"
        "Get-FileHash -Algorithm SHA256 -Path .\\sinete-windows-x86_64-preview.zip\n\n"
        "# Linux\n"
        "sha256sum --check --ignore-missing SHA256SUMS\n\n"
        "# macOS\n"
        "shasum -a 256 sinete-macos-arm64-preview.zip\n\n"
        "# GitHub CLI\n"
        "gh attestation verify sinete-windows-x86_64-preview.zip --repo ryro-hq/sinete"
    )
    for locale in LANGUAGES:
        copy = loads((HERE / "guides" / f"{locale}.json").read_text(encoding="utf-8"))
        if set(copy["pages"]) != set(PAGES):
            raise ValueError(f"Unexpected pages in {locale}")
        localized = directory / locale
        localized.mkdir(parents=True, exist_ok=True)
        for slug in PAGES:
            render(template, localized, locale, copy, slug, reference)
            if locale == "en":
                render(template, directory, locale, copy, slug, reference, detect=True)
