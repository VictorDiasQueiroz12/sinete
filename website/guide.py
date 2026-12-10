"""Render the localized guide pages from reviewed copy and a shared link map."""

from html import escape
from json import loads
from pathlib import Path
from string import Template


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
RELEASE = f"{REPO}/blob/v0.1.0-alpha.8"
ASSETS = f"{REPO}/releases/download/v0.1.0-alpha.8"
IMAGE = "ghcr.io/ryro-hq/sinete:0.1.0-alpha.8"
SOURCE = f"{REPO}/blob/b53948d2922958adca6a9d6080415bc7b055b73b"
UPGRADE = f"{SOURCE}/docs/upgrade.md#010-alpha8-to-010-alpha9"
LINKS = {
    "compose": f"{RELEASE}/deploy/custody-gateway/README.md#compose-on-a-vps",
    "helm": f"{RELEASE}/deploy/helm/sinete-custody/README.md#prepare-the-cluster-and-database",
    "lab": f"{RELEASE}/deploy/local-sso/README.md",
    "oidc": f"{RELEASE}/deploy/custody-gateway/README.md#configure-oidc",
    "import": f"{RELEASE}/deploy/local-sso/README.md#certificates-and-history",
    "alpha8_pair": f"{RELEASE}/crates/sinete-agent/README.md#first-run",
    "native_pair": f"{SOURCE}/crates/sinete-agent/README.md#first-run",
    "native": UPGRADE,
    "pilot": f"{REPO}/issues/138",
    "ledger": f"{RELEASE}/docs/upgrade.md#check-after-1",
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
    "hosting": (("compose", ("compose",)), ("helm", ("helm",)),
                ("managed", ("plan",))),
    "access": (("operator", ("oidc",)), ("sign-in", ("certificates", "pairing"))),
    "certificates": (("first-certificate", ("lab", "import")),
                     ("native-grants", ("native", "pairing"))),
    "pairing": (("install", ("downloads", "alpha8_pair")), ("pair", ("native_pair",)),
                ("release", ("certificates",)), ("recovery", ("native_pair", "pilot"))),
    "audit": (("review", ("import",)), ("verify", ("ledger",)),
              ("native-evidence", ("native_event", "native"))),
    "downloads": (("windows", ("windows",)), ("other", ("mac", "linux_gnu", "linux_musl")),
                  ("verify", ("checksums", "releases")), ("source", ("native", "pilot"))),
}
ROLE_PAGES = ("hosting", "certificates", "pairing", "audit")
LABELS = ("skip", "docs", "guides", "contents", "language", "next_guide", "english_source", "release_status")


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


def render(template, directory, locale, copy, slug, *, detect=False):
    """Render one guide; the unlocalized entry page also detects preferences."""
    base = "../" if detect else "../../"
    guide_base = "" if detect else "../"
    here = "en/" if detect else ""
    lang, _ = LANGUAGES[locale]
    labels = dict(zip(LABELS, map(escape, copy["labels"])))
    if len(labels) != len(LABELS) or len(copy["labels"]) != len(LABELS):
        raise ValueError(f"Missing labels in {locale}")
    translations = copy["pages"]
    (title, intro), blocks = rows(translations[slug], slug)
    names = {key: escape(translations[key][0][0]) for key in PAGES}

    def href(key):
        url = LINKS[key]
        if url.startswith("/"):
            return f"{base}{url[1:]}"
        if url.endswith(".html") and "/" not in url:
            return f"{here}{url}"
        return url

    def link(url, label, attrs=""):
        return f'<a href="{escape(url, quote=True)}"{attrs}>{escape(label)}</a>'

    def locale_path(key):
        return f"{guide_base}{key}/{slug}.html"

    if len(copy["roles"]) != len(ROLE_PAGES):
        raise ValueError(f"Missing roles in {locale}")
    role_cards = "".join(
        f'<li><a href="{here}{key}.html"><strong>{escape(role)}</strong>{names[key]}</a></li>'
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
        section_content = '<p><code>sinete ledger verify --help</code></p>' if slug == "audit" and section == "verify" else ""
        if refs:
            section_content += f'<ul class="guide-links">{"".join(refs)}</ul>'
        if section == "roles":
            section_content += f'<ul class="role-shelf" role="list">{role_cards}</ul>'
        content.append(f'<section id="{section}"><h2>{escape(heading)}</h2><p>{escape(paragraph)}</p>{section_content}</section>')

    slugs = list(PAGES)
    position = slugs.index(slug)
    next_link = ""
    if position + 1 < len(slugs):
        key = slugs[position + 1]
        next_link = f'<p class="guide-next">{labels["next_guide"]} <a href="{here}{key}.html">{names[key]} <span aria-hidden="true">→</span></a></p>'
    alternates = [
        f'<link rel="alternate" hreflang="{tag}" href="{locale_path(key)}">'
        for key, (tag, _) in LANGUAGES.items()
    ]
    alternates.append(f'<link rel="alternate" hreflang="x-default" href="{guide_base}index.html">' if slug == "start"
                      else f'<link rel="alternate" hreflang="x-default" href="{locale_path("en")}">')
    guides = "".join(
        f'<li><a href="{here}{key}.html"{current}>{names[key]}</a></li>'
        for key, current in ((key, ' aria-current="page"' if key == slug else "") for key in PAGES)
    )
    languages = "".join(
        f'<li>{link(locale_path(key), name, f" lang={tag} hreflang={tag} data-language={key}" + (" aria-current=page" if key == locale else ""))}</li>'
        for key, (tag, name) in LANGUAGES.items()
    )
    page = template.substitute(
        **labels, base=base, lang=lang, locale=locale, title=escape(title), intro=escape(intro),
        home=f"{here}start.html", alternate="\n  ".join(alternates),
        detect=" data-detect-language" if detect else "", release=escape(copy["status"]),
        image=f'<p><code>{link(LINKS["releases"], IMAGE)}</code></p>' if slug == "hosting" else "",
        guides_list=guides, toc="".join(toc), languages=languages, content="\n".join(content), next_link=next_link,
    )
    filename = "index.html" if detect else f"{slug}.html"
    (directory / filename).write_text(page, encoding="utf-8")


def build_guides(output):
    """Build the entry page and all locale/guide combinations."""
    directory = output / "docs"
    template = Template((HERE / "guide.html").read_text(encoding="utf-8"))
    for locale in LANGUAGES:
        copy = loads((HERE / "guides" / f"{locale}.json").read_text(encoding="utf-8"))
        if set(copy["pages"]) != set(PAGES):
            raise ValueError(f"Unexpected pages in {locale}")
        localized = directory / locale
        localized.mkdir(parents=True, exist_ok=True)
        for slug in PAGES:
            render(template, localized, locale, copy, slug)
        if locale == "en":
            render(template, directory, locale, copy, "start", detect=True)
