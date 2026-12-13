"""Stage the public website and check its links without a network."""

from html.parser import HTMLParser
from pathlib import Path
from shutil import copyfile
from urllib.parse import unquote, urlsplit

from guide import build_guides


ROOT = Path(__file__).resolve().parents[1]
FONTS = ("Geist-Regular.ttf", "Geist-SemiBold.ttf", "Geist-Bold.ttf", "GeistMono-Medium.ttf", "OFL.txt")
GUIDE_FONTS = ("GuideSC.woff2", "GuideJP.woff2", "OFL-Noto-Sans-CJK.txt")


class Page(HTMLParser):
    def __init__(self, *, guide_search=False):
        super().__init__()
        self.guide_search = guide_search
        self.ids = set()
        self.refs = []
        self.errors = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        line, _ = self.getpos()
        if "id" in attrs:
            name = attrs["id"]
            if not name or name in self.ids:
                self.errors.append((line, f"empty or duplicate id: {name!r}"))
            self.ids.add(name)
        allowed_filter = (
            tag == "input" and self.guide_search and attrs.get("type") == "search"
            and attrs.get("id") == "guide-filter" and attrs.get("autocomplete") == "off"
            and attrs.get("aria-controls") == "guide-list"
            and set(attrs) <= {"id", "type", "autocomplete", "aria-controls", "placeholder"}
        )
        if tag in {"form", "input", "textarea", "select", "iframe", "object", "embed"} and not allowed_filter:
            self.errors.append((line, f"public pages must not contain <{tag}>"))
        if "contenteditable" in attrs:
            self.errors.append((line, "public pages must not accept editable content"))
        if tag == "img" and "alt" not in attrs:
            self.errors.append((line, "image is missing alt text (use alt=\"\" if decorative)"))
        for attr in ("href", "src"):
            if attr in attrs:
                self.refs.append((line, attrs[attr] or "", tag == "a" and attr == "href"))
        for attr in ("aria-controls", "aria-labelledby", "aria-describedby"):
            if attrs.get(attr):
                for name in attrs[attr].split():
                    self.refs.append((line, f"#{name}", False))


def check_site(output):
    """Validate local URLs and fragments in the staged HTML and SVG."""
    output = output.resolve()
    pages = {}
    for file in sorted(item for item in output.rglob("*") if item.suffix in {".html", ".svg"}):
        page = Page(guide_search=file.suffix == ".html" and file.relative_to(output).parts[0] == "docs")
        page.feed(file.read_text(encoding="utf-8"))
        page.close()
        pages[file] = page

    for file, page in pages.items():
        for line, value, external_allowed in page.refs:
            url = urlsplit(value)
            error = None
            if url.scheme or url.netloc:
                if not external_allowed or url.scheme not in {"https", "mailto"}:
                    error = f"unsupported external URL: {value!r}"
            elif not value or url.path.startswith("/"):
                error = f"use a relative site URL: {value!r}"
            else:
                path = (file.parent / unquote(url.path)).resolve() if url.path else file
                if path.is_dir():
                    path = path / "index.html"
                if not path.is_relative_to(output) or not path.is_file():
                    error = f"missing local target: {value!r}"
                elif url.fragment and path in pages and unquote(url.fragment) not in pages[path].ids:
                    error = f"missing fragment: {value!r}"
            if error:
                page.errors.append((line, error))
        for line, error in sorted(page.errors):
            yield f"{file.relative_to(output)}:{line}: {error}"


def build_site(output):
    """Copy only public files and the shared fonts to the output."""
    (output / "brand").mkdir(parents=True, exist_ok=True)
    for file in sorted((ROOT / "website/public").iterdir()):
        copyfile(file, output / file.name)
    for name in FONTS:
        copyfile(ROOT / "crates/sinete-agent-ui/fonts" / name, output / "brand" / name)
    for name in GUIDE_FONTS:
        copyfile(ROOT / "website/fonts" / name, output / "brand" / name)
    build_guides(output)


def main():
    output = ROOT / "target/website"
    build_site(output)
    errors = list(check_site(output))
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Built and checked {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
