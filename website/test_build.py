import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from build import build_site, check_site
from guide import LANGUAGES, PAGES
from reference import COMMIT


class SiteTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        build_site(self.output)

    def test_built_site(self):
        self.assertEqual(list(check_site(self.output)), [])
        self.assertTrue((self.output / "sinete-logo.svg").is_file())
        self.assertTrue((self.output / "ryro-logo.png").is_file())
        self.assertTrue((self.output / "brand/Geist-Regular.ttf").is_file())
        self.assertTrue((self.output / "brand/OFL.txt").is_file())
        self.assertTrue((self.output / "brand/GuideJP.woff2").is_file())
        self.assertTrue((self.output / "brand/GuideSC.woff2").is_file())
        self.assertFalse((self.output / "build.py").exists())

    def test_guide_navigation_in_every_locale(self):
        root = self.output / "docs"
        entry = (root / "index.html").read_text(encoding="utf-8")
        self.assertIn("data-detect-language", entry)
        self.assertIn('href="pairing.html"', entry)
        for locale, (tag, _) in LANGUAGES.items():
            self.assertEqual({file.stem for file in (root / locale).glob("*.html")}, set(PAGES))
            for guide in PAGES:
                with self.subTest(locale=locale, guide=guide):
                    page = (root / locale / f"{guide}.html").read_text(encoding="utf-8")
                    self.assertIn(f'<html lang="{tag}">', page)
                    self.assertNotIn("data-detect-language", page)
                    self.assertIn(f'href="{guide}.html" aria-current="page"', page)
                    for other in LANGUAGES:
                        self.assertIn(f'href="../{other}/{guide}.html"', page)
                    for section, _ in PAGES[guide]:
                        self.assertIn(f'href="#{section}"', page)
                        self.assertIn(f'id="{section}"', page)

    def test_getting_started_stays_in_the_site(self):
        root = self.output / "docs"
        for locale in LANGUAGES:
            with self.subTest(locale=locale):
                start = (root / locale / "start.html").read_text(encoding="utf-8")
                for href in ("hosting.html#compose", "hosting.html#helm", "downloads.html"):
                    self.assertIn(f'href="{href}"', start)
                hosting = (root / locale / "hosting.html").read_text(encoding="utf-8")
                for command in ("compose.yaml run --rm migrate", "--set stage=migration",
                                "--set stage=policy", "--set stage=runtime"):
                    self.assertIn(command, hosting)
                for name in ("hosting", "access", "certificates", "pairing", "audit", "downloads"):
                    page = (root / locale / f"{name}.html").read_text(encoding="utf-8")
                    self.assertIn('class="procedure"', page)
                    self.assertNotIn("--disable-tls-for-local-dev", page)
                downloads = (root / locale / "downloads.html").read_text(encoding="utf-8")
                self.assertIn("Get-FileHash -Algorithm SHA256", downloads)
                self.assertIn("f532c70d3209b9293e7480dbe6eb2d34b81fc6405b76c14d693337252460b0b3", downloads)

    def test_release_backed_agent_and_lab_instructions_in_every_locale(self):
        root = self.output / "docs"
        source = f"https://github.com/ryro-hq/sinete/blob/{COMMIT}/deploy"
        for locale in LANGUAGES:
            with self.subTest(locale=locale):
                hosting = (root / locale / "hosting.html").read_text(encoding="utf-8")
                for section, path, setting in (
                    ("compose", "custody-gateway", "agent.compose.yaml"),
                    ("helm", "helm/sinete-custody", "agent.enabled=true"),
                ):
                    block = hosting.split(f'<section id="{section}">', 1)[1].split("</section>", 1)[0]
                    for detail in (setting, "[vault.agent]", "/.well-known/sinete", "404"):
                        self.assertIn(detail, block)
                    self.assertIn(f'href="{source}/{path}/README.md#enable-certificate-use-from-the-agent"', block)
                for detail in ("101", "65532", "/readyz", "mTLS"):
                    self.assertIn(detail, hosting)
                certificates = (root / locale / "certificates.html").read_text(encoding="utf-8")
                for ca in ("ca.pem", "custody-gateway/public-ca.crt"):
                    self.assertIn(ca, certificates)
                audit = (root / locale / "audit.html").read_text(encoding="utf-8")
                self.assertIn(f'href="{source}/local-sso/README.md#certificates-and-history"', audit)
                self.assertIn("sinete-auditor", audit)
                self.assertIn("sinete-viewer", audit)

    def test_landing_links_to_the_matching_localized_guide_sections(self):
        landing = (self.output / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="docs/index.html">Docs', landing)
        self.assertNotIn("https://github.com/ryro-hq/sinete/blob/", landing)
        for guide, sections in {
            "hosting": ("compose", "helm"), "access": ("operator",),
            "certificates": ("first-certificate", "native-grants"), "pairing": ("pair",),
            "audit": ("review", "verify"), "downloads": ("verify",),
        }.items():
            with self.subTest(guide=guide):
                filename = f"{guide}.html"
                entry = (self.output / "docs" / filename).read_text(encoding="utf-8")
                self.assertIn("data-detect-language", entry)
                self.assertIn('class="brand" href="../index.html"', entry)
                for section in sections:
                    self.assertIn(f'href="docs/{filename}#{section}"', landing)
                    self.assertIn(f'id="{section}"', entry)
                for locale in LANGUAGES:
                    self.assertIn(f'href="{locale}/{filename}"', entry)
                    localized = (self.output / "docs" / locale / filename).read_text(encoding="utf-8")
                    self.assertIn('class="brand" href="../../index.html"', localized)
                    for section in sections:
                        self.assertIn(f'id="{section}"', localized)

    def test_rejects_broken_paths_and_fragments(self):
        (self.output / "broken.html").write_text(
            '<a href="missing.html">Missing page</a>\n'
            '<a href="index.html#missing">Missing fragment</a>\n'
            '<a href="../outside.html">Outside the site</a>\n'
            '<button aria-controls="missing">Missing control target</button>\n'
            '<svg><use href="icons.svg#missing"/></svg>',
            encoding="utf-8",
        )
        errors = list(check_site(self.output))
        self.assertEqual(len(errors), 5)
        self.assertIn("missing local target", errors[0])
        self.assertIn("missing fragment", errors[1])
        self.assertIn("missing local target", errors[2])
        self.assertIn("missing fragment", errors[3])
        self.assertIn("missing fragment", errors[4])

    def test_rejects_credential_surface_and_external_resources(self):
        (self.output / "unsafe.html").write_text(
            '<form><input type="password"></form>\n'
            '<script src="https://example.invalid/demo.js"></script>',
            encoding="utf-8",
        )
        errors = list(check_site(self.output))
        self.assertEqual(len(errors), 3)
        self.assertIn("must not contain <form>", errors[0])
        self.assertIn("must not contain <input>", errors[1])
        self.assertIn("unsupported external URL", errors[2])

    def test_only_documentation_can_have_a_local_filter(self):
        search = '<input id="guide-filter" type="search" autocomplete="off" aria-controls="guide-list">'
        controls = '<ul id="guide-list"><li>Guide</li></ul>'
        (self.output / "not-a-guide.html").write_text(search + controls, encoding="utf-8")
        (self.output / "docs/wrong.html").write_text(
            search.replace('type="search"', 'type="password"') + controls, encoding="utf-8",
        )
        self.assertEqual(len(list(check_site(self.output))), 2)


if __name__ == "__main__":
    unittest.main()
