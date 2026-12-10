import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from build import build_site, check_site
from guide import LANGUAGES, PAGES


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
        self.assertFalse((self.output / "build.py").exists())

    def test_guide_navigation_in_every_locale(self):
        root = self.output / "docs"
        entry = (root / "index.html").read_text(encoding="utf-8")
        self.assertIn("data-detect-language", entry)
        self.assertIn('href="en/pairing.html"', entry)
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


if __name__ == "__main__":
    unittest.main()
