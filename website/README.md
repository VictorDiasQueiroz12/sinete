# Sinete public website

The public product site lives here, not in the Custody Console
(`crates/sinete-site`). Edit the HTML in `public/` to review copy without
running the Vault, agent or identity provider. The build uses Python 3.9+
and reuses the project's [Geist fonts](../crates/sinete-agent-ui/fonts/)
(including their license). It needs no packages or network access.
The supplied Punho and Ryro marks in `public/` are used here without
changing the [Console or desktop marks](../assets/brand/). The warm paper
palette, engraving and Vault-centered map follow the [design concept][concept],
not its console routes or service claims.

```sh
python3 website/build.py
python3 -m unittest discover -s website
node --test website/test-language.cjs
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/website
```

Open <http://127.0.0.1:8000/>. To publish, serve only `target/website/`
from a public static HTTPS origin, separate from all organization
installations. The site uses relative URLs and can also be served under a
path prefix. CI builds and validates the site; it does not deploy it.

## Documentation

Open <http://127.0.0.1:8000/docs/>. The landing page and demo entry link to
the documentation hub. Landing page shortcuts for deployment, roles and
downloads open the corresponding guide sections. These entry links use the
browser's preferred languages, not geolocation, and fall back to English. The
language menu works without JavaScript; when storage is available, an
explicit choice is remembered on this browser. Locale-specific URLs never
redirect, so the same guide can be shared in a specific language. The guide
filter matches localized titles and headings on the page without submitting,
sending or storing the query. Without JavaScript, it shows the complete guide
list instead.

Edit `guides/en.json` and the corresponding localized copy. `guide.py` owns
the shared guide structure, section IDs, and release/source links. Update
those links only after checking the published artifacts and their
`SHA256SUMS`. The guides show the release's deployment commands and
configuration in the site. `reference-alpha8.json` is a generated snapshot
of the relevant blocks in the published Git tree, not another place to edit
commands. Regenerate it with `python3 website/reference.py` after fetching
the tag locally. `checksums-alpha8.txt` is an exact copy of the release's
published checksum file. Neither publishing nor viewing the guides needs a
GitHub sign-in or a live connection to a Vault.

The Japanese and Simplified Chinese guides use local subsets of
[Noto CJK Sans 2.004][noto] (SIL Open Font License 1.1; the license ships with
the fonts). If those translations add characters, regenerate the subsets
with `python3 website/subset_fonts.py /path/to/otfs` using FontTools with WOFF2
support and the JP/SC regular OpenType files under `Sans/SubsetOTF`. The normal site
build uses the checked-in subsets and does not need FontTools.

## Review checklist

- At desktop and 320 CSS pixels wide (or 400% zoom on a 1280px viewport),
  check for horizontal overflow, clipped text or overlapping controls.
- Start at the keyboard skip link, check visible focus, and use Tab plus Enter
  or Space to select each walkthrough step. Check that only the selected step
  is displayed and that its selection and title are announced. Start the tour
  at Install, step through to Review or select a node directly. Operate the
  mobile menu and the demo sign-in disclosure from the keyboard too.
- Disable JavaScript: all five steps, including the sample review record,
  must remain readable in order. Check both pages with a basic accessibility
  scan and review heading order, landmarks and contrast.
- Check Docs and GitHub links, public GitHub Release assets and matching
  `SHA256SUMS`, and the Ryro inquiry address. A source tag or CI artifact is
  not a published release. Do not advertise the native MSI or a hosted
  service until the corresponding offering is public. See
  [the adoption tracking issue](https://github.com/ryro-hq/sinete/issues/135).
- Keep demo data fictional. Neither page takes input, contacts an identity
  provider or a Vault, or stores a session. Real sign-in starts at the
  organization address supplied by its administrator.

[concept]: https://sinete-cofre-digital.workspace-mu-2880.chatgpt.site/
[noto]: https://github.com/notofonts/noto-cjk/tree/523d033d6cb47f4a80c58a35753646f5c3608a78
