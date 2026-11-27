# Sinete brand

## Mark: "Traço"

The S is a signature stroke made of two equal arcs; the dot at its end is the
wax seal. Below 24 px use the icon (mark on an ink tile).

| File | Use |
|---|---|
| `sinete-mark.svg` | Mark on light backgrounds |
| `sinete-mark-dark.svg` | Mark on dark backgrounds |
| `sinete-icon.svg` | App icon, tray, installers |
| `favicon.svg` | Browser favicon (16-32 px) |
| `png/sinete-icon-{16,32,64,256}.png` | `sinete-icon.svg` as RGBA PNG, for the agent tray and window icon |

The PNGs are generated once and committed, so no rasterizer is part of the
build: `rsvg-convert -w N -h N -f png -o png/sinete-icon-N.png sinete-icon.svg`
(librsvg). Regenerate them whenever `sinete-icon.svg` changes.

Wordmark: "sinete" in Geist 800, letter-spacing -0.045em, lowercase.

## Palette: "Tinta e lacre"

| Token | Hex | Role |
|---|---|---|
| `ink` | `#14213D` | Text, primary buttons, sidebar, the S |
| `ink-hover` | `#1C2B4D` | Hover on dark surfaces |
| `ink-active` | `#26375E` | Active item on dark surfaces |
| `ink-line` | `#2B3C63` | Borders on dark surfaces |
| `on-ink-muted` | `#A8B3C9` | Secondary text on ink |
| `seal` | `#C8402B` | Accent: the dot, highlights, focus, key actions |
| `seal-on-dark` | `#E25A43` | Accent on ink backgrounds |
| `link` | `#B23A26` | Links (hover `#8F2E1E`) |
| `seal-soft` | `#FDF1EE` | Selected rows, attention cards |
| `paper` | `#FAF7F2` | Light surfaces, the S on dark |
| `bg` | `#F7F5F1` | Page background |
| `surface` | `#FFFFFF` | Cards, tables |
| `line` | `#E1E4EA` | Borders on light surfaces |
| `muted` | `#5B6474` | Secondary text (4.5:1 on white) |

Status colors are independent of the brand so an error never looks like the
accent: ok `#16613B` on `#E3F2E9`, blocked `#A3221B` on `#FBE5E2`, warning
`#6E460C` on `#FBF0DC`, neutral `#3D4553` on `#EEF0F4`.

Type: Geist (UI) and Geist Mono (times, hashes, documents, paths). Fonts are
self-hosted by the console; no third-party requests.
