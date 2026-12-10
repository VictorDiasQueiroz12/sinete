"""Regenerate the CJK documentation subsets (maintenance only)."""

import argparse
import hashlib
import re
from pathlib import Path

from fontTools import subset


HERE = Path(__file__).resolve().parent
FONTS = {
    "zh-hans": (
        "NotoSansSC-Regular.otf",
        "faa6c9df652116dde789d351359f3d7e5d2285a2b2a1f04a2d7244df706d5ea9",
        "GuideSC.woff2", "简体中文",
    ),
    "ja": (
        "NotoSansJP-Regular.otf",
        "dff723ba59d57d136764a04b9b2d03205544f7cd785a711442d6d2d085ac5073",
        "GuideJP.woff2", "日本語",
    ),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Directory containing the official Noto Sans CJK OpenType files")
    args = parser.parse_args()
    output = HERE / "fonts"
    output.mkdir(exist_ok=True)
    for locale, (filename, digest, destination, label) in FONTS.items():
        file = args.source / filename
        if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Wrong upstream font: {file}")
        text = (HERE / "guides" / f"{locale}.json").read_text(encoding="utf-8") + label
        characters = set(re.findall(r"[\u3000-\u30ff\u3400-\u9fff\uff00-\uffef]", text))
        options = subset.Options(hinting=False, name_IDs=["*"], recalc_timestamp=False)
        font = subset.load_font(str(file), options)
        missing = {char for char in characters if ord(char) not in font.getBestCmap()}
        if missing:
            raise ValueError(f"Missing glyphs for {locale}: {sorted(missing)}")
        cutter = subset.Subsetter(options=options)
        cutter.populate(text="".join(sorted(characters)))
        cutter.subset(font)
        font.flavor = "woff2"
        font.save(output / destination)


if __name__ == "__main__":
    main()
