#!/usr/bin/env python3
"""Build the brand typefaces for the Android and iOS apps.

    pip install fonttools brotli
    python3 brand/tools/app_fonts.py

Phones cannot pick a font per script the way the website's @font-face
unicode-range does, so each weight becomes one TTF that holds both Latin and
Arabic: IBM Plex Sans + IBM Plex Sans Arabic for text, Readex Pro (both
subsets, fixed at weight 600) for headings, IBM Plex Mono for secrets.
Source: the WOFF2 subsets in website/fonts (SIL OFL 1.1).

The OFL does not let a modified font keep its Reserved Font Name ("Plex"
for IBM), so the merged files are renamed "Amanfold Sans", "Amanfold
Display" and "Amanfold Mono". The copyright and licence travel with them.
"""

import shutil
import tempfile
from pathlib import Path

from fontTools.merge import Merger
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "website" / "fonts"
ANDROID = REPO / "android" / "app" / "src" / "main" / "res" / "font"
IOS = REPO / "ios" / "App" / "Fonts"

# (android resource name, family, style, weight class, sources)
FONTS = [
    ("amanfold_sans_regular", "Amanfold Sans", "Regular", 400,
     ["ibm-plex-sans-latin-400-normal", "ibm-plex-sans-arabic-arabic-400-normal"]),
    ("amanfold_sans_semibold", "Amanfold Sans", "SemiBold", 600,
     ["ibm-plex-sans-latin-600-normal", "ibm-plex-sans-arabic-arabic-600-normal"]),
    ("amanfold_display_semibold", "Amanfold Display", "SemiBold", 600,
     ["readex-pro-latin-wght-normal", "readex-pro-arabic-wght-normal"]),
    ("amanfold_mono_regular", "Amanfold Mono", "Regular", 400,
     ["ibm-plex-mono-latin-400-normal"]),
]


def static_ttf(name, weight, tmp):
    font = TTFont(SRC / f"{name}.woff2")
    font.flavor = None
    if "fvar" in font:
        font = instantiateVariableFont(font, {"wght": weight}, updateFontNames=False)
    path = Path(tmp) / f"{name}.ttf"
    font.save(path)
    return str(path)


def rename(font, family, style, weight):
    ps = f"{family.replace(' ', '')}-{style}"
    full = f"{family} {style}"
    name = font["name"]
    keep = {0, 7, 8, 9, 11, 12, 13, 14}  # copyright, trademark, vendor, designer, urls, licence
    name.names = [r for r in name.names if r.nameID in keep]
    for nid, value in {1: family, 2: "Regular" if style == "Regular" else style, 3: f"Amanfold;{ps}",
                       4: full, 5: "Version 1.000", 6: ps, 16: family, 17: style}.items():
        name.setName(value, nid, 3, 1, 0x409)
        name.setName(value, nid, 1, 0, 0)
    if style != "Regular":
        # Legacy family/style pair so older APIs see a separate family.
        name.setName(full, 1, 3, 1, 0x409)
        name.setName("Regular", 2, 3, 1, 0x409)
    font["OS/2"].usWeightClass = weight
    if "CFF " in font:
        font["CFF "].cff.fontNames = [ps]


def main():
    ANDROID.mkdir(parents=True, exist_ok=True)
    IOS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for res, family, style, weight, sources in FONTS:
            files = [static_ttf(s, weight, tmp) for s in sources]
            font = Merger().merge(files) if len(files) > 1 else TTFont(files[0])
            rename(font, family, style, weight)
            out = ANDROID / f"{res}.ttf"
            font.save(out)
            ios_name = f"{family.replace(' ', '')}-{style}.ttf"
            shutil.copy(out, IOS / ios_name)
            print(out.relative_to(REPO), "and", (IOS / ios_name).relative_to(REPO), out.stat().st_size // 1024, "KB")
    shutil.copy(SRC / "OFL.txt", IOS / "OFL.txt")


if __name__ == "__main__":
    main()
