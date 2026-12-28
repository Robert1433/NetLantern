"""Makes assets/linux/icons.ttf from the Phosphor icon font.

Keeps only the icons that NetLantern uses and gives them the codes of the Windows
icon font, so src/ui/theme.rs works the same on both systems. Needs fonttools:

    curl -LO https://raw.githubusercontent.com/phosphor-icons/web/v2.1.2/src/regular/Phosphor.ttf
    python3 scripts/linux-icons.py Phosphor.ttf
"""

import hashlib
import pathlib
import sys

from fontTools import subset
from fontTools.ttLib import TTFont

SHA256 = "06b91e022b7ee899a63efced879392a74f0bacbda54e4467e9f663220d173a10"
# Windows code: Phosphor code
ICONS = {
    0xE73E: 0xE182,  # check
    0xE713: 0xE272,  # gear-six
    0xECE4: 0xE3DE,  # prohibit
    0xE7BA: 0xE4E0,  # warning
    0xE706: 0xE472,  # sun
    0xE708: 0xE330,  # moon
    0xE8AF: 0xE7C8,  # cursor-click
    0xE70B: 0xE348,  # note
    0xE701: 0xE4EA,  # wifi-high
    0xE977: 0xE562,  # desktop-tower
    0xEDA2: 0xE2A0,  # hard-drives
    0xE749: 0xE3DC,  # printer
    0xE7F4: 0xEAE6,  # television-simple
    0xEC15: 0xE404,  # screencast
    0xE7F5: 0xE44A,  # speaker-high
    0xE8EA: 0xE1E0,  # device-mobile
    0xE714: 0xE4DA,  # video-camera
    0xE7FC: 0xE26E,  # game-controller
    0xE80F: 0xE2C2,  # house
    0xE717: 0xE3B8,  # phone
    0xE945: 0xE2DE,  # lightning
    0xE8AB: 0xE0A0,  # arrows-left-right
    0xEC05: 0xE0F2,  # broadcast
    0xEA18: 0xE40A,  # shield
    0xE968: 0xEDDE,  # network
    0xE9CE: 0xE3E8,  # question
}

source = pathlib.Path(sys.argv[1])
if hashlib.sha256(source.read_bytes()).hexdigest() != SHA256:
    sys.exit("This is not the expected version of Phosphor.ttf.")
font = TTFont(source, recalcTimestamp=False)
options = subset.Options(layout_features=[], name_IDs=[0, 1, 2, 5, 13, 14], glyph_names=False)
subsetter = subset.Subsetter(options)
subsetter.populate(unicodes=ICONS.values())
subsetter.subset(font)
old = font.getBestCmap()
new = {windows: old[phosphor] for windows, phosphor in ICONS.items()}
for table in font["cmap"].tables:
    table.cmap = dict(new)
target = pathlib.Path(__file__).parent.parent / "assets/linux/icons.ttf"
font.save(target)
print(target.name, target.stat().st_size, "bytes")
