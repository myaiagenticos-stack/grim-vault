#!/usr/bin/env python3
"""Design preview render of GRIM VAULT (lock screen + home), Obsidian Emerald theme."""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 540, 1170
OUT = os.path.expanduser("~/workspace/your_files/grim-vault-preview.png")
FB = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FR = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

def font(p, s): return ImageFont.truetype(p, s)
def lerp(a, b, t): return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))
def hexc(h): return tuple(int(h[i:i+2], 16) for i in (1, 3, 5))

EM, BL = hexc("#00E5A0"), hexc("#00B4FF")
CARD, STROKE, TXT, SUB = hexc("#0D1A14"), hexc("#1E4D3A"), hexc("#F2FFF9"), hexc("#8FB8A8")

def phone():
    img = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(img)
    top, bot = hexc("#04120C"), hexc("#05070A")
    for y in range(H):
        d.line([(0, y), (W, y)], fill=lerp(top, bot, y / H))
    return img, d

def center(d, y, text, f, fill):
    w = d.textlength(text, font=f)
    d.text(((W - w) / 2, y), text, font=f, fill=fill)

def shield(d, cx, cy, s):
    pts = [(cx, cy - s), (cx + s * 0.85, cy - s * 0.7), (cx + s * 0.85, cy + s * 0.15),
           (cx, cy + s), (cx - s * 0.85, cy + s * 0.15), (cx - s * 0.85, cy - s * 0.7)]
    d.polygon(pts, fill=hexc("#0B1116"), outline=EM, width=5)
    r = s * 0.42
    d.ellipse([cx - r, cy - r - s * 0.12, cx + r, cy + r - s * 0.12], outline=EM, width=4)
    d.ellipse([cx - 9, cy - s * 0.32, cx + 9, cy - s * 0.32 + 18], fill=EM)
    d.polygon([(cx - 6, cy - s * 0.18), (cx + 6, cy - s * 0.18),
               (cx + 10, cy + s * 0.28), (cx - 10, cy + s * 0.28)], fill=EM)

# ---- lock screen ----
img1, d = phone()
shield(d, W // 2, 215, 78)
center(d, 330, "GRIM VAULT", font(FB, 46), TXT)
center(d, 395, "Enter PIN to unlock", font(FR, 24), SUB)
for i in range(8):
    cx = W // 2 + (i - 3.5) * 44
    if i < 5:
        d.ellipse([cx - 11, 465, cx + 11, 487], fill=EM)
    else:
        d.ellipse([cx - 11, 465, cx + 11, 487], outline=SUB, width=3)
keys = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["", "0", "<"]]
for r, row in enumerate(keys):
    for c, k in enumerate(row):
        cx, cy = W // 2 + (c - 1) * 140, 600 + r * 128
        d.ellipse([cx - 52, cy - 52, cx + 52, cy + 52], fill=CARD, outline=STROKE, width=2)
        if k:
            w = d.textlength(k, font=font(FB, 40))
            d.text((cx - w / 2, cy - 26), k, font=font(FB, 40), fill=TXT)
# fingerprint button gradient
btn = Image.new("RGB", (W - 88, 72))
bd = ImageDraw.Draw(btn)
for x in range(W - 88):
    bd.line([(x, 0), (x, 72)], fill=lerp(EM, BL, x / (W - 88)))
mask = Image.new("L", (W - 88, 72), 0)
ImageDraw.Draw(mask).rounded_rectangle([0, 0, W - 88, 72], 36, fill=255)
img1.paste(btn, (44, 1032), mask)
d = ImageDraw.Draw(img1)
center(d, 1050, "Unlock with Fingerprint", font(FB, 26), hexc("#04120C"))

# ---- home screen ----
img2, d = phone()
d.text((36, 56), "GRIM VAULT", font=font(FB, 36), fill=TXT)
d.rounded_rectangle([W - 150, 48, W - 36, 104], 28, fill=CARD, outline=STROKE, width=2)
d.text((W - 128, 62), "Lock", font=font(FB, 24), fill=TXT)
d.text((36, 116), "Obsidian Emerald · AES-256-GCM sealed", font=font(FR, 21), fill=SUB)
d.text((36, 148), "24 items · 1.8 GB", font=font(FR, 21), fill=SUB)
d.rounded_rectangle([36, 196, W - 36, 262], 33, fill=CARD, outline=STROKE, width=2)
d.text((64, 214), "Search vault...", font=font(FR, 24), fill=SUB)
cats = ["All", "Photos", "Videos", "Audio"]
x = 36
for i, c in enumerate(cats):
    w = int(d.textlength(c, font=font(FB, 23))) + 44
    if i == 0:
        d.rounded_rectangle([x, 288, x + w, 348], 30, fill=EM)
        d.text((x + 22, 303), c, font=font(FB, 23), fill=hexc("#04120C"))
    else:
        d.rounded_rectangle([x, 288, x + w, 348], 30, fill=CARD, outline=STROKE, width=2)
        d.text((x + 22, 303), c, font=font(FB, 23), fill=TXT)
    x += w + 14
items = [("IMG_2041.jpg", "Photos · 4.2 MB", EM), ("private_clip.mp4", "Videos · 182 MB", BL),
         ("voice_note.m4a", "Audio · 2.1 MB", hexc("#A855F7")),
         ("documents.pdf", "Files · 8.7 MB", hexc("#F5C542")),
         ("IMG_2042.jpg", "Photos · 3.9 MB", hexc("#FF3355")),
         ("screen_rec.mp4", "Videos · 96 MB", EM)]
for i, (name, meta, col) in enumerate(items):
    cx = 36 + (i % 2) * (W // 2 - 24)
    cy = 380 + (i // 2) * 232
    cw = W // 2 - 60
    d.rounded_rectangle([cx, cy, cx + cw, cy + 208], 28, fill=CARD, outline=STROKE, width=2)
    d.rounded_rectangle([cx + 16, cy + 16, cx + cw - 16, cy + 118], 18,
                        fill=lerp(col, (0, 0, 0), 0.72), outline=col, width=2)
    shield(d, cx + cw // 2, cy + 67, 30)
    d.text((cx + 16, cy + 132), name, font=font(FB, 20), fill=TXT)
    d.text((cx + 16, cy + 162), meta, font=font(FR, 18), fill=SUB)
btn2 = Image.new("RGB", (210, 72)); bd = ImageDraw.Draw(btn2)
for x in range(210):
    bd.line([(x, 0), (x, 72)], fill=lerp(EM, BL, x / 210))
mask = Image.new("L", (210, 72), 0)
ImageDraw.Draw(mask).rounded_rectangle([0, 0, 210, 72], 36, fill=255)
img2.paste(btn2, (36, 1062), mask)
d = ImageDraw.Draw(img2)
d.text((86, 1080), "+ Import", font=font(FB, 26), fill=hexc("#04120C"))
d.rounded_rectangle([262, 1062, 392, 1134], 36, fill=CARD, outline=STROKE, width=2)
d.text((282, 1082), "Themes", font=font(FB, 23), fill=TXT)
d.rounded_rectangle([406, 1062, W - 36, 1134], 36, fill=CARD, outline=STROKE, width=2)
d.text((420, 1082), "Settings", font=font(FB, 21), fill=TXT)

canvas = Image.new("RGB", (W * 2 + 60, H + 40), hexc("#02040A"))
canvas.paste(img1, (20, 20)); canvas.paste(img2, (W + 40, 20))
canvas.save(OUT)
print("saved", OUT, canvas.size)
