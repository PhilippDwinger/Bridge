"""Makes the nine built-in Grove design packages (docs/14 §4.3, stage 6) from the Grove project.

Grove is only read (Paddy's rule): its Laub presets (js/kern/thema-daten.js) are written down below, its pictures
(scenes, the Bridge sign, leaf and note) are recoloured per preset the way Grove's thema.js does it (ORIGINAL palette
-> preset palette), comments and metadata are dropped (the package check refuses them). The result goes into
apps/bridgecontroll/designs/grove-<preset>/ (design.json, tokens.css, images/). The shared files - style.css, the
icons and the fonts - live in designs/grove/ and are written by hand (fonts: see FONTS.md).

Call: python make_grove.py <Grove folder>   (from any folder; writes next to this file)
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DESIGNS = os.path.dirname(HERE)

# Grove's original palette ("Lichtung") and the names its pictures use (thema.js, ORIGINAL).
STANDARD = {
    "ground": "#1C1420", "ground-deep": "#160F19", "surface": "#241A27", "surface-hi": "#2A1F2C",
    "border": "#2E2231", "border-hi": "#3A2C3D", "amber": "#E3A15A", "amber-light": "#F2C08A", "flieder": "#C9A7D1",
    "text": "#EFE6D6", "text-soft": "#CDBFAE", "muted": "#A8957F", "gut": "#BFE3B4", "fehler": "#E8907E",
}
ORIGINAL = {
    "#E3A15A": "amber", "#F2C08A": "amber-light", "#1C1420": "ground", "#160F19": "ground-deep",
    "#241A27": "surface", "#2A1F2C": "surface-hi", "#2E2231": "border", "#3A2C3D": "border-hi",
    "#EFE6D6": "text", "#CDBFAE": "text-soft", "#A8957F": "muted", "#C9A7D1": "flieder",
    "#0F0A11": "wald-tief", "#2B2030": "wald", "#211824": "wald-mitte", "#BFE3B4": "gut", "#E8907E": "fehler",
}

FONTS = {
    "fraunces": "\"Fraunces\", Georgia, serif",
    "instrument": "\"Instrument Sans\", \"Segoe UI\", system-ui, sans-serif",
    "lora": "\"Lora\", Georgia, serif",
    "nunito": "\"Nunito Sans\", system-ui, sans-serif",
    "playfair": "\"Playfair Display\", Georgia, serif",
    "abril": "\"Abril Fatface\", Georgia, serif",
    "dmsans": "\"DM Sans\", system-ui, sans-serif",
    "worksans": "\"Work Sans\", system-ui, sans-serif",
    "cormorant": "\"Cormorant Garamond\", Georgia, serif",
    "inter": "\"Inter\", system-ui, sans-serif",
    "dmserif": "\"DM Serif Display\", Georgia, serif",
    "plexmono": "\"IBM Plex Mono\", ui-monospace, monospace",
}

# The nine Laub presets (thema-daten.js, PRESETS), named in English (everything visible in Bridge is English).
# motion: the background animation of the preset; scene: Grove's scene picture (None = none).
PRESETS = [
    dict(id="lichtung", name="Grove Clearing", text="The Grove original: night sky, amber and jazz.",
         colors={}, title="fraunces", body="instrument", corners=1, grain=6, glow=100,
         motion="fireflies", scene="lichtung"),
    dict(id="morgentau", name="Grove Morning Dew", text="Light and calm like a misty morning.",
         colors={"ground": "#F3EEE4", "ground-deep": "#E9E1D2", "surface": "#FFFCF6", "surface-hi": "#F8F2E7",
                 "border": "#E3D9C8", "border-hi": "#D2C4AE", "amber": "#B5612A", "amber-light": "#93491A",
                 "flieder": "#85598F", "text": "#2A221D", "text-soft": "#4D423A", "muted": "#786A5D",
                 "gut": "#3E7A47", "fehler": "#B3473A"},
         title="lora", body="nunito", corners=1, grain=3, glow=60, motion="fog", scene="morgen"),
    dict(id="herbstlaub", name="Grove Autumn Leaves", text="Rust, copper and falling leaves.",
         colors={"ground": "#1F1512", "ground-deep": "#170F0C", "surface": "#2A1C17", "surface-hi": "#33221B",
                 "border": "#3A2820", "border-hi": "#4A3328", "amber": "#E07B39", "amber-light": "#F4A66A",
                 "flieder": "#D9A0A0", "text": "#F2E6DA", "text-soft": "#D6C2B0", "muted": "#A88E78",
                 "gut": "#C7D9A0", "fehler": "#EC8F7C"},
         title="playfair", body="instrument", corners=1, grain=6, glow=100, motion="leaves", scene="herbst"),
    dict(id="jazzkeller", name="Grove Jazz Cellar", text="Brass, velvet and neon at midnight.",
         colors={"ground": "#12131F", "ground-deep": "#0C0D16", "surface": "#1A1C2B", "surface-hi": "#222538",
                 "border": "#262940", "border-hi": "#33375A", "amber": "#D4AF37", "amber-light": "#F0D27A",
                 "flieder": "#E07AA8", "text": "#EDE8F5", "text-soft": "#C4BED6", "muted": "#8F89A8",
                 "gut": "#9ED9B8", "fehler": "#F08A8A"},
         title="abril", body="dmsans", corners=1, grain=6, glow=100, motion="notes", scene="buehne"),
    dict(id="moos", name="Grove Moss", text="Deep green and soft, with spores in the air.",
         colors={"ground": "#121A15", "ground-deep": "#0D1410", "surface": "#19231C", "surface-hi": "#1F2B23",
                 "border": "#24322A", "border-hi": "#2F4136", "amber": "#9CC873", "amber-light": "#C2E3A0",
                 "flieder": "#B7A6D9", "text": "#E6EFE4", "text-soft": "#BFCFBF", "muted": "#8DA192",
                 "gut": "#A8E0B8", "fehler": "#E8907E"},
         title="lora", body="worksans", corners=1.4, grain=6, glow=100, motion="spores", scene="lichtung"),
    dict(id="mondfrost", name="Grove Moonfrost", text="Cool silver blue, quiet snowfall.",
         colors={"ground": "#111723", "ground-deep": "#0C111B", "surface": "#18202E", "surface-hi": "#1E2838",
                 "border": "#232E40", "border-hi": "#2E3B52", "amber": "#9EC3E6", "amber-light": "#CFE3F5",
                 "flieder": "#C7B5E8", "text": "#EAF0F7", "text-soft": "#C3CEDC", "muted": "#8C9AAD",
                 "gut": "#A9DCC4", "fehler": "#EE9A9A"},
         title="cormorant", body="inter", corners=1, grain=6, glow=100, motion="snow", scene="bergsee"),
    dict(id="abendrot", name="Grove Afterglow", text="Coral and plum, northern lights in the sky.",
         colors={"ground": "#1E1220", "ground-deep": "#170D18", "surface": "#28172A", "surface-hi": "#301C33",
                 "border": "#36203A", "border-hi": "#462A4B", "amber": "#F08A6C", "amber-light": "#FFB59A",
                 "flieder": "#C9A7D1", "text": "#F7E8E6", "text-soft": "#DCC2C4", "muted": "#AD8F96",
                 "gut": "#BFE3B4", "fehler": "#F2A0A0"},
         title="dmserif", body="instrument", corners=1, grain=6, glow=100, motion="aurora", scene="lichtung"),
    dict(id="tagebuch", name="Grove Diary", text="Paper, ink and typewriter.",
         colors={"ground": "#F7F3EA", "ground-deep": "#EEE8DB", "surface": "#FFFEFA", "surface-hi": "#F9F5EC",
                 "border": "#E6DECF", "border-hi": "#D4C9B6", "amber": "#2F6690", "amber-light": "#204C6E",
                 "flieder": "#9A4F74", "text": "#22262B", "text-soft": "#454B52", "muted": "#727A82",
                 "gut": "#3C7D5A", "fehler": "#B0433A"},
         title="plexmono", body="plexmono", corners=0.35, grain=4, glow=0, motion=None, scene=None),
    dict(id="ruhe", name="Grove Calm", text="Focus: muted colours, nothing distracts.",
         colors={"ground": "#18181A", "ground-deep": "#121214", "surface": "#1F1F22", "surface-hi": "#252528",
                 "border": "#2A2A2E", "border-hi": "#36363B", "amber": "#D9B98C", "amber-light": "#E9D3B2",
                 "flieder": "#B9B2CC", "text": "#ECEAE6", "text-soft": "#C9C6C0", "muted": "#95918A",
                 "gut": "#B8D6B0", "fehler": "#E39A8C"},
         title="inter", body="inter", corners=1, grain=0, glow=0, motion=None, scene="lichtung"),
]


def rgb(hex_):
    return [int(hex_[i:i + 2], 16) for i in (1, 3, 5)]


def hexa(values):
    return "#" + "".join(f"{max(0, min(255, round(v))):02X}" for v in values)


def mix(a, b, share_b):
    """Grove's mischen(a, b, anteilB)."""
    x, y = rgb(a), rgb(b)
    return hexa([v + (y[i] - v) * share_b for i, v in enumerate(x)])


def luminance(hex_):
    def channel(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(v) for v in rgb(hex_))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def palette(colors):
    """Grove's palette(): the preset colours plus the derived ones (thema.js)."""
    f = {**STANDARD, **colors}
    same = lambda *keys: all(f[k].upper() == STANDARD[k].upper() for k in keys)  # noqa: E731
    dark = luminance(f["ground"]) < 0.4
    p = dict(f)
    p["auf-akzent"] = "#1C1420" if same("amber", "ground") else sorted(
        [f["ground"], f["text"], "#FFFFFF", "#141414"], key=lambda c: -contrast(f["amber"], c))[0]
    p["glanz"] = "#FFE6C2" if same("amber-light") else mix(f["amber-light"], "#FFFFFF", 0.55 if dark else 0.75)
    if same("ground", "ground-deep", "surface-hi", "border-hi"):
        p.update({"wald-tief": "#0F0A11", "wald": "#2B2030", "wald-mitte": "#211824"})
    elif dark:
        p["wald-tief"] = mix(f["ground-deep"], "#000000", 0.3)
        p["wald"] = mix(f["surface-hi"], f["border-hi"], 0.15)
        p["wald-mitte"] = mix(f["ground"], f["surface"], 0.5)
    else:
        p["wald-tief"] = mix(f["ground"], f["text-soft"], 0.55)
        p["wald"] = mix(f["ground"], f["text-soft"], 0.22)
        p["wald-mitte"] = mix(f["ground"], f["text-soft"], 0.38)
    p["nebel"] = f["text-soft"] if dark else "#FFFFFF"
    p["dark"] = dark
    return p


def clean_svg(text):
    """Drops what the package check refuses and Bridge does not need: comments, metadata, the C2PA namespace."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<metadata>.*?</metadata>", "", text, flags=re.S)
    text = re.sub(r'\s+xmlns:c2pa="[^"]*"', "", text)
    text = re.sub(r"\n\s*\n", "\n", text).strip() + "\n"
    assert text.startswith("<svg"), text[:40]
    return text


def recolour(text, p):
    return re.sub(r"#[0-9a-fA-F]{6}\b", lambda m: p.get(ORIGINAL.get(m.group(0).upper(), ""), m.group(0)), text)


def tokens(preset, p):
    """Bridge's tokens (docs/14 §5.1) from Grove's palette."""
    dark = p["dark"]
    s, a = p["surface"], p["amber"]
    corners = preset["corners"]
    lines = {
        "--bg": p["ground"],
        "--surface": s,
        "--line": p["border-hi"],
        "--text": p["text"],
        "--text-2": p["text-soft"],
        "--muted": p["muted"],
        "--accent": a,
        "--accent-text": p["amber-light"] if dark else p["amber"],
        "--on-accent": p["auf-akzent"],
        "--amber": p["amber-light"],
        "--bridge-blue-50": mix(s, a, 0.10),
        "--bridge-blue-100": mix(s, a, 0.18),
        "--bridge-blue-200": mix(s, a, 0.32),
        "--bridge-blue-300": mix(s, a, 0.50),
        "--bridge-blue-400": mix(s, a, 0.75),
        "--bridge-blue-500": a,
        "--bridge-blue-600": p["amber-light"],
        "--bridge-blue-700": p["amber-light"],
        "--ok": p["gut"],
        "--ok-bg": mix(s, p["gut"], 0.16),
        "--warn": p["amber-light"] if dark else p["amber"],
        "--warn-bg": mix(s, a, 0.16),
        "--err": p["fehler"],
        "--err-bg": mix(s, p["fehler"], 0.16),
        "--neutral-bg": p["surface-hi"],
        "--track": p["border-hi"],
        "--field-bg": p["ground-deep"] if dark else p["surface-hi"],
        "--ink": p["ground-deep"] if dark else p["text"],
        "--control-track": p["border-hi"],
        "--control-border": p["muted"],
        "--seg-bg": p["ground-deep"] if dark else p["surface-hi"],
        "--placeholder": p["muted"],
        "--shimmer-a": s,
        "--shimmer-b": p["surface-hi"],
        "--danger-border": mix(s, p["fehler"], 0.45),
        "--warn-text": p["amber-light"] if dark else p["text"],
        "--info-text": p["text"],
        "--backdrop": "rgba(0, 0, 0, .62)" if dark else "rgba(42, 34, 29, .42)",
        "--font-display": FONTS[preset["title"]],
        "--font-body": FONTS[preset["body"]],
        "--font-mono": FONTS["plexmono"],
        "--r-s": f"{round(9 * corners)}px",
        "--r-m": f"{round(14 * corners)}px",
        "--r-l": f"{round(18 * corners)}px",
        "--shadow-logo": "none",
        # Grove's own names for style.css (only colours and numbers: a token file names no file).
        "--g-ground-deep": p["ground-deep"],
        "--g-surface-hi": p["surface-hi"],
        "--g-border": p["border"],
        "--g-amber": a,
        "--g-amber-light": p["amber-light"],
        "--g-flieder": p["flieder"],
        "--g-glanz": p["glanz"],
        "--g-gut": p["gut"],
        "--g-nebel": p["nebel"],
        "--g-text": p["text"],
        "--g-grain": f"{preset['grain'] / 100:.2f}",
        "--g-glow": f"{preset['glow'] / 100:.2f}",
        "--g-corners": f"{corners}",
        "--g-shadow": "rgba(0, 0, 0, .38)" if dark else "rgba(42, 34, 29, .16)",
    }
    body = "\n".join(f"  {key}: {value};" for key, value in lines.items())
    return (f"/* {preset['name']} - made by make_grove.py from Grove's Laub preset \"{preset['id']}\". */\n"
            f":root {{\n{body}\n}}\n")


EMPTY = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 48"></svg>\n'


def inner(svg):
    """The drawing of a 48 x 48 sign without its <svg> frame."""
    return re.sub(r"^<svg[^>]*>|</svg>\s*$", "", svg.strip()).strip()


def strip(sign, places):
    """A strip 1440 x 48 with the sign at (x, size, angle) - falling leaves or rising notes in one picture, so one
    pseudo-element of style.css carries several of them (CSS only, no script)."""
    body = inner(sign)
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 48">']
    for x, size, angle in places:
        scale = size / 48
        parts.append(f'<g transform="translate({x - size / 2:.1f} {24 - size / 2:.1f}) scale({scale:.3f}) '
                     f'rotate({angle} 24 24)">{body}</g>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


# Where the particles sit in their strip (Grove's animation 13 and 12: x in %, size, angle).
LEAVES = [(0.10, 22, -20), (0.28, 22, 35), (0.46, 18, 80), (0.63, 22, -50), (0.80, 26, 15), (0.92, 16, 120)]
NOTES = [(0.18, 28, -10), (0.34, 22, 8), (0.50, 28, -4), (0.66, 24, 12), (0.82, 28, -8)]


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as file:
        file.write(text)


def main():
    grove = sys.argv[1]
    pictures = os.path.join(grove, "src", "public", "bilder")
    read = lambda *parts: open(os.path.join(pictures, *parts), encoding="utf-8").read()  # noqa: E731
    scenes = {
        "lichtung": read("lichtung.svg"), "morgen": read("szenen", "morgen.svg"), "herbst": read("szenen", "herbst.svg"),
        "buehne": read("szenen", "buehne.svg"), "bergsee": read("szenen", "bergsee.svg"),
    }
    sign, leaf, note = read("zeichen", "bridge.svg"), read("zeichen", "blatt.svg"), read("zeichen", "note.svg")
    for preset in PRESETS:
        p = palette(preset["colors"])
        folder = os.path.join(DESIGNS, "grove-" + preset["id"])
        manifest = {
            "format": 1, "id": "grove-" + preset["id"], "name": preset["name"], "version": "1.0.0", "author": "Grove",
            "description": preset["text"], "interface": "1.0", "targets": ["controll"], "base": "standard",
            "color_scheme": "dark" if p["dark"] else "light", "family": "grove",
            "preview": {"bg": p["ground"], "surface": p["surface"], "text": p["text"], "accent": p["amber"]},
        }
        write(os.path.join(folder, "design.json"), json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        write(os.path.join(folder, "tokens.css"), tokens(preset, p))
        write(os.path.join(folder, "images", "sign.svg"), recolour(clean_svg(sign), p))
        # Every style has the same files (one style.css serves all nine): an empty picture where Grove has none.
        scene = recolour(clean_svg(scenes[preset["scene"]]), p) if preset["scene"] else EMPTY
        write(os.path.join(folder, "images", "scene.svg"), scene)
        particles = EMPTY
        if preset["motion"] == "leaves":
            particles = strip(recolour(clean_svg(leaf), p), [(x * 1440, s, a) for x, s, a in LEAVES])
        elif preset["motion"] == "notes":
            particles = strip(recolour(clean_svg(note), p), [(x * 1440, s, a) for x, s, a in NOTES])
        write(os.path.join(folder, "images", "particles.svg"), particles)
        print("made", manifest["id"], manifest["color_scheme"])


if __name__ == "__main__":
    main()
