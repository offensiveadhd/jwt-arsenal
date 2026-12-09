#!/usr/bin/env python3
"""Render the lets attack-map board (docs/graph/jwt-attack-map.lets.json) to a standalone
SVG for the README. Deterministic, no dependencies. Re-run after editing the board.

    python tools/render_graph_svg.py
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "docs", "graph", "jwt-attack-map.lets.json")
OUT = os.path.join(ROOT, "docs", "graph", "attack-map.svg")

BG = "#140d1f"
# kind -> (fill, stroke, text)
KIND = {
    "idea": ("#2a2036", "#b48ead", "#f3ecfb"),
    "step": ("#15303a", "#6bf0ff", "#eafcff"),
    "data": ("#0f2f2b", "#4fd1c5", "#dffaf6"),
    "decision": ("#38152a", "#ff5c8a", "#ffe6ef"),
    "note": ("#24220f", "#d9c27a", "#f7f0d6"),
}
# explicit node colour -> (fill, stroke, text)
COLOR = {
    "#ff5c8a": ("#38152a", "#ff5c8a", "#ffe6ef"),
    "#ffd166": ("#33280e", "#ffd166", "#fff3d4"),
    "#6bf0ff": ("#15303a", "#6bf0ff", "#eafcff"),
    "#c792ea": ("#2a2140", "#c792ea", "#f2e9ff"),
    "#7cffb2": ("#123222", "#7cffb2", "#dcffe9"),
}
EDGE = "#5c4a70"
EDGE_BOLD = "#9a86c4"
SUB = "#b9b0c8"
PAD = 70


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def style(n):
    if n.get("color") in COLOR:
        return COLOR[n["color"]]
    return KIND.get(n.get("kind", "step"), KIND["step"])


def wrap(text, width_px, px_per_char, max_lines):
    limit = max(6, int(width_px / px_per_char))
    words = re.sub(r"\s+", " ", text).strip().split(" ")
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 <= limit:
            cur = (cur + " " + w).strip()
        else:
            if cur:
                lines.append(cur)
            cur = w
            if len(lines) == max_lines:
                break
    if cur and len(lines) < max_lines:
        lines.append(cur)
    if len(lines) == max_lines and (len(words) > sum(len(l.split()) for l in lines)):
        lines[-1] = lines[-1][: limit - 1].rstrip() + "…"
    return lines


def anchors(s, t):
    sx, sy, sw, sh = s["x"], s["y"], s["w"], s["h"]
    tx, ty, tw, th = t["x"], t["y"], t["w"], t["h"]
    scx, scy, tcx, tcy = sx + sw / 2, sy + sh / 2, tx + tw / 2, ty + th / 2
    dx, dy = tcx - scx, tcy - scy
    if abs(dx) >= abs(dy):  # horizontal
        if dx >= 0:
            return (sx + sw, scy), (tx, tcy), "h"
        return (sx, scy), (tx + tw, tcy), "h"
    if dy >= 0:  # vertical down
        return (scx, sy + sh), (tcx, ty), "v"
    return (scx, sy), (tcx, ty + th), "v"


def main():
    g = json.load(open(SRC, encoding="utf-8"))["data"]["graph"]
    nodes = {n["id"]: n for n in g["nodes"]}
    xs = [n["x"] for n in nodes.values()]
    ys = [n["y"] for n in nodes.values()]
    minx, miny = min(xs) - PAD, min(ys) - PAD - 90
    maxx = max(n["x"] + n["w"] for n in nodes.values()) + PAD
    maxy = max(n["y"] + n["h"] for n in nodes.values()) + PAD + 70
    W, H = maxx - minx, maxy - miny

    def X(v):
        return round(v - minx, 1)

    def Y(v):
        return round(v - miny, 1)

    out = []
    out.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {round(W)} {round(H)}" '
        f'font-family="ui-sans-serif,Segoe UI,Helvetica,Arial,sans-serif">')
    out.append(f'<rect x="0" y="0" width="{round(W)}" height="{round(H)}" fill="{BG}"/>')
    # subtle dot grid
    out.append('<defs><pattern id="dots" width="26" height="26" patternUnits="userSpaceOnUse">'
               '<circle cx="1.2" cy="1.2" r="1.2" fill="#ffffff" opacity="0.04"/></pattern>'
               '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
               'markerHeight="7" orient="auto">'
               f'<path d="M0,0 L10,5 L0,10 z" fill="{EDGE}"/></marker>'
               '<marker id="arrowb" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
               'markerHeight="7" orient="auto">'
               f'<path d="M0,0 L10,5 L0,10 z" fill="{EDGE_BOLD}"/></marker></defs>')
    out.append(f'<rect x="0" y="0" width="{round(W)}" height="{round(H)}" fill="url(#dots)"/>')

    # title
    out.append(f'<text x="{X(0)}" y="{Y(miny)+46}" fill="#f3ecfb" font-size="34" '
               f'font-weight="700">JWT Arsenal</text>')
    out.append(f'<text x="{X(0)}" y="{Y(miny)+72}" fill="{SUB}" font-size="15">'
               f'one captured token → recon → forge → test → re-forge → claims → report</text>')

    # edges first (under nodes)
    for e in g["edges"]:
        s, t = nodes.get(e["from"]), nodes.get(e["to"])
        if not s or not t:
            continue
        (ax, ay), (bx, by), mode = anchors(s, t)
        bold = e.get("kind") == "bold"
        dash = ' stroke-dasharray="6 5"' if e.get("kind") in ("dashed", "dotted") else ""
        col = EDGE_BOLD if bold else EDGE
        wdt = 2.4 if bold else 1.5
        mk = "arrowb" if bold else "arrow"
        if mode == "v":
            off = max(26, abs(by - ay) * 0.4)
            d = f'M {X(ax)},{Y(ay)} C {X(ax)},{Y(ay)+off} {X(bx)},{Y(by)-off} {X(bx)},{Y(by)}'
        else:
            off = max(30, abs(bx - ax) * 0.4)
            d = f'M {X(ax)},{Y(ay)} C {X(ax)+off},{Y(ay)} {X(bx)-off},{Y(by)} {X(bx)},{Y(by)}'
        out.append(f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{wdt}"{dash} '
                   f'opacity="{0.95 if bold else 0.6}" marker-end="url(#{mk})"/>')
        if e.get("label"):
            mx, my = (X(ax) + X(bx)) / 2, (Y(ay) + Y(by)) / 2
            lw = len(e["label"]) * 6.5 + 10
            out.append(f'<rect x="{round(mx-lw/2,1)}" y="{round(my-9,1)}" width="{round(lw,1)}" '
                       f'height="18" rx="5" fill="{BG}" stroke="{col}" opacity="0.95"/>')
            out.append(f'<text x="{round(mx,1)}" y="{round(my+4,1)}" fill="{col}" font-size="10.5" '
                       f'text-anchor="middle">{esc(e["label"])}</text>')

    # nodes
    for n in g["nodes"]:
        fill, stroke, txt = style(n)
        x, y, w, h = X(n["x"]), Y(n["y"]), n["w"], n["h"]
        dash = ' stroke-dasharray="7 5"' if n.get("kind") == "note" else ""
        out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="11" fill="{fill}" '
                   f'stroke="{stroke}" stroke-width="2"{dash}/>')
        out.append(f'<rect x="{x}" y="{y}" width="5" height="{h}" rx="2.5" fill="{stroke}"/>')
        label = n["label"]
        lsize = 15 if len(label) <= 20 else (13 if len(label) <= 26 else 11.5)
        out.append(f'<text x="{x+16}" y="{y+24}" fill="{txt}" font-size="{lsize}" '
                   f'font-weight="700">{esc(label)}</text>')
        sub = n.get("text", "")
        if sub:
            maxl = 3 if h >= 70 else 2
            for i, line in enumerate(wrap(sub, w - 22, 5.4, maxl)):
                out.append(f'<text x="{x+16}" y="{y+42+i*13}" fill="{SUB}" '
                           f'font-size="10">{esc(line)}</text>')

    # legend
    lx, ly = X(nodes["jwt"]["x"]), Y(max(n["y"] + n["h"] for n in nodes.values())) + 40
    items = [("#ff5c8a", "auth bypass"), ("#ffd166", "weak secret"),
             ("#c792ea", "parser trick"), ("#6bf0ff", "logic / JWE"),
             ("#7cffb2", "re-forge + claims")]
    out.append(f'<text x="{lx}" y="{ly}" fill="{SUB}" font-size="12" font-weight="600">legend</text>')
    cx = lx + 62
    for col, name in items:
        out.append(f'<rect x="{cx}" y="{ly-11}" width="14" height="14" rx="3" fill="{col}" opacity="0.9"/>')
        out.append(f'<text x="{cx+20}" y="{ly}" fill="{SUB}" font-size="12">{name}</text>')
        cx += 36 + len(name) * 7
    out.append('</svg>')

    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"wrote {OUT}  ({W:.0f}x{H:.0f}, {len(g['nodes'])} nodes, {len(g['edges'])} edges)")


if __name__ == "__main__":
    main()
