import re, sys, pathlib
W = pathlib.Path(sys.argv[1]); OUT = pathlib.Path(sys.argv[2])
def paths(name):
    s = (W/f"{name}.svg").read_text()
    res = []
    for d, tx, ty in re.findall(r'<path d="([^"]+)" fill="#000000" transform="translate\(([\d.]+),([\d.]+)\)"', s):
        res.append((d.strip(), float(tx), float(ty)))
    return res
def P(name, fill, extra=""):
    return "".join(f'<path{extra} fill-rule="evenodd" fill="{fill}" transform="translate({tx:g} {ty:g})" d="{d}"/>' for d,tx,ty in paths(name))
def fade(name, gid, x1,y1,x2,y2, c0, cm, c1):
    out = []
    for i,(d,tx,ty) in enumerate(paths(name)):
        g = f"{gid}{i}"
        out.append(f'<linearGradient id="{g}" gradientUnits="userSpaceOnUse" x1="{x1-tx:g}" y1="{y1-ty:g}" x2="{x2-tx:g}" y2="{y2-ty:g}">'
                   f'<stop offset="0" stop-color="{c0}"/><stop offset=".55" stop-color="{cm}"/><stop offset="1" stop-color="{c1}"/></linearGradient>'
                   f'<path fill-rule="evenodd" fill="url(#{g})" transform="translate({tx:g} {ty:g})" d="{d}"/>')
    return "".join(out)
NAVY, WHITE, BLUE, ICE = "#04132D", "#F6F5F2", "#75BAF0", "#A9DDF9"
def symbol(white=WHITE, blue=BLUE, ice=ICE, gradients=True):
    s = P("sym-fg", white) + P("sym-blue", blue)
    if gradients:
        s += fade("fade-bottom","gb",575,840,700,840,white,ice,blue)
        s += fade("fade-center","gc",678,661,778,536,white,ice,blue)
    return s
def svg(body, vb, title):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}"><title>{title}</title>{body}</svg>\n'
SYM_VB = "263 192 728 718"    # symbole seul, marge ~20 px
FULL_VB = "0 0 1254 1254"
variants = {
 # logo complet
 "hashi-logo-dark.svg":  svg(f'<rect width="1254" height="1254" fill="{NAVY}"/>' + symbol() + P("text", WHITE), FULL_VB, "Hashi"),
 "hashi-logo-light.svg": svg(f'<rect width="1254" height="1254" fill="#FFFFFF"/>' + symbol(white=NAVY, ice="#3C7FC0", blue="#3A8FDB") + P("text", NAVY), FULL_VB, "Hashi"),
 "hashi-logo-transparent-dark-bg.svg":  svg(symbol() + P("text", WHITE), FULL_VB, "Hashi"),
 "hashi-logo-transparent-light-bg.svg": svg(symbol(white=NAVY, ice="#3C7FC0", blue="#3A8FDB") + P("text", NAVY), FULL_VB, "Hashi"),
 # symbole seul
 "hashi-symbol-dark-bg.svg":  svg(symbol(), SYM_VB, "Hashi"),
 "hashi-symbol-light-bg.svg": svg(symbol(white=NAVY, ice="#3C7FC0", blue="#3A8FDB"), SYM_VB, "Hashi"),
 "hashi-symbol-mono.svg":       svg(P("sym-mono","currentColor"), SYM_VB, "Hashi"),
 "hashi-symbolic.svg":          svg(P("sym-mono","#2E3436"), SYM_VB, "Hashi"),
 # icône d'application : symbole sur carré arrondi bleu nuit
 "hashi-app-icon-small.svg": svg(f'<rect x="223" y="152" width="808" height="798" rx="140" fill="{NAVY}"/>'
                           f'<g transform="translate(627 551) scale(.97) translate(-627 -551)">{symbol()}</g>', "223 152 808 798", "Hashi"),
 "hashi-app-icon.svg": svg(f'<rect x="223" y="152" width="808" height="798" rx="180" fill="{NAVY}"/>'
                           f'<g transform="translate(627 551) scale(.82) translate(-627 -551)">{symbol()}</g>', "223 152 808 798", "Hashi"),
}
OUT.mkdir(parents=True, exist_ok=True)
for n,b in variants.items(): (OUT/n).write_text(b)
print("\n".join(f"{n} {len(b)}" for n,b in variants.items()))
