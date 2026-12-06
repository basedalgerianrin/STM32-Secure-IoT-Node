# Turns the diagram's shapes/edges/texts into a draw.io (.drawio) file
from html import escape as h
from xml.sax.saxutils import quoteattr as q

def build(W, H, rects, shapes, edges, texts):
    cells, n = [], [1]
    def nid():
        n[0] += 1
        return f'c{n[0]}'

    # containers + legend swatches (drawn first = at the back)
    for x, y, w, hh, f, s, r in rects:
        st = f'rounded=1;absoluteArcSize=1;arcSize={2 * r};whiteSpace=wrap;html=1;fillColor={f};strokeColor={s};strokeWidth=2;'
        cells.append(f'<mxCell id="{nid()}" value="" style="{st}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{hh}" as="geometry"/></mxCell>')

    # boxes, remember ids so edges can connect to them
    ids = []
    for b in shapes:
        rows = [h(t) for t in b['rows']]
        val = (f'<b>{rows[0]}</b>' + ''.join(f'<br>{t}' for t in rows[1:])) if rows else ''
        st = (f"rounded=1;absoluteArcSize=1;arcSize={2 * b['r']};whiteSpace=wrap;html=1;fillColor={b['f']};strokeColor={b['s']};"
              f"strokeWidth=2;fontSize={b['size']};fontColor={b['tc']};")
        i = nid(); ids.append(i)
        cells.append(f'<mxCell id="{i}" value={q(val)} style="{st}" vertex="1" parent="1"><mxGeometry x="{b["x"]}" y="{b["y"]}" width="{b["w"]}" height="{b["h"]}" as="geometry"/></mxCell>')

    def owner(px, py, skip=None):
        # smallest box whose border the point sits on
        best = None
        for i, b in zip(ids, shapes):
            if i == skip: continue
            inside = b['x'] - 1 <= px <= b['x'] + b['w'] + 1 and b['y'] - 1 <= py <= b['y'] + b['h'] + 1
            on_edge = min(abs(px - b['x']), abs(px - b['x'] - b['w']), abs(py - b['y']), abs(py - b['y'] - b['h'])) <= 1
            if inside and on_edge and (best is None or b['w'] * b['h'] < best[1]['w'] * best[1]['h']):
                best = (i, b)
        return best

    def text_cell(x, y, t, size, bold, color, anchor, bg=False):
        w = len(t) * size * 0.62 + 8
        cx = {'start': x, 'middle': x - w / 2, 'end': x - w}[anchor]
        al = {'start': 'left', 'middle': 'center', 'end': 'right'}[anchor]
        st = (f'text;html=1;align={al};verticalAlign=middle;spacing=0;fontSize={size};fontColor={color};'
              + ('fontStyle=1;' if bold else '') + ('labelBackgroundColor=#ffffff;' if bg else ''))
        cells.append(f'<mxCell id="{nid()}" value={q(h(t))} style="{st}" vertex="1" parent="1"><mxGeometry x="{cx:.0f}" y="{y - size:.0f}" width="{w:.0f}" height="{size * 1.4:.0f}" as="geometry"/></mxCell>')

    for t in texts:
        if t['t']:
            text_cell(t['x'], t['y'], t['t'], t['size'], t['bold'], t['color'], t['anchor'])

    # arrows (on top), connected to boxes at the same spots so they follow when boxes move
    for e in edges:
        (sx, sy), (tx, ty) = e['pts'][0], e['pts'][-1]
        src = owner(sx, sy); tgt = owner(tx, ty, src[0] if src else None)
        st = (f"edgeStyle=none;html=1;rounded=0;endArrow=block;endFill=1;endSize=8;strokeColor={e['color']};strokeWidth=2.5;"
              "jumpStyle=gap;jumpSize=8;" + ('dashed=1;dashPattern=7 5;' if e['dash'] else ''))
        attrs = ''
        if src:
            b = src[1]; st += f"exitX={(sx - b['x']) / b['w']:.4f};exitY={(sy - b['y']) / b['h']:.4f};exitDx=0;exitDy=0;exitPerimeter=0;"
            attrs += f' source="{src[0]}"'
        if tgt:
            b = tgt[1]; st += f"entryX={(tx - b['x']) / b['w']:.4f};entryY={(ty - b['y']) / b['h']:.4f};entryDx=0;entryDy=0;entryPerimeter=0;"
            attrs += f' target="{tgt[0]}"'
        mids = ''.join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in e['pts'][1:-1])
        cells.append(f'<mxCell id="{nid()}" value="" style="{st}" edge="1" parent="1"{attrs}><mxGeometry relative="1" as="geometry">'
                     f'<mxPoint x="{sx}" y="{sy}" as="sourcePoint"/><mxPoint x="{tx}" y="{ty}" as="targetPoint"/>'
                     + (f'<Array as="points">{mids}</Array>' if mids else '') + '</mxGeometry></mxCell>')
    for e in edges:
        if e['label']:
            text_cell(e['at'][0], e['at'][1], e['label'], 12, True, e['color'], e['anchor'], bg=True)

    return ('<mxfile host="app.diagrams.net"><diagram id="arch" name="Architecture">'
            f'<mxGraphModel dx="{W}" dy="{H}" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{W}" pageHeight="{H}" math="0" shadow="0">'
            '<root><mxCell id="0"/><mxCell id="1" parent="0"/>' + ''.join(cells) + '</root></mxGraphModel></diagram></mxfile>\n')
