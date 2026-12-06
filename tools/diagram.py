# Hand-laid architecture diagram: writes an SVG
import sys
C = {'irq': ('#fde2e1', '#c0392b'), 'per': ('#dbe9fb', '#2465b3'), 'sw': ('#ececec', '#555555'),
     'feed': ('#ddf4e1', '#2e8b47'), 'dash': ('#fff4d6', '#b8860b'), 'att': ('#2b2b2b', '#000000')}
G, P, R, K, A = '#2e8b47', '#7b3fb5', '#c0392b', '#555555', '#111111'
boxes, lines = [], []
shapes, edges, texts, rects = [], [], [], []   # same layout, kept for the draw.io export

def box(x, y, w, h, kind, rows, r=6, size=14):
    f, s = C[kind]; tc = '#fff' if kind == 'att' else '#111'
    shapes.append(dict(x=x, y=y, w=w, h=h, f=f, s=s, tc=tc, rows=rows, r=r, size=size))
    boxes.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{f}" stroke="{s}" stroke-width="2"/>')
    y0 = y + h / 2 - (len(rows) - 1) * 9
    for i, t in enumerate(rows):
        b = 'bold' if i == 0 else 'normal'
        boxes.append(f'<text x="{x + w / 2}" y="{y0 + i * 18 + 5}" text-anchor="middle" font-size="{size}" font-weight="{b}" fill="{tc}">{t}</text>')

def line(pts, color, dash=False, label=None, at=None, anchor='middle'):
    edges.append(dict(pts=pts, color=color, dash=dash, label=label, at=at, anchor=anchor))
    d = ' '.join(f'{x},{y}' for x, y in pts)
    da = ' stroke-dasharray="7,5"' if dash else ''
    m = {G: 'g', P: 'p', R: 'r', K: 'k', A: 'a'}[color]
    lines.append(f'<polyline points="{d}" fill="none" stroke="#fff" stroke-width="8"/>')   # white halo = line "hop"
    lines.append(f'<polyline points="{d}" fill="none" stroke="{color}" stroke-width="2.5"{da} marker-end="url(#{m})"/>')
    if label:
        lines.append(f'<text x="{at[0]}" y="{at[1]}" text-anchor="{anchor}" font-size="12" font-weight="bold" fill="{color}" stroke="#fff" stroke-width="4" paint-order="stroke">{label}</text>')

def text(x, y, t, size=14, bold=False, color='#111', anchor='start'):
    texts.append(dict(x=x, y=y, t=t, size=size, bold=bold, color=color, anchor=anchor))
    boxes.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{"bold" if bold else "normal"}" fill="{color}">{t}</text>')

W, H = 1500, 960
LX, LW = 40, 200      # left column: hardware
SX, SW = 300, 220     # software column
FX, FW = 820, 240     # feeds
DX, DW = 1140, 320    # dashboard widgets

# containers
rects.append((20, 60, 740, 800, '#fafafa', '#888888', 10)); boxes.append('<rect x="20" y="60" width="740" height="800" rx="10" fill="#fafafa" stroke="#888" stroke-width="2"/>')
text(40, 88, 'B-L475E-IOT01A1 board (STM32L475VG)', 17, True)
rects.append((800, 60, 280, 800, '#f3fbf4', '#2e8b47', 10)); boxes.append('<rect x="800" y="60" width="280" height="800" rx="10" fill="#f3fbf4" stroke="#2e8b47" stroke-width="2"/>')
text(940, 88, 'Adafruit IO MQTT broker', 17, True, anchor='middle')
text(940, 106, 'io.adafruit.com, port 1883', 13, color='#444', anchor='middle')
rects.append((1120, 60, 360, 800, '#fffbef', '#b8860b', 10)); boxes.append('<rect x="1120" y="60" width="360" height="800" rx="10" fill="#fffbef" stroke="#b8860b" stroke-width="2"/>')
text(1300, 88, 'Adafruit IO dashboard', 17, True, anchor='middle')

# WiFi strip: all MQTT traffic passes through it
box(600, 120, 130, 720, 'per', [])
for i, t in enumerate(['ISM43362', 'WiFi module', 'SPI3']):
    text(665, 624 + i * 19, t, 14, i == 0, anchor='middle')
for i, t in enumerate(['all MQTT', 'messages go', 'through WiFi']):
    text(665, 795 + i * 17, t, 12, False, '#333', anchor='middle')
box(610, 130, 110, 44, 'irq', ['EXTI1', 'data ready'], size=13)

# ---- Row 1: sign + publish telemetry
box(LX, 120, LW, 40, 'irq', ['RTC wake-up interrupt, 1 s'], size=13)
box(LX, 168, LW, 40, 'irq', ['Blue button EXTI13 interrupt'], size=13)
box(LX, 216, LW, 40, 'per', ['HTS221 temperature, I2C2'], size=13)
box(LX, 264, LW, 40, 'per', ['RNG, random session id'], size=13)
box(SX, 120, SW, 184, 'sw', ['Sign temperature', 'every 10 s or button', 'HMAC-SHA256', '+ counter + session id'])
line([(240, 140), (300, 140)], R, True, 'flag', (270, 133))
line([(240, 188), (300, 188)], R, True, 'flag', (270, 181))
line([(240, 236), (300, 236)], K)
line([(240, 284), (300, 284)], K)

# ---- Row 2: verify
box(LX, 350, LW, 40, 'per', ['USART1, PuTTY log'], size=13)
box(LX, 398, LW, 66, 'per', ['GPIO LED2', 'flash / alarm / lockdown'], size=13)
box(SX, 340, SW, 120, 'sw', ['Verify message', 'signature, session id,', 'counter (no replays)'])
line([(300, 370), (240, 370)], K)
line([(300, 410), (240, 410)], K, False, 'attack', (270, 403))

# ---- Row 3: tamper
box(LX, 510, LW, 40, 'irq', ['TIM6 interrupt, 100 ms'], size=13)
box(LX, 560, LW, 40, 'per', ['LSM6DSL accel., I2C2'], size=13)
box(SX, 500, SW, 110, 'sw', ['Tamper alarm', 'axis moved over 300 mg,', '2 readings in a row'])
line([(240, 530), (300, 530)], R, True, 'flag', (270, 523))
line([(240, 580), (300, 580)], K)
line([(330, 500), (330, 482), (262, 482), (262, 432), (240, 432)], K, False, 'alarm', (296, 476))

# ---- Row 4: check commands
box(LX, 700, LW, 50, 'per', ['TIM2_CH1 PWM', 'LED1 brightness'], size=13)
box(SX, 660, SW, 130, 'sw', ['Check command', 'allowlist, range 0-100,', 'rate limit, lockdown'])
line([(300, 725), (240, 725)], K)
line([(340, 660), (340, 640), (252, 640), (252, 454), (240, 454)], K, False, 'lockdown', (296, 634))

# ---- Feeds
feeds = [('secure-telemetry', 'publish + subscribe', 200, 52), ('verified-temp', 'publish', 330, 46),
         ('security-events', 'publish', 445, 70), ('tamper-state', 'publish', 560, 46),
         ('device-control', 'subscribe', 690, 46), ('led-brightness', 'subscribe', 770, 46)]
for name, tag, cy, h in feeds:
    box(FX, cy - h / 2, FW, h, 'feed', [name, tag], r=20, size=13)

# board -> feeds (publish green, subscribe purple)
line([(520, 192), (820, 192)], G, False, 'PUBLISH', (780, 185), 'end')
line([(820, 212), (560, 212), (560, 360), (520, 360)], P, False, 'SUBSCRIBE', (780, 228), 'end')
line([(520, 395), (575, 395), (575, 330), (820, 330)], G, False, 'PUBLISH', (780, 323), 'end')
line([(520, 428), (820, 428)], G, False, 'PUBLISH attack', (780, 421), 'end')
line([(520, 545), (580, 545), (580, 448), (820, 448)], G, False, 'PUBLISH alarm', (780, 441), 'end')
line([(520, 570), (820, 570)], G, False, 'PUBLISH 1 / 0', (780, 563), 'end')
line([(520, 675), (590, 675), (590, 468), (820, 468)], G, False, 'PUBLISH accepted / rejected', (780, 485), 'end')
line([(820, 690), (520, 690)], P, False, 'SUBSCRIBE', (780, 683), 'end')
line([(820, 770), (560, 770), (560, 760), (520, 760)], P, False, 'SUBSCRIBE', (780, 763), 'end')

# ---- Dashboard widgets
wid = [('Text: signed messages', 200, 'in'), ('Gauge + line chart: temperature', 330, 'in'),
       ('Stream: security log', 445, 'in'), ('Indicator: tamper alarm', 560, 'in'),
       ('Buttons: ARM / DISARM / LOCKDOWN', 690, 'out'), ('Slider: LED1 brightness 0-100', 770, 'out')]
for t, cy, d in wid:
    box(DX, cy - 22, DW, 44, 'dash', [t], size=13)
    if d == 'in':
        line([(1060, cy), (1140, cy)], K)
    else:
        line([(1140, cy), (1060, cy)], K)

# ---- Attacker
box(820, 890, 640, 50, 'att', ['Attacker laptop: attack_demo.py', 'replay + forged telemetry, "rm -rf /" command, brightness 150 (all rejected)'], size=13)
line([(940, 890), (940, 862)], A, True)

# ---- Title + legend
text(20, 36, 'Secure IoT Node - Architecture', 24, True)
text(400, 36, 'Sami Hammar, Embedded Systems mini-project, Dec 2026', 15, color='#444')
lx = 40
for kind, t in [('irq', 'interrupt'), ('per', 'peripheral'), ('sw', 'my code'), ('feed', 'MQTT feed'), ('dash', 'dashboard widget')]:
    f, s = C[kind]
    rects.append((lx, 888, 22, 16, f, s, 3))
    boxes.append(f'<rect x="{lx}" y="888" width="22" height="16" rx="3" fill="{f}" stroke="{s}" stroke-width="2"/>')
    text(lx + 30, 901, t, 13); lx += 140
text(40, 935, 'Dashed red = interrupt only sets a flag, the main loop does the work.  Green = publish, purple = subscribe.', 13, color='#333')

marks = ''.join(f'<marker id="{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
                for k, c in [('g', G), ('p', P), ('r', R), ('k', K), ('a', A)])
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Segoe UI, Arial, sans-serif">'
       f'<defs>{marks}</defs><rect width="{W}" height="{H}" fill="#fff"/>'
       + ''.join(boxes[:0]) + ''.join(b for b in boxes if 'rect' in b and 'x="20"' in b) + '</svg>')
# draw order: containers, boxes, then lines on top, then box text again so labels stay readable
cont = [b for b in boxes[:9]]
rest = boxes[9:]
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Segoe UI, Arial, sans-serif">'
       f'<defs>{marks}</defs><rect width="{W}" height="{H}" fill="#fff"/>' + ''.join(cont) + ''.join(rest) + ''.join(lines) + '</svg>')
open(sys.argv[1], 'w').write(svg)
if len(sys.argv) > 2:
    import drawio_export
    open(sys.argv[2], 'w').write(drawio_export.build(W, H, rects, shapes, edges, texts))
