#!/usr/bin/env python3
"""Generate the 8 explanatory SVG diagrams for Azure-Integrations-Guide.md.

Usage (from the repo root):
    python3 docs/images/diagram-sources/make_diagrams.py [OUT_DIR]

Writes two sets of SVGs:
  OUT_DIR/          square-canvas versions for rendering with macOS QuickLook (qlmanage pads to a square)
  OUT_DIR-natural/  natural-aspect versions, which are the editable sources kept in docs/images/diagram-sources/

Render to PNG (macOS, no extra dependencies):
    for f in OUT_DIR/fig-*.svg; do qlmanage -t -s 1600 -o OUT_DIR/png "$f"; done
    python3 docs/images/diagram-sources/trim.py OUT_DIR/png/fig-01-big-picture.svg.png docs/images/fig-01-big-picture.png 28
"""
import os
import sys
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.environ.get('TMPDIR', '/tmp'), 'azure-guide-svg')
os.makedirs(OUT, exist_ok=True)

FONT = "Helvetica Neue, Helvetica, Arial, sans-serif"

# palette: (fill, stroke, title-color)
P = {
    'celerium': ('#E3F2FD', '#1565C0', '#0D47A1'),
    'func':     ('#FFF3E0', '#EF6C00', '#E65100'),
    'fw':       ('#FFEBEE', '#C62828', '#B71C1C'),
    'ipg':      ('#E8F5E9', '#2E7D32', '#1B5E20'),
    'eh':       ('#F3E5F5', '#6A1B9A', '#4A148C'),
    'mon':      ('#ECEFF1', '#546E7A', '#263238'),
    'net':      ('#FAFAFA', '#9E9E9E', '#424242'),
    'note':     ('#FFFDE7', '#F9A825', '#5D4037'),
    'ok':       ('#E8F5E9', '#2E7D32', '#1B5E20'),
    'bad':      ('#FFEBEE', '#C62828', '#B71C1C'),
    'step':     ('#FFFFFF', '#455A64', '#263238'),
    'decision': ('#FFFDE7', '#F9A825', '#5D4037'),
}
ARROW = '#455A64'


def esc(s):
    return (s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))


class SVG:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.parts = []

    def text(self, x, y, s, size=14, anchor='middle', weight='normal', color='#263238', italic=False, mono=False):
        fam = "Menlo, Consolas, monospace" if mono else FONT
        st = ' font-style="italic"' if italic else ''
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" font-weight="{weight}" '
            f'text-anchor="{anchor}" fill="{color}"{st}>{esc(s)}</text>')

    def lines(self, x, y, lines, size=13, anchor='middle', color='#37474F', lh=None, mono=False):
        lh = lh or int(size * 1.35)
        for i, l in enumerate(lines):
            self.text(x, y + i * lh, l, size=size, anchor=anchor, color=color, mono=mono)

    def box(self, x, y, w, h, title, sub=None, style='step', tsize=16, ssize=13, rx=10, dashed=False, title_dy=None):
        fill, stroke, tcol = P[style]
        da = ' stroke-dasharray="7,5"' if dashed else ''
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="2"{da}/>')
        sub = sub or []
        total = tsize + (len(sub) * int(ssize * 1.35)) + (8 if sub else 0)
        ty = y + (h - total) / 2 + tsize - 2 if title_dy is None else y + title_dy
        self.text(x + w / 2, ty, title, size=tsize, weight='bold', color=tcol)
        if sub:
            self.lines(x + w / 2, ty + tsize + 4, sub, size=ssize)
        return (x, y, w, h)

    def lane(self, x, y, w, h, title, color='#B0BEC5', tcol='#37474F'):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#FFFFFF" stroke="{color}" stroke-width="2" stroke-dasharray="10,6"/>')
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="36" rx="14" fill="{color}" opacity="0.35"/>')
        self.text(x + 16, y + 24, title, size=16, anchor='start', weight='bold', color=tcol)

    def note(self, x, y, w, h, lines, size=13):
        fill, stroke, tcol = P['note']
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        lh = int(size * 1.4)
        for i, l in enumerate(lines):
            bold = l.startswith('**')
            l2 = l.strip('*')
            self.text(x + 12, y + 22 + i * lh, l2, size=size, anchor='start', weight='bold' if bold else 'normal', color=tcol)

    def arrow(self, x1, y1, x2, y2, label=None, dashed=False, color=ARROW, label_dy=-8, width=2.5, lsize=13):
        da = ' stroke-dasharray="8,6"' if dashed else ''
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}" marker-end="url(#arr)"{da}/>')
        if label:
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            self._label(mx, my + label_dy, label, lsize, color)

    def _label(self, mx, my, label, lsize=13, color=ARROW):
        lines = label.split('\n')
        lh = int(lsize * 1.3)
        w = max(len(l) for l in lines) * lsize * 0.56 + 14
        h = lh * len(lines) + 6
        self.parts.append(f'<rect x="{mx - w/2}" y="{my - lsize - 1}" width="{w}" height="{h}" rx="4" fill="#FFFFFF" opacity="0.95"/>')
        for i, l in enumerate(lines):
            self.text(mx, my + i * lh, l, size=lsize, color=color)

    def path(self, pts, label=None, dashed=False, color=ARROW, label_at=None, width=2.5, lsize=13, label_dy=-8, marker=True):
        d = 'M ' + ' L '.join(f'{x},{y}' for x, y in pts)
        da = ' stroke-dasharray="8,6"' if dashed else ''
        mk = ' marker-end="url(#arr)"' if marker else ''
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{mk}{da}/>')
        if label:
            if label_at is None:
                i = len(pts) // 2
                mx, my = (pts[i - 1][0] + pts[i][0]) / 2, (pts[i - 1][1] + pts[i][1]) / 2
            else:
                mx, my = label_at
            self._label(mx, my + label_dy, label, lsize, color)

    def diamond(self, cx, cy, w, h, lines, size=13):
        fill, stroke, tcol = P['decision']
        pts = f'{cx},{cy - h/2} {cx + w/2},{cy} {cx},{cy + h/2} {cx - w/2},{cy}'
        self.parts.append(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        lh = int(size * 1.35)
        y0 = cy - (len(lines) - 1) * lh / 2 + 5
        for i, l in enumerate(lines):
            self.text(cx, y0 + i * lh, l, size=size, weight='bold', color=tcol)

    def icon_cloud(self, cx, cy, s=1.0, fill='#E3F2FD', stroke='#1565C0'):
        # simple cloud glyph
        self.parts.append(
            f'<g transform="translate({cx},{cy}) scale({s})">'
            f'<path d="M-40,10 a18,18 0 0 1 10,-34 a24,24 0 0 1 46,-6 a18,18 0 0 1 26,16 a16,16 0 0 1 -4,32 h-76 a16,16 0 0 1 -2,-8 z" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="2"/></g>')

    def save(self, name):
        # QuickLook fills a square thumbnail; a square canvas keeps the scale uniform (margins trimmed later)
        side = max(self.w, self.h)
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{side}" height="{side}" viewBox="0 0 {side} {side}">'
                f'<defs><marker id="arr" markerWidth="10" markerHeight="10" refX="9" refY="5" orient="auto" markerUnits="userSpaceOnUse">'
                f'<path d="M0,0 L10,5 L0,10 z" fill="{ARROW}"/></marker></defs>'
                f'<rect width="{side}" height="{side}" fill="#FFFFFF"/>')
        with open(f'{OUT}/{name}.svg', 'w') as f:
            f.write(head + '\n' + '\n'.join(self.parts) + '\n</svg>\n')
        # natural-size copy (true aspect ratio) for the repo's editable sources
        os.makedirs(f'{OUT}-natural', exist_ok=True)
        head_n = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}">'
                  f'<defs><marker id="arr" markerWidth="10" markerHeight="10" refX="9" refY="5" orient="auto" markerUnits="userSpaceOnUse">'
                  f'<path d="M0,0 L10,5 L0,10 z" fill="{ARROW}"/></marker></defs>'
                  f'<rect width="{self.w}" height="{self.h}" fill="#FFFFFF"/>')
        with open(f'{OUT}-natural/{name}.svg', 'w') as f:
            f.write(head_n + '\n' + '\n'.join(self.parts) + '\n</svg>\n')
        print('wrote', name)


# ---------------------------------------------------------------- fig 01: big picture
def fig01():
    s = SVG(1500, 760)
    s.text(750, 42, 'How the two Azure integrations fit together', size=24, weight='bold')
    s.text(750, 70, 'Blocking flows from Celerium into Azure; visibility flows from Azure back to Celerium', size=15, color='#546E7A')

    # lane 1
    s.lane(40, 100, 1420, 290, 'FLOW 1  -  Blocking (Celerium  ->  Azure Firewall)', color='#90CAF9')
    s.box(70, 170, 230, 120, 'Celerium', ['Blocklist URL', 'plain text, one IPv4 per line'], style='celerium')
    s.box(370, 170, 300, 120, 'Function App: blocklist', ['PowerShell, timer trigger', 'runs every 10 minutes', 'auth: service principal'], style='func')
    s.box(740, 170, 270, 120, 'IP Groups', ['fw-blocklist-001 ... -010', 'up to 5,000 IPs each'], style='ipg')
    s.box(1080, 150, 340, 160, 'Firewall Policy', ['CeleriumRuleCollectionGroup (prio 100)', 'Blackhole  (DNAT, prio 100, yours)', 'Blocked-IP (Network, prio 101, Deny)', 'attached to your Azure Firewall'], style='fw')
    s.arrow(300, 230, 370, 230, 'HTTPS GET')
    s.arrow(670, 230, 740, 230, 'create /\nupdate')
    s.arrow(1010, 230, 1080, 230, 'referenced\nby rule')
    s.text(750, 360, 'Result: outbound connections from your VNets to any listed IP are denied by Azure Firewall.', size=14, color='#B71C1C', weight='bold')

    # lane 2
    s.lane(40, 420, 1420, 300, 'FLOW 2  -  Visibility (Azure  ->  Celerium)', color='#CE93D8')
    s.box(70, 490, 300, 160, 'Azure log sources', ['Azure Firewall diagnostic logs', 'VNet flow logs (Traffic Analytics)', 'DNS Security Policy logs'], style='mon')
    s.box(440, 500, 240, 140, 'Event Hub', ['namespace + hub', 'ListenOnly SAS policy'], style='eh')
    s.box(750, 500, 330, 140, 'Function App: EventHubTrigger', ['PowerShell, Event Hub trigger', 'detects log type, formats syslog', 'batch send, retry with backoff'], style='func')
    s.box(1150, 500, 270, 140, 'Celerium sensor', ['syslog server + port', 'SSL (default) or UDP'], style='celerium')
    s.arrow(370, 570, 440, 570, 'stream /\nexport')
    s.arrow(680, 570, 750, 570, 'batches of\nJSON records')
    s.arrow(1080, 570, 1150, 570, 'syslog\nkey=value')
    s.text(750, 690, 'Result: firewall, flow, and DNS events appear in the Celerium portal (sensor shows green).', size=14, color='#4A148C', weight='bold')
    s.save('fig-01-big-picture')


# ---------------------------------------------------------------- fig 02: forwarder log sources
def fig02():
    s = SVG(1500, 820)
    s.text(750, 42, 'Forwarder prerequisites: how each log source reaches the Event Hub', size=24, weight='bold')
    s.text(750, 70, 'Build these before deploying the forwarder. Each row is independent; enable the rows you need.', size=15, color='#546E7A')

    # Row A: firewall diagnostic logs
    s.box(60, 120, 300, 110, 'Azure Firewall', ['your existing firewall', 'network / application / NAT rule logs'], style='fw')
    s.box(440, 120, 300, 110, 'Diagnostic setting', ['on the firewall resource', 'categories: AZFW* logs'], style='mon')
    s.arrow(360, 175, 440, 175)
    s.path([(740, 175), (1000, 175), (1000, 420), (1090, 420)], label='Stream to\nan event hub', label_at=(870, 175))

    # Row B: flow logs path
    s.box(60, 300, 300, 120, 'VNet flow log', ['target: AzureFirewallSubnet', 'retention 1 day (suggested)', 'Traffic Analytics every 10 min'], style='mon')
    s.box(440, 300, 240, 120, 'Storage account', ['flow log landing zone', 'Standard, LRS'], style='mon')
    s.box(60, 470, 300, 120, 'Log Analytics workspace', ['Traffic Analytics writes', 'table NTANetAnalytics', '(appears after ~1 h of traffic)'], style='mon')
    s.box(440, 470, 240, 120, 'Data export rule', ['source: NTANetAnalytics', 'destination: Event Hub'], style='mon')
    s.arrow(360, 360, 440, 360, 'writes')
    s.path([(210, 420), (210, 470)], label='Traffic\nAnalytics', label_at=(300, 445))
    s.arrow(360, 530, 440, 530)
    s.path([(680, 530), (1000, 530), (1000, 420)], label='export', label_at=(840, 530), marker=False)

    # Row C: DNS security policy
    s.box(60, 650, 300, 120, 'DNS Security Policy', ['linked to your VNet', 'Azure Commercial only', 'logs DNS responses'], style='mon')
    s.box(440, 650, 300, 120, 'Diagnostic setting', ['on the DNS Security Policy', 'category group: allLogs'], style='mon')
    s.arrow(360, 710, 440, 710)
    s.path([(740, 710), (1000, 710), (1000, 420)], label='Stream to\nan event hub', label_at=(870, 710), marker=False)

    # Event hub + forwarder
    s.box(1090, 340, 340, 160, 'Event Hub', ['namespace: Standard tier', 'hub retention: 120 h (suggested)', 'SAS policy: Listen only', 'copy the Primary connection string'], style='eh')
    s.box(1090, 580, 340, 110, 'Function App: EventHubTrigger', ['deployed by forward/deploy.ps1', 'consumes every record above'], style='func')
    s.arrow(1260, 500, 1260, 580)
    s.note(1090, 120, 340, 150, ['**Shared prerequisites (both projects)**', 'Subscription + resource group', 'Resource providers registered:', '   microsoft.insights, Microsoft.Web', 'Firewall + Firewall Policy already exist', 'Function App name chosen (globally unique)'])
    s.save('fig-02-forwarder-log-sources')


# ---------------------------------------------------------------- fig 03: blocklist architecture
def fig03():
    s = SVG(1500, 900)
    s.text(750, 42, 'Blocklist Integration: components and what the function owns', size=24, weight='bold')
    s.text(750, 70, 'Orange = created by deploy.ps1.  Green/red = created or updated by the function on every run.  Grey = yours.', size=15, color='#546E7A')

    s.box(60, 130, 280, 130, 'Celerium blocklist URL', ['HTTPS only (ENFORCE_HTTPS_ONLY)', 'one IPv4 per line', 'non-IPv4 lines are ignored'], style='celerium')
    s.box(60, 330, 280, 130, 'Microsoft Entra ID', ['app registration = service principal', 'TENANT_ID / CLIENT_ID / CLIENT_SECRET', 'Network Contributor on the RG'], style='net')

    s.box(440, 130, 360, 330, 'Function App (blocklist)', [], style='func', title_dy=34)
    s.box(470, 185, 300, 70, 'Timer trigger', ['0 */10 * * * *  (every 10 min)'], style='step', tsize=14, ssize=12)
    s.box(470, 270, 300, 80, 'run.ps1', ['fetch -> split -> upsert IP groups', '-> update rule collection group'], style='step', tsize=14, ssize=12)
    s.box(470, 365, 300, 75, 'Deploy-created extras', ['storage account, App Insights,', 'hosting plan, managed identity'], style='step', tsize=14, ssize=12)

    s.arrow(340, 195, 440, 195, 'GET list')
    s.arrow(340, 395, 440, 395, 'OAuth token')

    s.box(900, 130, 540, 150, 'IP Groups  (resource group of the firewall)', ['fw-blocklist-001, fw-blocklist-002, ... up to MAX_IP_GROUPS = 10', 'MAX_IPS_PER_GROUP = 5,000     MAX_TOTAL_IPS = 50,000', 'groups are reused and updated in place; surplus groups are deleted'], style='ipg')
    s.box(900, 330, 540, 300, 'Firewall Policy  (yours)', [], style='fw', title_dy=34)
    s.box(930, 380, 480, 230, 'CeleriumRuleCollectionGroup   priority 100', [], style='step', title_dy=30, tsize=15)
    s.box(950, 425, 440, 70, 'Blackhole   (DNAT collection, priority 100)', ['empty by default - add your inbound blackhole rules here', 'the function preserves whatever you put in it'], style='net', tsize=13, ssize=12)
    s.box(950, 510, 440, 85, 'Blocked-IP   (Network rule collection, priority 101, Deny)', ['rule blocked-IPs-outbound: source *  ->  destination = all IP groups', 'protocol Any, ports *'], style='bad', tsize=13, ssize=12)

    s.arrow(800, 205, 900, 205, 'PUT (ARM REST)')
    s.arrow(800, 380, 900, 380, 'PUT (ARM REST)')
    s.path([(1170, 280), (1170, 330)], label='referenced by\ndestinationIpGroups', label_at=(1310, 305))

    s.box(900, 690, 540, 110, 'Azure Firewall  (yours)', ['uses the Firewall Policy above', 'denies outbound traffic whose destination is in any fw-blocklist-* group'], style='fw')
    s.arrow(1170, 630, 1170, 690, 'policy attached')

    s.note(60, 520, 740, 170, ['**Why two collections?**', 'Network rules run before application rules, and DNAT runs before both.', 'Blocked-IP (Deny) covers OUTBOUND traffic to listed IPs automatically.', 'Azure Firewall cannot deny INBOUND traffic by source IP group directly.', 'The function keeps any existing Blackhole DNAT rules on every PUT.', 'It never writes those rules itself.'])
    s.note(60, 720, 740, 110, ['**Continuous protection**', 'The function never empties the rule or removes group references first.', 'Existing IP groups are updated while still referenced, then the rule collection', 'group is replaced in one PUT. There is no window without blocking.'])
    s.save('fig-03-blocklist-architecture')


# ---------------------------------------------------------------- fig 04: update cycle
def fig04():
    s = SVG(1500, 640)
    s.text(750, 42, 'One blocklist run (every 10 minutes): the update cycle', size=24, weight='bold')
    s.text(750, 70, 'The whole run has a 9-minute budget; late steps are skipped and finished on the next run.', size=15, color='#546E7A')

    steps = [
        ('1  Fetch', ['GET blocklist URL', 'keep valid IPv4 only', 'stop at 50,000']),
        ('2  Inventory', ['list fw-blocklist-*', 'IP groups that exist', 'read RCG state']),
        ('3  Split', ['chunks of <= 5,000', 'max 10 groups', 'tail past that is dropped']),
        ('4  Upsert groups', ['batches of 3, 2 s apart', 'update existing in place', 'create missing ones']),
        ('5  Prune', ['delete groups no', 'longer needed', '(errors logged, not fatal)']),
        ('6  Replace RCG', ['one PUT: Blackhole kept', '+ Blocked-IP -> all groups', 'wait up to 6 min']),
        ('7  Report', ['groupsCreated/Updated/', 'Deleted, totalIps,', 'uniqueIps, duration']),
    ]
    x = 40
    w = 190
    gap = 18
    for i, (t, sub) in enumerate(steps):
        style = 'ipg' if i in (3, 4) else ('fw' if i == 5 else 'step')
        s.box(x, 130, w, 130, t, sub, style=style, tsize=15, ssize=12)
        if i < len(steps) - 1:
            s.arrow(x + w, 195, x + w + gap, 195, width=2)
        x += w + gap

    # wait loop on RCG (self-loop under step 6, which spans x 1080..1270)
    s.path([(1240, 260), (1240, 300), (1110, 300), (1110, 260)], label='RCG still "Updating"? wait, then retry (3 tries, backoff)', label_at=(1175, 335), dashed=True)

    s.note(40, 380, 700, 200, ['**Timing you will observe**', 'IP group update: ~1-2 s per group', 'Rule collection group update: 3-5 min (Azure Firewall provisioning)', '~30,000 IPs end to end: 5-8 min', 'First results after deploy: allow up to 15 min', '', '"Timed out waiting for resource to reach state Succeeded" is tolerated:', 'Azure finishes the update in the background; the next run re-checks.'])
    s.note(770, 380, 690, 200, ['**Safety rails**', 'Blocklist must be HTTPS (ENFORCE_HTTPS_ONLY=true).', 'The rule is never emptied first - old groups stay referenced until the new PUT lands.', 'If the RCG is Updating/Deleting, the run waits instead of colliding.', 'Rate limiting: small batches with pauses; ARM calls retry with exponential backoff.', 'Run time < 3 min left -> skip RCG update; < 2 min -> skip prune; both resume next run.'])
    s.save('fig-04-blocklist-update-cycle')


# ---------------------------------------------------------------- fig 05: inbound blackhole workaround
def fig05():
    s = SVG(1500, 700)
    s.text(750, 42, 'Inbound protection: the Blackhole DNAT workaround', size=24, weight='bold')
    s.text(750, 70, 'DNAT rules are evaluated by priority. A blackhole copy of each inbound rule catches blocklisted sources first.', size=15, color='#546E7A')

    s.box(60, 150, 260, 110, 'Legitimate client', ['any internet source', 'not on the blocklist'], style='ok')
    s.box(60, 420, 260, 110, 'Blocklisted source', ['IP is in fw-blocklist-00x', '(from Celerium)'], style='bad')

    s.box(420, 270, 260, 150, 'Azure Firewall public IP', ['TCP 40888 (example)', 'DNAT rules evaluated', 'in priority order'], style='fw')
    s.arrow(320, 205, 420, 320, 'TCP :40888')
    s.arrow(320, 475, 420, 370, 'TCP :40888')

    s.box(780, 120, 660, 180, 'CeleriumRuleCollectionGroup (100) / Blackhole (100)   - evaluated FIRST', [], style='step', title_dy=30, tsize=15)
    s.box(800, 165, 620, 115, 'Rule: BlackholeSFTPAccess', ['Source type: IP Group   Source: fw-blocklist-001, -002, ... (all of them)', 'Destination: firewall public IP   Protocol: TCP   Port: 40888', 'Translated address: 10.11.255.254 (nothing lives there)   Translated port: 40888'], style='bad', tsize=14, ssize=12)

    s.box(780, 400, 660, 180, 'DefaultDnatRuleCollectionGroup (e.g. 150) / your collection   - evaluated SECOND', [], style='step', title_dy=30, tsize=15)
    s.box(800, 445, 620, 115, 'Rule: SFTP Access  (your original rule, unchanged)', ['Source type: IP address   Source: *', 'Destination: firewall public IP   Protocol: TCP   Port: 40888', 'Translated address: 10.11.2.4 (real server)   Translated port: 40888'], style='ok', tsize=14, ssize=12)

    s.path([(680, 320), (730, 320), (730, 210), (780, 210)], label='matches source\nIP group', label_at=(730, 150), color='#C62828')
    s.path([(680, 380), (730, 380), (730, 490), (780, 490)], label='no blackhole match,\nfalls through', label_at=(730, 560), color='#2E7D32')

    s.text(1110, 330, 'Traffic is forwarded to an address with no backend  ->  silently dropped', size=14, color='#B71C1C', weight='bold')
    s.text(1110, 610, 'Traffic reaches the real server as before', size=14, color='#1B5E20', weight='bold')

    s.note(60, 580, 640, 90, ['**Limit to plan for**', 'Azure Firewall allows 250 DNAT rules in total. Each inbound rule gets a blackhole twin,', 'so the effective ceiling is 125 original inbound rules.'])
    s.save('fig-05-inbound-blackhole-workaround')


# ---------------------------------------------------------------- fig 06: forwarder architecture
def fig06():
    s = SVG(1500, 640)
    s.text(750, 42, 'Event Hub Syslog Forwarder: components', size=24, weight='bold')
    s.text(750, 70, 'Orange = created by deploy.ps1.  Purple/grey = prerequisites you own.  Blue = Celerium.', size=15, color='#546E7A')

    s.box(40, 150, 280, 150, 'Event Hub', ['namespace (Standard) + hub', 'EVENT_HUB_NAME', 'EVENTHUB_CONNECTION (Listen)'], style='eh')
    s.box(480, 120, 540, 330, 'Function App (celerium-log-fwd)', [], style='func', title_dy=34)
    s.box(505, 175, 490, 70, 'EventHubTrigger   (function.json)', ['type eventHubTrigger, cardinality many, consumer group $Default'], style='step', tsize=14, ssize=12)
    s.box(505, 260, 490, 80, 'run.ps1', ['per event: parse JSON -> records[] -> detect type -> format', 'per event: one batch, one SSL/TCP connection, retries'], style='step', tsize=14, ssize=12)
    s.box(505, 355, 490, 75, 'Deploy-created extras', ['storage account, App Insights (logs), hosting plan,', 'managed identity, HTTPS-only + TLS 1.2 + HTTP/2'], style='step', tsize=14, ssize=12)
    s.arrow(320, 225, 480, 225, 'trigger binding\n(checkpointed)')

    s.box(1180, 150, 280, 150, 'Celerium syslog server', ['SYSLOG_SERVER : SYSLOG_PORT', 'SYSLOG_PROTOCOL = SSL', '(default) or UDP'], style='celerium')
    s.arrow(1020, 225, 1180, 225, 'syslog lines\nkey=value')

    s.box(480, 500, 540, 100, 'Application Insights', ['every invocation logs counts and errors; open Function > Logs to watch live'], style='mon')
    s.arrow(750, 450, 750, 500)

    s.note(40, 340, 280, 260, ['**Tuning knobs (app settings)**', 'SYSLOG_CONNECT_TIMEOUT_MS = 5000', 'SYSLOG_IO_TIMEOUT_MS = 5000', 'SYSLOG_MAX_RETRIES = 3', 'SYSLOG_RETRY_BACKOFF_MS = 500', 'SYSLOG_RETRY_BACKOFF_MAX_MS = 5000', '', 'Change them in Function App >', 'Settings > Environment variables.'])
    s.note(1180, 340, 280, 260, ['**Failure behaviour**', 'A syslog failure after all retries is', 'logged as an error but does NOT fail', 'the invocation, so the Event Hub', 'checkpoint advances and the function', 'keeps draining.', '', 'Fix connectivity, then watch the', 'Logs tab for the error to stop.'])
    s.save('fig-06-forwarder-architecture')


# ---------------------------------------------------------------- fig 07: message pipeline
def fig07():
    s = SVG(1500, 760)
    s.text(750, 42, 'Inside one invocation: from Event Hub batch to syslog lines', size=24, weight='bold')
    s.text(750, 70, 'The function receives a batch of events; each event carries a records[] array; each record becomes one syslog line.', size=15, color='#546E7A')

    s.box(40, 130, 230, 110, 'Event Hub batch', ['N events (JSON)', 'cardinality: many'], style='eh')
    s.box(320, 130, 230, 110, 'Parse event', ['string -> object', 'require .records[]', 'else log + skip'], style='step')
    s.box(600, 130, 230, 110, 'For each record', ['detect log type', 'by SubType / category'], style='step')
    s.arrow(270, 185, 320, 185)
    s.arrow(550, 185, 600, 185)

    # branches
    ys = [300, 400, 500, 600]
    labels = [
        ('SubType = "FlowLog"', 'Process-FlowLog', ['Type=FlowLog', 'SrcIp DstIp DstPort Protocol Direction', 'Status Bytes...  (skips unknown-nic flows)']),
        ('category = "AZFWDnsQuery"', 'Process-DnsQueryLog', ['Type=DnsQueryLog', 'QueryName QueryType ResponseCode', 'SrcIp SrcPort Protocol ...']),
        ('category = "DnsResponse"', 'Process-DnsResponseLog', ['Type=DnsResponseLog', 'QueryName DnsAnswerRData', 'SrcIpAddr DstIpAddr ...']),
        ('anything else', 'Process-FirewallLog', ['Type=FirewallLog', 'Action Rule RuleCollection Policy', 'SrcIp DstIp DstPort ActionReason']),
    ]
    for (cond, fn, out), y in zip(labels, ys):
        s.path([(715, 240), (715, y + 40), (780, y + 40)], color=ARROW, width=2)
        s.box(780, y, 260, 80, fn, [cond], style='ok' if 'Flow' in fn else ('eh' if 'Dns' in fn else 'fw'), tsize=14, ssize=12)
        s.box(1090, y, 370, 80, out[0], out[1:], style='step', tsize=13, ssize=11)
        s.arrow(1040, y + 40, 1090, y + 40, width=2)

    s.box(40, 330, 510, 110, 'Timestamp resolution', ['Resolve-RecordTimestampRfc3339: TimeGenerated / time / timeStamp ...', 'works for PSCustomObject and Hashtable records', 'falls back to current UTC if nothing usable is found'], style='step', tsize=15, ssize=12)
    s.box(40, 480, 510, 110, 'Batch send (SendToSyslogBatch)', ['all lines for this event over ONE SSL/TCP connection (or UDP)', 'connect timeout 5 s, I/O timeout 5 s', 'retry 3x with backoff 500 ms -> 5 s cap'], style='func', tsize=15, ssize=12)
    s.box(40, 630, 510, 90, 'Outcome', ['success: "Successfully processed X out of N event(s)"', 'failure after retries: error logged, invocation still succeeds'], style='mon', tsize=15, ssize=12)
    s.arrow(295, 440, 295, 480)
    s.arrow(295, 590, 295, 630)
    s.text(295, 310, 'every formatted line passes through', size=13, color='#546E7A', italic=True)
    s.save('fig-07-forwarder-message-pipeline')


# ---------------------------------------------------------------- fig 08: hosting decision tree
def fig08():
    s = SVG(1500, 820)
    s.text(750, 42, 'Which hosting mode will deploy.ps1 choose?  (-HostingPlan, both projects)', size=24, weight='bold')
    s.text(750, 70, 'Default is Auto. Follow the arrows from the top.', size=15, color='#546E7A')

    s.diamond(750, 160, 360, 110, ['-HostingPlan given', 'explicitly?'])
    s.box(80, 300, 300, 100, 'Classic', ['Windows Function App', 'works in Public and Government'], style='step')
    s.box(1120, 300, 300, 100, 'FlexConsumption', ['Linux, PowerShell 7.6', 'Azure Public only'], style='step')
    s.path([(570, 160), (230, 160), (230, 300)], label='Classic', label_at=(400, 160))
    s.path([(930, 160), (1270, 160), (1270, 300)], label='FlexConsumption', label_at=(1100, 160))

    s.diamond(750, 330, 380, 110, ['Auto: -AppServicePlanName', 'points to an existing plan?'])
    s.arrow(750, 215, 750, 275, 'Auto (default)')
    s.box(520, 440, 460, 90, 'Infer from the plan SKU', ['Flex plan (FC1) -> FlexConsumption;', 'anything else -> Classic'], style='step')
    s.arrow(750, 385, 750, 440, 'yes')

    s.diamond(750, 600, 300, 100, ['-AzureCloud ?'])
    s.path([(560, 330), (470, 330), (470, 600), (600, 600)], label='no', label_at=(470, 470))
    s.box(80, 680, 460, 110, 'AzureUSGovernment  ->  Classic, Basic B1', ['Windows plan <FunctionAppName>-plan is created', 'Flex is NOT available in Azure Government'], style='fw')
    s.box(960, 680, 460, 110, 'AzurePublicCloud  ->  Flex Consumption', ['new Flex plan + Linux app, 512 MB instances', '(-FlexInstanceMemoryMB 2048 / 4096 to raise)'], style='ok')
    s.path([(600, 600), (310, 600), (310, 680)], label='Government', label_at=(400, 600))
    s.path([(900, 600), (1190, 600), (1190, 680)], label='Public', label_at=(1045, 600))

    s.note(1060, 440, 400, 130, ['**Guardrails**', 'Classic vs Flex mismatch with an existing', 'app/plan throws: pick a new Function App name.', 'No in-place Classic <-> Flex migration.', 'Flex + AzureUSGovernment throws.'])
    s.note(40, 440, 390, 130, ['**Secure storage note**', 'Consumption (Y1) cannot VNet-integrate, so the', 'secure-storage paths need Basic/Premium or Flex.', 'Flex secure storage also needs the Microsoft.App', 'resource provider registered.'])
    s.save('fig-08-hosting-decision-tree')


if __name__ == '__main__':
    fig01(); fig02(); fig03(); fig04(); fig05(); fig06(); fig07(); fig08()
