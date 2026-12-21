#!/usr/bin/env python3
"""Auto-trim white/transparent margins from an 8-bit RGB/RGBA non-interlaced PNG.
Usage: trim.py in.png out.png [margin_px]
Pure stdlib (no PIL)."""
import struct, sys, zlib

def read_png(path):
    d = open(path, 'rb').read()
    assert d[:8] == b'\x89PNG\r\n\x1a\n', 'not a PNG'
    pos = 8; idat = b''; w = h = ct = None
    while pos < len(d):
        ln, = struct.unpack('>I', d[pos:pos+4]); typ = d[pos+4:pos+8]; body = d[pos+8:pos+8+ln]
        if typ == b'IHDR':
            w, h, bd, ct, cm, fm, il = struct.unpack('>IIBBBBB', body)
            assert bd == 8 and il == 0 and ct in (2, 6), f'unsupported PNG (bd={bd} ct={ct} il={il})'
        elif typ == b'IDAT':
            idat += body
        pos += 12 + ln
    bpp = 4 if ct == 6 else 3
    raw = zlib.decompress(idat)
    stride = w * bpp
    rows = []; prev = bytearray(stride); p = 0
    for y in range(h):
        f = raw[p]; p += 1
        cur = bytearray(raw[p:p+stride]); p += stride
        if f == 1:
            for i in range(bpp, stride): cur[i] = (cur[i] + cur[i-bpp]) & 255
        elif f == 2:
            for i in range(stride): cur[i] = (cur[i] + prev[i]) & 255
        elif f == 3:
            for i in range(stride):
                a = cur[i-bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((a + prev[i]) >> 1)) & 255
        elif f == 4:
            for i in range(stride):
                a = cur[i-bpp] if i >= bpp else 0; b = prev[i]; c = prev[i-bpp] if i >= bpp else 0
                pa = abs(b - c); pb = abs(a - c); pc = abs(a + b - 2*c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur[i] = (cur[i] + pr) & 255
        rows.append(cur); prev = cur
    return w, h, bpp, rows

def is_blank(px, bpp):
    if bpp == 4 and px[3] == 0: return True
    return px[0] >= 250 and px[1] >= 250 and px[2] >= 250

def bbox(w, h, bpp, rows):
    top = bottom = left = right = None
    for y in range(h):
        r = rows[y]
        if any(not is_blank(r[x*bpp:x*bpp+bpp], bpp) for x in range(0, w, 2)):
            top = y; break
    for y in range(h-1, -1, -1):
        r = rows[y]
        if any(not is_blank(r[x*bpp:x*bpp+bpp], bpp) for x in range(0, w, 2)):
            bottom = y; break
    for x in range(w):
        if any(not is_blank(rows[y][x*bpp:x*bpp+bpp], bpp) for y in range(top, bottom+1, 2)):
            left = x; break
    for x in range(w-1, -1, -1):
        if any(not is_blank(rows[y][x*bpp:x*bpp+bpp], bpp) for y in range(top, bottom+1, 2)):
            right = x; break
    return left, top, right, bottom

def write_png(path, w, h, bpp, rows):
    ct = 6 if bpp == 4 else 2
    raw = b''.join(b'\x00' + bytes(r) for r in rows)
    def chunk(t, b): 
        c = struct.pack('>I', len(b)) + t + b
        return c + struct.pack('>I', zlib.crc32(t + b) & 0xffffffff)
    out = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, ct, 0, 0, 0))
    out += chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    open(path, 'wb').write(out)

def main():
    src, dst = sys.argv[1], sys.argv[2]
    margin = int(sys.argv[3]) if len(sys.argv) > 3 else 32
    w, h, bpp, rows = read_png(src)
    l, t, r, b = bbox(w, h, bpp, rows)
    l = max(0, l - margin); t = max(0, t - margin); r = min(w-1, r + margin); b = min(h-1, b + margin)
    nw, nh = r - l + 1, b - t + 1
    new_rows = []
    for y in range(t, b+1):
        row = bytearray(rows[y][l*bpp:(r+1)*bpp])
        if bpp == 4:  # flatten transparency onto white
            for i in range(0, len(row), 4):
                if row[i+3] < 255:
                    a = row[i+3] / 255.0
                    row[i] = int(row[i]*a + 255*(1-a)); row[i+1] = int(row[i+1]*a + 255*(1-a)); row[i+2] = int(row[i+2]*a + 255*(1-a)); row[i+3] = 255
        new_rows.append(row)
    write_png(dst, nw, nh, bpp, new_rows)
    print(f'{src}: {w}x{h} -> {dst}: {nw}x{nh}')

if __name__ == '__main__':
    main()
