#!/usr/bin/env python3
"""Generate DRM MDI / RSCI over DCP-AF test captures (pcap, UDP port 9998).

Usage: gen_captures.py OUTDIR

  normal.pcap      MDI frames with FAC, SDC (types 0,1,5,8,9,10,11,12),
                   an audio stream with text, and a packet mode stream
                   carrying a MOT directory across two frames; then an
                   RSCI frame with GPS, signal and receiver status items
  modee.pcap       robustness mode E: one super frame of four 15-byte
                   FACs, xHE-AAC
  evil_seq.pcap    500 one-byte packets in one stream tag
  evil_reasm.pcap  data unit made of packets of different sizes
  evil_ci.pcap     continuity index gap inside a data unit
  badcrc.pcap      FAC and SDC with bad CRCs, which must not change state
  reconfig.pcap    packet FEC, a reconfiguration, then a smaller multiplex
  badtag.pcap      last tag item runs past the end of the packet
  sdcmisc.pcap     SDC with conditional access (type 2), a zero-length
                   type 10 (transmission ends at the reconfiguration),
                   xHE-AAC at 9.6 kHz and a packet stream after them;
                   FAC service descriptor 30 (Warning/Alarm)
  rsci_long.pcap   RSCI with long interleaving: the multiplex changes in
                   the second super frame, and the MSC data keeps the old
                   description for 4 more frames (TS 102 349 clause 5.3.2);
                   the frame count wraps from FFFFFFFF to 0 on the way
  rsci_short.pcap  the same with short interleaving: no delay
  rscimisc.pcap    RSCI revision 6.0 (newer than supported), rgps with only
                   the longitude not available, rdbv of odd length;
                   RSCI revision 4.0 (TS 102 349 V3.1.1) with an HVXC rafs;
                   RSCI revisions 3.2 and 3.1 (older than 4.0)
  mot.pcap         a MOT carousel for Follow MOT Stream: an object in header
                   mode picked up in the middle of its body and sent twice,
                   an object with the same transport id on another packet
                   id, and an object in directory mode whose body is
                   complete once before and once after the directory.
                   mot_TID.expect hold the follow output (raw, data lines)
  mot_repeat.pcap  MOT the way broadcasters send it: every data group three
                   times in a row, three headers in one frame, a padding
                   packet id in between. An object whose start was missed,
                   a complete one, one whose transport id is then used again
                   for another object, and one cut off by the end of the
                   capture. export/ holds the files Export Objects must give
  mot_image.pcap   MOT header parameters of every kind, a PNG that says so only
                   in its MimeType, a JPEG that is broken, and an object
                   whose last segment is not in the capture
"""
import struct, sys, os, zlib

# ---------------------------------------------------------------- helpers
def crc_drm(data, bits, gen):
    ones = (1 << bits) - 1
    c = ones
    for b in data:
        for j in range(7, -1, -1):
            c <<= 1
            msb = c >> bits
            if (msb ^ ((b >> j) & 1)) != 0:
                c ^= gen
            c &= ones
    return c ^ ones

def crc8(d):  return crc_drm(d, 8, 0x11d)
def crc16(d): return crc_drm(d, 16, 0x11021)

class Bits:
    def __init__(self): self.v = 0; self.n = 0
    def put(self, val, width):
        assert 0 <= val < (1 << width), (val, width)
        self.v = (self.v << width) | val; self.n += width; return self
    def bytes(self):
        assert self.n % 8 == 0, self.n
        return self.v.to_bytes(self.n // 8, 'big')

def tag(name, value, bits=None):
    if bits is None: bits = len(value) * 8
    return name.encode() + struct.pack('>I', bits) + value

def af(payload, seq):
    hdr = b'AF' + struct.pack('>IH', len(payload), seq) + bytes([0x90]) + b'T'
    body = hdr + payload
    return body + struct.pack('>H', crc16(body))

def pcap(path, payloads):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(payloads):
            udp = struct.pack('>HHHH', 9999, 9998, 8 + len(p), 0) + p
            ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0,
                             bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + udp
            eth = b'\x00\x11\x22\x33\x44\x55' + b'\x00\x66\x77\x88\x99\xaa' + b'\x08\x00' + ip
            ts = 1766180000 + i * 0.4
            f.write(struct.pack('<IIII', int(ts), int((ts % 1) * 1e6), len(eth), len(eth)))
            f.write(eth)

# ---------------------------------------------------------------- DRM bits
def fac(identity, nserv, services, rm=0, so=3, toggle=0, msc_mode=0, sdc_mode=0,
        recon=0, bad_crc=False, depth=0):
    b = Bits()
    b.put(0, 1).put(identity, 2).put(rm, 1).put(so, 3).put(depth, 1)
    b.put(msc_mode, 2).put(sdc_mode, 1).put(nserv, 4).put(recon, 3).put(toggle, 1).put(0, 1)
    for (sid, short, lang, is_data, desc) in services:
        b.put(sid, 24).put(short, 2).put(0, 1).put(lang, 4).put(is_data, 1).put(desc, 5).put(0, 1).put(0, 6)
    if rm:
        # Mode E (ES 201 980 6.3.5, TS 102 820 5.1.3): the CRC covers the
        # 108 parameter bits plus 4 zero bits that are not transmitted, and
        # is followed by 4 alignment bits set to 0.
        crc = crc8((b.v << 4).to_bytes(14, 'big')) ^ (0xff if bad_crc else 0)
        return ((((b.v << 8) | crc) << 4)).to_bytes(15, 'big')
    d = b.bytes()
    return d + bytes([crc8(d) ^ (0xff if bad_crc else 0)])

def entity(etype, version, nibble, body):
    length = len(body)
    return bytes([(length << 1) | version, (etype << 4) | nibble]) + body

def sdc(afs, entities, total=60, bad_crc=False):
    data = bytes([afs & 0xf]) + b''.join(entities)
    data = data + bytes(max(0, total - len(data)))
    return data + struct.pack('>H', crc16(data) ^ (0xffff if bad_crc else 0))

def type0(prot_a, prot_b, streams):
    body = b''.join(((a << 12) | b).to_bytes(3, 'big') for a, b in streams)
    return entity(0, 0, (prot_a << 2) | prot_b, body)

def type1(short, label):
    return entity(1, 0, short << 2, label.encode('utf-8'))

def type5_packet(short, stream, dui, pid, domain, plen, appdata=b'\x00\x02'):
    b0 = 0x80 | (dui << 6) | (pid << 4) | domain
    return entity(5, 0, (short << 2) | stream, bytes([b0, plen]) + appdata)

def type8(mjd, hour, minute, lto=None):
    v = (mjd << 11) | (hour << 6) | minute      # 28 bits: nibble + 3 bytes
    body = (v & 0xffffff).to_bytes(3, 'big')
    if lto is not None:
        sense, halfhours = lto
        body += bytes([(sense << 5) | halfhours])
    return entity(8, 0, v >> 24, body)

def type9(short, stream, coding, sbr, mode, rate, text, extra=b''):
    b1 = (coding << 6) | (sbr << 5) | (mode << 3) | rate
    b2 = (text << 7)
    return entity(9, 0, (short << 2) | stream, bytes([b1, b2]) + extra)

def type10(robm, rm, so, depth, msc, sdcm, nserv):
    b = Bits()
    b.put(0, 1).put(robm, 2).put(rm, 1).put(so, 3).put(depth, 1).put(msc, 2).put(sdcm, 1).put(nserv, 4).put(0, 4).put(0, 1)
    v = b.v  # 20 bits: nibble + 2 bytes
    return entity(10, 1, v >> 16, (v & 0xffff).to_bytes(2, 'big'))

def type11_drm(short, sid, freqs_khz):
    body = bytes([0x00])           # same service 0, system id 0 (DRM)
    body += sid.to_bytes(3, 'big')
    for f in freqs_khz:
        body += struct.pack('>H', f)
    return entity(11, 0, short << 1, body)

def type14(stream, r, c, plen):
    return entity(14, 0, stream << 2, bytes([r, c, plen]))

def type12(short, lang, cc):
    return entity(12, 0, short << 2, lang.encode() + cc.encode())

def sdci(prot_a, prot_b, streams):
    return bytes([(prot_a << 2) | prot_b]) + b''.join(((a << 12) | b).to_bytes(3, 'big') for a, b in streams)

def tist(secs, ms, utco):
    v = (utco << 50) | (secs << 10) | ms
    return struct.pack('>Q', v)

def ptr(proto, maj=1, mnr=0):
    return tag('*ptr', proto.encode() + struct.pack('>HH', maj, mnr))

# packet mode
def pm_packet(first, last, pid, ci, data, plen, ppi=None):
    if ppi is None: ppi = len(data) < plen
    hdr = (first << 7) | (last << 6) | (pid << 4) | (int(ppi) << 3) | ci
    if ppi:
        field = bytes([len(data)]) + data
        field += bytes(plen - len(field))
    else:
        assert len(data) == plen
        field = data
    p = bytes([hdr]) + field
    return p + struct.pack('>H', crc16(p))

def pm_split(du, pid, plen, ci0=0):
    """Split a data unit into packets of plen data bytes. A short last
    chunk goes into a padded packet, whose length byte takes one byte."""
    chunks, i = [], 0
    while i < len(du):
        rest = len(du) - i
        n = plen if rest >= plen else min(rest, plen - 1)
        chunks.append(du[i:i + n]); i += n
    return [pm_packet(int(k == 0), int(k == len(chunks) - 1), pid, (ci0 + k) % 8, c, plen)
            for k, c in enumerate(chunks)]

def mot_directory_dg(tid=0x1234):
    # MOT directory header (EN 301 234): CF/rfu/size30, objects16, period24, rfu1 rfu2 segsize13, extlen16, ext
    ext = bytes([0x40 | 0x01, 0x05])          # PLI=01 (1 byte) param 1, value 5
    dirhdr = struct.pack('>IH', 0x00000020, 1) + (300).to_bytes(3, 'big') + struct.pack('>HH', 0x0040, len(ext)) + ext
    seghdr = struct.pack('>H', (0 << 13) | len(dirhdr))
    sess = struct.pack('>H', 0x8000 | 0)      # last=1, segment 0
    uaf = bytes([0x10 | 2]) + struct.pack('>H', tid)
    dgh = bytes([0x40 | 0x20 | 0x10 | 6, 0x00])  # crc, seg, ua flags, type 6
    dg = dgh + sess + uaf + seghdr + dirhdr
    return dg + struct.pack('>H', crc16(dg))

def mot_dg(dgtype, tid, segnum, last, seg, ci=0):
    """One MOT data group (EN 300 401 5.3.3) with segmentation header."""
    dgh = bytes([0x40 | 0x20 | 0x10 | dgtype, (ci & 0xf) << 4])  # crc, seg, ua flags
    sess = struct.pack('>H', (0x8000 if last else 0) | segnum)
    uaf = bytes([0x10 | 2]) + struct.pack('>H', tid)
    seghdr = struct.pack('>H', len(seg))                    # repetition count 0
    dg = dgh + sess + uaf + seghdr + seg
    return dg + struct.pack('>H', crc16(dg))

def mot_segments(dgtype, tid, data, size):
    segs = [data[i:i + size] for i in range(0, len(data), size)]
    return [mot_dg(dgtype, tid, n, n == len(segs) - 1, sg, n) for n, sg in enumerate(segs)]

def mot_header(body_size, ctype, csub, name, params=b''):
    """MOT header core + parameters, a ContentName in UTF-8 last (EN 301 234 6.1)."""
    nm = bytes([15 << 4]) + name.encode()
    ext = params + bytes([0xc0 | 0x0c, len(nm)]) + nm
    hsize = 7 + len(ext)
    core = (body_size << 28) | (hsize << 15) | (ctype << 9) | csub
    return core.to_bytes(7, 'big') + ext

def mot_directory(entries, segsize):
    """Uncompressed MOT directory (EN 301 234 7.2.2) without extension."""
    objs = b''.join(struct.pack('>H', tid) + hdr for tid, hdr in entries)
    size = 13 + len(objs)
    return struct.pack('>IH', size, len(entries)) + (300).to_bytes(3, 'big') + \
        struct.pack('>HH', segsize, 0) + objs

MOT_EXPECT = {}

# ---------------------------------------------------------------- captures
def normal():
    pk = []
    plen = 8
    svc = [(0x123456, 0, 5, 0, 9)]
    du = mot_directory_dg()
    pm = pm_split(du, 0, plen)
    sdc_ent = [type0(0, 1, [(0, 200), (0, 33)]),
               type9(0, 0, 0, 1, 2, 3, 1),
               type5_packet(1, 1, 1, 0, 0, plen),
               type1(0, 'Rádió Ö'),
               type8(61393, 21, 30, (0, 2)),
               type10(1, 0, 3, 0, 0, 0, 5),
               type11_drm(0, 0x123456, [6095, 0x8000 | 9500]),
               type12(0, 'hun', 'hu')]
    def frame(n, ident, with_sdc, str1):
        t = ptr('DMDI') + tag('dlfc', struct.pack('>I', n)) + tag('fac_', fac(ident, 5, svc))
        if with_sdc:
            t += tag('sdc_', sdc(n % 16, sdc_ent, 90))
        t += tag('robm', b'\x01') + tag('tist', tist(851000000 + n, 400 * n % 1000, 5))
        t += tag('sdci', sdci(0, 1, [(0, 200), (0, 33)]))
        t += tag('str0', bytes(range(196)) + b'TXT!')
        if str1 is not None:
            t += tag('str1', str1)
        t += tag('info', 'Hello ü'.encode())
        return t
    # 3 packets per frame; MOT DU spread across frames
    fill = pm_packet(1, 1, 2, 0, b'', plen, ppi=True)  # empty packet, pid 2
    per = [pm[i:i + 3] for i in range(0, len(pm), 3)]
    for i, grp in enumerate(per):
        while len(grp) < 3: grp = grp + [fill]
        pk.append(af(frame(i, [0, 1, 2][i % 3], i % 3 == 0, b''.join(grp)), i))
    # RSCI frame
    lat = struct.pack('>hBH', -33, 52, 32768)
    lon = struct.pack('>hBH', -70, 40, 16384)
    alt = struct.pack('>hB', 512, 128)
    gps = bytes([1, 7]) + lat + lon + alt + bytes([12, 34, 56]) + struct.pack('>HBB', 2026, 12, 19) + struct.pack('>HH', 123, 270)
    assert len(gps) == 26
    rdbv = b''.join(struct.pack('>bB', i, f) for i, f in [(-11, 128), (20, 64), (30, 0)])
    rpil = bytes([2, 3, 0, 0]) + bytes([2, 5]) + struct.pack('>h', -3) + struct.pack('>hhhh', -16384, 8192, 100, -100) \
        + bytes([1, 9]) + struct.pack('>h', 2) + struct.pack('>hh', 1, -1)
    r = ptr('RSCI', 5, 0) + tag('dlfc', struct.pack('>I', 99)) + tag('rgps', gps) + tag('rdbv', rdbv) \
        + tag('rmer', struct.pack('>bB', 15, 128)) + tag('rwmf', struct.pack('>bB', -2, 64)) \
        + tag('rbp0', struct.pack('>HH', 300, 5000)) + tag('rpil', rpil) \
        + tag('rdel', bytes([90]) + struct.pack('>BB', 2, 128)) \
        + tag('rafs', bytes([10]) + bytes([0b10100000, 0, 0, 0, 0])) \
        + tag('rser', b'\xff') + tag('cser', b'\x02') + tag('cfre', struct.pack('>I', 6095000)) \
        + tag('rfre', struct.pack('>I', 6095000)) + tag('rbw_', struct.pack('>BB', 10, 0)) \
        + tag('rdop', struct.pack('>BB', 1, 128)) + tag('fmjd', struct.pack('>II', 61393, 774000000)) \
        + tag('rsta', bytes([0, 0, 1, 0])) + tag('rpsd', bytes([0, 1, 40, 0xff]))
    pk.append(af(r, 50))
    return pk

def modee():
    # one super frame of four logical frames: identity 0, 1, 1, 2, told
    # apart in the middle by the toggle flag (0 1 0 1)
    svc = [(0xABCDEF, 0, 5, 0, 10), (0x111111, 1, 0, 1, 0)]
    ent = [type0(1, 1, [(0, 500)]), type9(0, 0, 3, 0, 2, 7, 0, b'\x12\x34')]
    pk = []
    for n, (ident, toggle) in enumerate([(0, 0), (1, 1), (1, 0), (2, 1)]):
        f = fac(ident, 9, svc, rm=1, so=0, toggle=toggle)
        assert len(f) == 15
        t = ptr('DMDI') + tag('dlfc', struct.pack('>I', 7 + n)) + tag('fac_', f)
        if n == 0:
            t += tag('sdc_', sdc(0, ent, 40))
        t += tag('robm', b'\x04') + tag('str0', bytes(500))
        pk.append(af(t, 7 + n))
    return pk

# A stream described as packet mode (stream 1, plen 8, one packet per data
# unit) and an audio stream 0, for the state tests below.
BC_PLEN = 8
BC_SVC = [(0x123456, 0, 5, 0, 9), (0x123457, 1, 0, 1, 0)]

def bc_str1(n):
    return b''.join(pm_packet(1, 1, 0, (3 * n + k) % 8, bytes([0x40 + k]) * 4, BC_PLEN)
                    for k in range(3))

def bc_good_entities():
    return [type0(0, 1, [(0, 200), (0, 3 * (BC_PLEN + 3))]),
            type9(0, 0, 0, 1, 2, 3, 0),
            type5_packet(1, 1, 0, 0, 0, BC_PLEN)]

def bc_frame(n, fac_item, sdc_item, with_str1=True):
    t = ptr('DMDI') + tag('dlfc', struct.pack('>I', n)) + tag('fac_', fac_item)
    if sdc_item is not None:
        t += tag('sdc_', sdc_item)
    t += tag('robm', b'\x00') + tag('str0', bytes(200))
    if with_str1:
        t += tag('str1', bc_str1(n))
    return af(t, n)

def badcrc():
    # A FAC and an SDC with bad CRCs must not change the multiplex state:
    # frame 2 claims a reserved MSC mode (FAC) and an audio stream 1 (SDC);
    # frame 3 repeats the bad FAC next to a good SDC, whose type 0 must
    # still be read with the MSC mode of the last good FAC.
    bad_ent = [type0(0, 1, [(0, 200), (0, 3 * (BC_PLEN + 3))]),
               type9(1, 1, 0, 0, 0, 3, 0)]
    return [
        bc_frame(0, fac(0, 6, BC_SVC[:1]), sdc(0, bc_good_entities(), 40)),
        bc_frame(1, fac(1, 6, BC_SVC[:1], msc_mode=1, bad_crc=True),
                 sdc(0, bad_ent, 40, bad_crc=True)),
        bc_frame(2, fac(0, 6, BC_SVC[:1], msc_mode=1, bad_crc=True),
                 sdc(0, bc_good_entities(), 40)),
    ]

def reconfig():
    # Frame 1: stream 1 uses packet FEC (type 14 before type 5, so the
    # order matters), so packet mode leaves it alone. Frames 2-3: the FAC
    # counts down to a reconfiguration. Frame 4: the new configuration
    # has no FEC, so packet mode decodes stream 1. Frame 5: a type 0
    # without stream 1 (and after the type 9 for stream 0) drops stream 1,
    # but keeps stream 0.
    fec_ent = [type0(0, 1, [(0, 200), (0, 3 * (BC_PLEN + 3))]),
               type9(0, 0, 0, 1, 2, 3, 0),
               type14(1, 4, 1, BC_PLEN),
               type5_packet(1, 1, 0, 0, 0, BC_PLEN)]
    one_stream = [type9(0, 0, 0, 1, 2, 3, 0), type0(0, 1, [(0, 200)])]
    svc = BC_SVC[:1]
    return [
        bc_frame(0, fac(0, 6, svc), sdc(0, fec_ent, 40)),
        bc_frame(1, fac(1, 6, svc, recon=2), None),
        bc_frame(2, fac(2, 6, svc, recon=1), None),
        bc_frame(3, fac(0, 6, svc, recon=0), sdc(0, bc_good_entities(), 40)),
        bc_frame(4, fac(0, 4, svc), sdc(0, one_stream, 40)),
    ]

def badtag():
    # The last tag item claims 800 bytes but only 2 are there. Wireshark's
    # own TPL dissector throws at it; DRM-DI must still decode the items
    # before it.
    t = ptr('DMDI') + tag('dlfc', b'\0\0\0\1') + tag('fac_', fac(0, 4, BC_SVC[:1]))
    t += tag('robm', b'\x00\x00') + tag('str0', bytes(16))
    t += b'xxxx' + struct.pack('>I', 800 * 8) + b'\0\0'
    return [af(t, 1)]

def sdcmisc():
    # A zero-length type 10 is legal (ES 201 980 6.4.3.11) and must not
    # stop the type 9 and type 5 entities after it from being read.
    ca = entity(2, 0, (1 << 2) | 0b10, b'\xaa\xbb')      # Short Id 1, audio CA
    type10_stop = bytes([(0 << 1) | 1, (10 << 4) | 0])
    ent = [type0(0, 1, [(0, 200), (0, 3 * (BC_PLEN + 3))]), ca, type10_stop,
           type9(0, 0, 3, 0, 0, 0, 0, b'\x12'),
           type5_packet(1, 1, 0, 0, 0, BC_PLEN)]
    svc = [(0x123456, 0, 5, 0, 30)]
    return [bc_frame(0, fac(0, 4, svc), sdc(0, ent, 40))]

def evil_seq():
    # packet length 1, 500 packets of 4 bytes in str3, data unit indicator set
    ent = [type0(0, 0, [(0, 10), (0, 10), (0, 10), (0, 2000)]),
           type5_packet(3, 3, 1, 3, 0, 1)]
    pkts = [pm_packet(1 if i == 0 else 0, 0, 3, i % 8, b'Z', 1, ppi=False) for i in range(500)]
    t = ptr('DMDI') + tag('fac_', fac(0, 15, [(1, 3, 0, 1, 0)])) + tag('sdc_', sdc(0, ent, 30))
    t += tag('str3', b''.join(pkts))
    return [af(t, 1), af(t, 2)]

def evil_reasm():
    plen = 200
    ent = [type0(0, 0, [(0, 10), (0, 3 * 203)]), type5_packet(1, 1, 1, 0, 0, plen)]
    p0 = pm_packet(1, 0, 0, 0, b'A', plen, ppi=True)
    p1 = pm_packet(0, 0, 0, 1, b'B' * 200, plen, ppi=False)
    p2 = pm_packet(0, 1, 0, 2, b'C' * 10, plen, ppi=True)
    t = ptr('DMDI') + tag('fac_', fac(0, 15, [(1, 1, 0, 1, 0)])) + tag('sdc_', sdc(0, ent, 30))
    t += tag('str1', p0 + p1 + p2)
    return [af(t, 1)]

def evil_ci():
    # CI gap inside a data unit: packet with ci=1 missing
    plen = 10
    ent = [type0(0, 0, [(0, 39)]), type5_packet(0, 0, 1, 0, 0, plen)]
    p0 = pm_packet(1, 0, 0, 0, b'a' * 10, plen)
    p2 = pm_packet(0, 0, 0, 2, b'c' * 10, plen)
    p3 = pm_packet(0, 1, 0, 3, b'd' * 5, plen)
    t = ptr('DMDI') + tag('fac_', fac(0, 15, [(1, 0, 0, 1, 0)])) + tag('sdc_', sdc(0, ent, 30))
    t += tag('str0', p0 + p2 + p3)
    return [af(t, 1)]

def rsci_interleave(depth):
    # Two and a half super frames of RSCI. Super frame 1 describes stream 0
    # as audio; from frame 3 on the SDC carries a different multiplex
    # description and no type 9, so stream 0 is no longer described.
    # With long interleaving (depth 0) the MSC data in frame n belongs with
    # the FAC/SDC of frame n-4, so frames 4-6 (dlfc 2-4) still hold audio.
    svc = [(0x123456, 0, 5, 0, 9)]
    old = [type0(0, 1, [(0, 200)]), type9(0, 0, 0, 1, 2, 3, 0)]
    new = [type0(0, 1, [(0, 150)])]
    pk = []
    for n in range(8):
        dlfc = (0xfffffffe + n) & 0xffffffff
        t = ptr('RSCI', 5, 0) + tag('dlfc', struct.pack('>I', dlfc)) + tag('rpro', b'A')
        t += tag('fac_', fac(n % 3, 4, svc, depth=depth))
        if n % 3 == 0:
            t += tag('sdc_', sdc(0, old if n == 0 else new, 40))
        t += tag('robm', b'\x00') + tag('str0', bytes(200))
        pk.append(af(t, n))
    return pk

def rscimisc():
    lat = bytes.fromhex('002F043F92')   # 47 4.24832' N (TS 102 349 rgps example 1)
    gps = bytes([1, 7]) + lat + b'\xff' * 5 + bytes.fromhex('0123DF') + bytes([12, 34, 56]) \
        + struct.pack('>HBB', 2004, 3, 1) + struct.pack('>HH', 0, 0)
    return [af(ptr('RSCI', 6, 0) + tag('dlfc', b'\0\0\0\1') + tag('rpro', b'A'), 1),
            af(ptr('RSCI', 5, 0) + tag('dlfc', b'\0\0\0\2') + tag('rgps', gps), 2),
            af(ptr('RSCI', 5, 0) + tag('dlfc', b'\0\0\0\3') + tag('rdbv', bytes([0x10, 0x80, 0x11])), 3),
            af(ptr('RSCI', 4, 0) + tag('dlfc', b'\0\0\0\4') + tag('rafs', bytes([20, 0xe0, 0, 0, 0, 0])), 4),
            af(ptr('RSCI', 3, 2) + tag('dlfc', b'\0\0\0\5') + tag('rpro', b'A'), 5),
            af(ptr('RSCI', 3, 1) + tag('dlfc', b'\0\0\0\6') + tag('rpro', b'A'), 6)]

def mot_frames(dus, plen, ppf):
    """MDI frames with the data units (packet id, data) in stream 1."""
    packets, ci = [], {0: 0, 1: 0}
    for pid, du in dus:
        pp = pm_split(du, pid, plen, ci[pid])
        ci[pid] = (ci[pid] + len(pp)) % 8
        packets += pp
    fill = pm_packet(1, 1, 2, 0, b'', plen, ppi=True)
    while len(packets) % ppf:
        packets.append(fill)
    svc = [(0x123456, 0, 5, 0, 9)]
    ent = [type0(0, 1, [(0, 200), (0, ppf * (plen + 3))]),
           type9(0, 0, 0, 1, 2, 3, 0),
           type5_packet(1, 1, 1, 0, 0, plen),
           type5_packet(2, 1, 1, 1, 0, plen)]
    pk = []
    for i in range(len(packets) // ppf):
        t = ptr('DMDI') + tag('dlfc', struct.pack('>I', i)) + tag('fac_', fac(i % 3, 5, svc))
        if i % 3 == 0:
            t += tag('sdc_', sdc(i % 16, ent, 60))
        t += tag('robm', b'\x01') + tag('str0', bytes(200))
        t += tag('str1', b''.join(packets[i * ppf:(i + 1) * ppf]))
        pk.append(af(t, i))
    return pk

def mot():
    plen, ppf = 40, 4                       # packet length, packets per frame
    body1 = b''.join(b'Header mode object, line %02d.\n' % i for i in range(8))
    hdr1 = mot_header(len(body1), 1, 0, 'news.txt')
    body1b = b'Same transport id, other packet id.\n' * 2
    body2 = b'Directory mode object body.\n' * 3
    hdr2 = mot_header(len(body2), 1, 0, 'dir \u00e4.txt')
    directory = mot_directory([(0x1236, hdr2)], 40)
    B1 = mot_segments(4, 0x1235, body1, 50)
    H1 = mot_segments(3, 0x1235, hdr1, 50)
    B1b = mot_segments(4, 0x1235, body1b, 40)
    B2 = mot_segments(4, 0x1236, body2, 40)
    D = mot_segments(6, 0x0002, directory, 30)
    assert len(B1) == 5 and len(B1b) == 2 and len(D) >= 2
    dus = [(0, B1[3]), (0, B1[4]), (0, H1[0]), (0, B1[0]), (0, B1[1]),
           (1, B1b[0]), (0, B1[2]), (1, B1b[1]),
           (0, H1[0])] + [(0, d) for d in B1] + \
          [(0, d) for d in B2] + [(0, d) for d in D] + [(0, d) for d in B2]
    pk = mot_frames(dus, plen, ppf)
    # tshark -z follow,mot,raw,TID: header lines, then body lines after a tab
    MOT_EXPECT[0x1235] = [hdr1.hex(), '\t' + body1.hex(), '\t' + body1b.hex()]
    MOT_EXPECT[0x1236] = [hdr2.hex(), '\t' + body2.hex()]
    MOT_EXPECT[0x0002] = ['\t' + directory.hex()]
    return pk

MOT_FILES = {}

def mot_repeat():
    def rep(dgs):
        return [(0, d) for d in dgs for _ in range(3)]
    def text(what, n):
        return b''.join(b'%02d %s\n' % (i, what) for i in range(n))
    size = 50
    missed, whole = text(b'Start missed', 9), text(b'Complete object', 9)
    # the same length, so that only the contents tell their segments apart
    first, second = text(b'The id is used by first', 9), text(b'The id is used by other', 9)
    cut = text(b'Cut off by the end', 12)
    dus = rep(mot_segments(4, 0x2001, missed, size)[-2:])
    for tid, body, name in [(0x2002, whole, 'whole.txt'), (0x2003, first, 'first.txt'),
                            (0x2003, second, 'second.txt')]:
        dus += rep(mot_segments(3, tid, mot_header(len(body), 1, 0, name), size))
        dus += rep(mot_segments(4, tid, body, size))
        MOT_FILES[name] = body
    dus += rep(mot_segments(3, 0x2004, mot_header(len(cut), 1, 0, 'cut.txt'), size))
    dus += rep(mot_segments(4, 0x2004, cut, size)[:3])
    MOT_FILES['cut.incomplete.txt'] = cut[:3 * size]
    return mot_frames(dus, 80, 4)

def mot_image():
    def par(pid, data):
        pli = {0: 0, 1: 1, 4: 2}.get(len(data), 3)
        return bytes([pli << 6 | pid]) + (bytes([len(data)]) if pli == 3 else b'') + data
    def when(mjd, h, m, sms=None):
        v = 1 << 31 | mjd << 14 | h << 6 | m
        if sms is None:
            return struct.pack('>I', v)
        return struct.pack('>IH', v | 0x800, sms[0] << 10 | sms[1])
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + \
            struct.pack('>I', zlib.crc32(kind + data))
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 5, 3, 8, 0, 0, 0, 0)) + \
        chunk(b'IDAT', zlib.compress(b'\0abcde' * 3)) + chunk(b'IEND', b'')
    # MJD 61397 is 2026-12-23
    params = par(0x05, when(61397, 7, 47, (12, 345))) + par(0x04, when(61397, 23, 59)) + \
        par(0x06, b'\x22') + par(0x07, struct.pack('>I', 605)) + par(0x09, b'\x43') + \
        par(0x0a, b'\x05') + par(0x0d, b'\1\2\3\4') + par(0x01, b'\0') + \
        par(0x10, b'image/png') + par(0x25, b'\x02\x07') + par(0x26, b'Weather') + \
        par(0x27, b'http://example.com/') + par(0x29, b'\1') + par(0x3e, b'\xaa\xbb')
    # the last marker segment says it is far longer than the file
    broken = b'\xff\xd8\xff\xe0\x00\x10JFIF\0\1\2\1\0\x48\0\x48\0\0' + \
        b'\xff\xdb\x40\x00' + bytes(9)
    late = bytes(range(130))
    dus = []
    for tid, hdr, body in [
            (0x3001, mot_header(len(png), 0, 0, 'five_by_three', params), png),
            (0x3002, mot_header(len(broken), 2, 1, 'broken.jpg', par(0x05, bytes(4)) +
                                par(0x09, when(0x1ffff, 23, 59))), broken),
            (0x3003, mot_header(64, 7, 0, 'guide', par(0x25, when(61397, 0, 0))), late[:64]),
            (0x3004, mot_header(len(late), 2, 1, 'late.jpg'), late)]:
        dus += [(0, d) for d in mot_segments(3, tid, hdr, 400)]
        dus += [(0, d) for d in mot_segments(4, tid, body, 40)]
    # late.jpg has segments 0 to 3; the capture ends with a repeat of 2
    dus = dus[:-1] + [dus[-2]]
    return mot_frames(dus, 80, 4)

if __name__ == '__main__':
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, fn in [('normal', normal), ('modee', modee), ('evil_seq', evil_seq),
                     ('evil_reasm', evil_reasm), ('evil_ci', evil_ci),
                     ('badcrc', badcrc), ('reconfig', reconfig), ('badtag', badtag),
                     ('sdcmisc', sdcmisc),
                     ('rsci_long', lambda: rsci_interleave(0)),
                     ('rsci_short', lambda: rsci_interleave(1)),
                     ('rscimisc', rscimisc), ('mot', mot),
                     ('mot_repeat', mot_repeat), ('mot_image', mot_image)]:
        pcap(os.path.join(out, name + '.pcap'), fn())
    for tid, lines in MOT_EXPECT.items():
        with open(os.path.join(out, 'mot_%u.expect' % tid), 'w') as f:
            f.write(''.join(l + '\n' for l in sorted(lines)))
    os.makedirs(os.path.join(out, 'export'), exist_ok=True)
    for name, data in MOT_FILES.items():
        with open(os.path.join(out, 'export', name), 'wb') as f:
            f.write(data)
