#!/usr/bin/env python3
"""
Kwikr Desktop Companion (Zero-Dependency Single-File RFB 3.8 over WebSocket)
Connect directly from Kwikr's VNC tab using: ws://<your-ip>:5908

Usage:
  python3 kwikr-companion.py --host 0.0.0.0 --port 5908 --password "" --fps 8
  python3 kwikr-companion.py --host 127.0.0.1 --port 5908 --password demo --demo

SPDX-License-Identifier: GPL-3.0-or-later
"""
import argparse
import base64
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

# ---------------- Pure-Python Standard DES for VNC Auth ----------------
DES_IP = [
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
]
DES_FP = [
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
]
DES_E = [
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1
]
DES_P = [
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
]
DES_PC1 = [
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4
]
DES_PC2 = [
    14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
]
DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
DES_S = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
]

def _bget(data, pos1):
    i = pos1 - 1
    return (data[i >> 3] >> (7 - (i & 7))) & 1

def _perm(src, table):
    out = bytearray(len(table) >> 3)
    for i, pos in enumerate(table):
        if _bget(src, pos):
            out[i >> 3] |= 1 << (7 - (i & 7))
    return bytes(out)

def _rev8(b):
    r = 0
    for i in range(8):
        r = (r << 1) | ((b >> i) & 1)
    return r

def _des_subkeys(key8):
    pc1 = _perm(key8, DES_PC1)
    c = ((pc1[0] << 20) | (pc1[1] << 12) | (pc1[2] << 4) | (pc1[3] >> 4)) & 0x0FFFFFFF
    d = (((pc1[3] & 0x0F) << 24) | (pc1[4] << 16) | (pc1[5] << 8) | pc1[6]) & 0x0FFFFFFF
    ks = []
    for sh in DES_SHIFTS:
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFFFFFF
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFFFFFF
        cd = bytes([
            (c >> 20) & 0xFF, (c >> 12) & 0xFF, (c >> 4) & 0xFF,
            ((c & 0x0F) << 4) | ((d >> 24) & 0x0F),
            (d >> 16) & 0xFF, (d >> 8) & 0xFF, d & 0xFF
        ])
        ks.append(_perm(cd, DES_PC2))
    return ks

def _des_block(block8, subkeys):
    ip = _perm(block8, DES_IP)
    l, r = bytearray(ip[:4]), bytearray(ip[4:])
    for k in subkeys:
        er = _perm(r, DES_E)
        x = bytes(a ^ b for a, b in zip(er, k))
        s_out = bytearray(4)
        for s in range(8):
            bp = s * 6
            v = 0
            for b in range(6):
                v = (v << 1) | _bget(x, bp + b + 1)
            row = ((v & 0x20) >> 4) | (v & 0x01)
            col = (v >> 1) & 0x0F
            nib = DES_S[s][(row << 4) | col]
            if (s & 1) == 0:
                s_out[s >> 1] = nib << 4
            else:
                s_out[s >> 1] |= nib
        p = _perm(s_out, DES_P)
        nxt = bytearray(a ^ b for a, b in zip(l, p))
        l, r = r, nxt
    return _perm(bytes(r + l), DES_FP)

def vnc_des_challenge(password: str, challenge16: bytes) -> bytes:
    pw = password.encode("utf-8")
    key = bytes(_rev8(pw[i] if i < len(pw) else 0) for i in range(8))
    ks = _des_subkeys(key)
    return _des_block(challenge16[:8], ks) + _des_block(challenge16[8:16], ks)

# ---------------- Minimal RFC 6455 WebSocket Transport ----------------
class WsConn:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.lock = threading.Lock()
        self.buf = bytearray()
        self.closed = False

    def recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if self.closed:
                raise ConnectionError("closed")
            chunk = self.sock.recv(65536)
            if not chunk:
                self.closed = True
                raise ConnectionError("eof")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv_ws_message(self) -> bytes:
        while True:
            hdr = self.recv_exact(2)
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self.recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self.recv_exact(8))[0]
            mask = self.recv_exact(4) if masked else None
            payload = bytearray(self.recv_exact(length))
            if masked and mask:
                for i in range(length):
                    payload[i] ^= mask[i & 3]
            if opcode == 0x8:
                self.closed = True
                raise ConnectionError("ws close")
            if opcode == 0x9:
                self._send_frame(0xA, bytes(payload))
                continue
            if opcode in (0x1, 0x2):
                return bytes(payload)

    def _send_frame(self, opcode: int, data: bytes):
        ln = len(data)
        if ln < 126:
            hdr = bytes([0x80 | opcode, ln])
        elif ln < 65536:
            hdr = struct.pack("!BBH", 0x80 | opcode, 126, ln)
        else:
            hdr = struct.pack("!BBQ", 0x80 | opcode, 127, ln)
        with self.lock:
            if not self.closed:
                self.sock.sendall(hdr + data)

    def send_binary(self, data: bytes):
        self._send_frame(0x2, data)

# ---------------- Frame Capture (graceful fallback) ----------------
def make_demo_frame(w: int, h: int, tick: int) -> bytes:
    buf = bytearray(w * h * 4)
    bx = (tick * 14) % max(1, w - 60)
    by = (tick * 6) % max(1, h - 40)
    for y in range(h):
        g = 110 + (y * 90) // max(1, h)
        row_off = y * w * 4
        for x in range(w):
            i = row_off + x * 4
            if bx <= x < bx + 60 and by <= y < by + 40:
                buf[i] = 251; buf[i+1] = 191; buf[i+2] = 36; buf[i+3] = 255
            else:
                buf[i] = 16 + (x * 40) // max(1, w)
                buf[i+1] = g
                buf[i+2] = 215
                buf[i+3] = 255
    return bytes(buf)

def capture_screen(demo: bool, tick: int):
    if demo:
        return 320, 180, make_demo_frame(320, 180, tick)
    try:
        import mss  # optional accelerator
        with mss.mss() as sct:
            mon = sct.monitors[1]
            img = sct.grab(mon)
            # BGRA -> RGBA
            raw = bytearray(img.raw)
            raw[0::4], raw[2::4] = raw[2::4], raw[0::4]
            return img.width, img.height, bytes(raw)
    except Exception:
        pass
    try:
        from PIL import ImageGrab  # optional accelerator
        im = ImageGrab.grab().convert("RGBA")
        if im.width > 1280:
            nh = int(im.height * 1280 / im.width)
            im = im.resize((1280, nh))
        return im.width, im.height, im.tobytes()
    except Exception:
        return 320, 180, make_demo_frame(320, 180, tick)

def inject_pointer(x: int, y: int, mask: int, demo: bool):
    if demo:
        return
    if sys.platform.startswith("linux") and shutil.which("xdotool"):
        try:
            subprocess.Popen(["xdotool", "mousemove", str(x), str(y)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if mask & 1:
                subprocess.Popen(["xdotool", "click", "1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

import json
import urllib.parse

# ---------------- OS-Level Desktop Laser Overlay (Tkinter, graceful headless fallback) ----------------
class OsLaserOverlay:
    def __init__(self):
        self._lock = threading.Lock()
        self._state = {"x": 0.5, "y": 0.5, "ts": 0.0, "name": ""}
        self._started = False

    def ensure_started(self):
        with self._lock:
            if self._started:
                return
            self._started = True
        t = threading.Thread(target=self._run_tk, daemon=True)
        t.start()

    def update(self, x: float, y: float, name: str = ""):
        self.ensure_started()
        with self._lock:
            self._state["x"] = max(0.0, min(1.0, float(x)))
            self._state["y"] = max(0.0, min(1.0, float(y)))
            self._state["name"] = str(name or "")[:24]
            self._state["ts"] = time.time()

    def _run_tk(self):
        try:
            import tkinter as tk
            root = tk.Tk()
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            try:
                root.attributes("-alpha", 0.88)
            except Exception:
                pass
            size = 28
            canvas = tk.Canvas(root, width=size, height=size, highlightthickness=0, bg="#F43F5E")
            canvas.pack()
            canvas.create_oval(2, 2, size - 2, size - 2, fill="#F43F5E", outline="#FFFFFF", width=2)
            sw = root.winfo_screenwidth()
            sh = root.winfo_screenheight()
            root.withdraw()
            # Exclude floating OS laser dot from screen capture so the remote helper cannot see it
            try:
                root.update_idletasks()
                if sys.platform == "win32":
                    import ctypes
                    hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
                    WDA_EXCLUDEFROMCAPTURE = 0x00000011
                    ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
                    GWL_EXSTYLE = -20
                    WS_EX_LAYERED = 0x00080000
                    WS_EX_TRANSPARENT = 0x00000020
                    style = ctypes.windll.user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
                    ctypes.windll.user32.SetWindowLongW(hwnd, GWL_EXSTYLE, style | WS_EX_LAYERED | WS_EX_TRANSPARENT)
                elif sys.platform == "darwin":
                    from AppKit import NSApp, NSWindowSharingNone  # type: ignore
                    for w in NSApp.windows():
                        w.setSharingType_(NSWindowSharingNone)
            except Exception:
                pass
            visible = [False]

            def tick():
                with self._lock:
                    ts = self._state["ts"]
                    px = int(self._state["x"] * sw) - size // 2
                    py = int(self._state["y"] * sh) - size // 2
                if time.time() - ts < 1.1:
                    root.geometry(f"{size}x{size}+{max(0, px)}+{max(0, py)}")
                    if not visible[0]:
                        root.deiconify()
                        visible[0] = True
                elif visible[0]:
                    root.withdraw()
                    visible[0] = False
                root.after(20, tick)

            root.after(20, tick)
            root.mainloop()
        except Exception:
            # Headless environment or missing tkinter: silently skip GUI overlay
            pass

_OS_LASER = OsLaserOverlay()

def handle_laser_bridge(sock: socket.socket, rest: bytes, ws_key: str):
    accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    sock.sendall(
        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
    )
    ws = WsConn(sock)
    if rest:
        ws.buf.extend(rest)
    try:
        while not ws.closed:
            raw = ws.recv_ws_message()
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict) and "x" in obj and "y" in obj:
                    _OS_LASER.update(obj["x"], obj["y"], obj.get("name", ""))
            except Exception:
                pass
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass

def _pump_ws_to_tcp(ws: WsConn, remote: socket.socket):
    try:
        while not ws.closed:
            data = ws.recv_ws_message()
            if data:
                remote.sendall(data)
    except Exception:
        pass
    finally:
        ws.closed = True
        try:
            remote.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            remote.close()
        except Exception:
            pass

def _pump_tcp_to_ws(remote: socket.socket, ws: WsConn):
    try:
        while not ws.closed:
            data = remote.recv(32768)
            if not data:
                break
            ws.send_binary(data)
    except Exception:
        pass
    finally:
        ws.closed = True
        try:
            ws.sock.close()
        except Exception:
            pass

def handle_tcp_bridge(sock: socket.socket, rest: bytes, ws_key: str, query_str: str):
    qs = urllib.parse.parse_qs(query_str)
    host = (qs.get("host", [""])[0] or "").strip()
    try:
        port = int(qs.get("port", ["22"])[0])
    except ValueError:
        port = 0
    if not host or port < 1 or port > 65535:
        body = b'{"error":"Invalid host or port"}'
        sock.sendall(
            b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        return
    try:
        remote = socket.create_connection((host, port), timeout=6)
        remote.settimeout(None)
    except Exception as exc:
        body = f'{{"error":"Cannot reach {host}:{port} ({exc})"}}'.encode("utf-8", "replace")
        sock.sendall(
            b"HTTP/1.1 502 Bad Gateway\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        return
    accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    sock.sendall(
        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
    )
    ws = WsConn(sock)
    if rest:
        ws.buf.extend(rest)
    t1 = threading.Thread(target=_pump_ws_to_tcp, args=(ws, remote), daemon=True)
    t2 = threading.Thread(target=_pump_tcp_to_ws, args=(remote, ws), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

def handle_client(sock: socket.socket, password: str, fps: int, demo: bool):
    try:
        raw_req = b""
        while b"\r\n\r\n" not in raw_req:
            c = sock.recv(4096)
            if not c:
                return
            raw_req += c
        hdr_part, rest = raw_req.split(b"\r\n\r\n", 1)
        lines = hdr_part.decode("latin-1").split("\r\n")
        req_path = "/"
        if lines:
            parts = lines[0].split()
            if len(parts) >= 2:
                req_path = parts[1]
        parsed = urllib.parse.urlsplit(req_path)
        ws_key = ""
        for line in lines[1:]:
            if line.lower().startswith("sec-websocket-key:"):
                ws_key = line.split(":", 1)[1].strip()
        if not ws_key:
            body = b'{"error":"Expected WebSocket upgrade"}'
            sock.sendall(
                b"HTTP/1.1 426 Upgrade Required\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            return

        if parsed.path == "/tcp":
            handle_tcp_bridge(sock, rest, ws_key, parsed.query)
            return
        if parsed.path == "/laser":
            handle_laser_bridge(sock, rest, ws_key)
            return

        accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        sock.sendall(
            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
        )
        ws = WsConn(sock)
        if rest:
            ws.buf.extend(rest)

        rx = bytearray()
        def read_rfb(n: int) -> bytes:
            while len(rx) < n:
                rx.extend(ws.recv_ws_message())
            out = bytes(rx[:n])
            del rx[:n]
            return out

        ws.send_binary(b"RFB 003.008\n")
        _cli_ver = read_rfb(12)
        if password:
            ws.send_binary(bytes([1, 2]))  # VNC Auth
            chosen = read_rfb(1)[0]
            if chosen != 2:
                return
            chal = os.urandom(16)
            ws.send_binary(chal)
            resp = read_rfb(16)
            ok = resp == vnc_des_challenge(password, chal)
            ws.send_binary(struct.pack("!I", 0 if ok else 1))
            if not ok:
                return
        else:
            ws.send_binary(bytes([1, 1]))  # None
            _chosen = read_rfb(1)
            ws.send_binary(struct.pack("!I", 0))

        _shared = read_rfb(1)
        w, h, first_raw = capture_screen(demo, 0)
        name = b"Kwikr Companion Desktop"
        pf = struct.pack("!BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 0, 8, 16)
        ws.send_binary(struct.pack("!HH", w, h) + pf + struct.pack("!I", len(name)) + name)

        tick = 1
        interval = 1.0 / max(1, min(20, fps))
        last_sent = 0.0
        while not ws.closed:
            t = read_rfb(1)[0]
            if t == 0:
                read_rfb(19)
            elif t == 2:
                hdr = read_rfb(3)
                n_enc = struct.unpack("!H", hdr[1:3])[0]
                read_rfb(n_enc * 4)
            elif t == 3:
                req = read_rfb(9)
                inc = req[0]
                now = time.time()
                if inc and now - last_sent < interval:
                    time.sleep(max(0.0, interval - (now - last_sent)))
                fw, fh, raw = (w, h, first_raw) if tick == 1 else capture_screen(demo, tick)
                tick += 1
                last_sent = time.time()
                pkt = struct.pack("!BBHHHHHi", 0, 0, 1, 0, 0, fw, fh, 0) + raw
                ws.send_binary(pkt)
            elif t == 4:
                read_rfb(7)
            elif t == 5:
                p = read_rfb(5)
                mask, px, py = struct.unpack("!BHH", p)
                inject_pointer(px, py, mask, demo)
            elif t == 6:
                hdr = read_rfb(7)
                cl = struct.unpack("!I", hdr[3:7])[0]
                read_rfb(cl)
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass

def main():
    ap = argparse.ArgumentParser(description="Kwikr Desktop Companion (RFB over WebSocket)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5908)
    ap.add_argument("--password", default="")
    ap.add_argument("--fps", type=int, default=8)
    ap.add_argument("--demo", action="store_true", help="Serve procedural test frames without desktop capture")
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(8)
    print(f"Kwikr Companion listening at ws://{args.host}:{args.port} (demo={args.demo})", flush=True)
    print(f"  VNC (RFB):       ws://{args.host}:{args.port}", flush=True)
    print(f"  OS Laser HUD:    ws://{args.host}:{args.port}/laser", flush=True)
    print(f"  LAN TCP Gateway: ws://{args.host}:{args.port}/tcp?host=<lan-ip>&port=22", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client, args=(conn, args.password, args.fps, args.demo), daemon=True).start()

if __name__ == "__main__":
    main()
