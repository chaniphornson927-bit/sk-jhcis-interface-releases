"""RemoteDesk host: shares this computer's screen and accepts mouse/keyboard
input from an authorised viewer.

    python host.py --server ws://RELAY_IP:8080
    python host.py --server wss://relay.example.com --password MySecret --fps 15

Every connection needs the password. By default the person at this computer
must also click/answer "Allow" before the session starts (--no-confirm turns
that off for unattended access to your own machine).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import io
import json
import secrets
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import aiohttp
import mss
from PIL import Image

ID_FILE = Path.home() / ".remotedesk_id"


# ------------------------------------------------------------------ screen grab
class ScreenGrabber:
    """Captures the primary monitor as JPEG. Runs in one worker thread because
    mss objects must stay on the thread that created them."""

    def __init__(self, scale: float, quality: int):
        self.scale = scale
        self.quality = quality
        self._local = threading.local()
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.monitor = self.executor.submit(lambda: dict(self._sct().monitors[1])).result()

    def _sct(self):
        if not hasattr(self._local, "sct"):
            self._local.sct = getattr(mss, "MSS", mss.mss)()
        return self._local.sct

    def grab(self, last_digest: bytes | None) -> tuple[bytes | None, bytes]:
        """Return (jpeg or None if unchanged, digest of raw pixels)."""
        shot = self._sct().grab(self.monitor)
        digest = hashlib.blake2b(shot.bgra, digest_size=16).digest()
        if digest == last_digest:
            return None, digest
        img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
        if self.scale != 1.0:
            img = img.resize((max(1, int(img.width * self.scale)),
                              max(1, int(img.height * self.scale))), Image.BILINEAR)
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=self.quality)
        return buf.getvalue(), digest


# ------------------------------------------------------------------------ input
class InputController:
    def __init__(self, monitor: dict):
        from pynput.keyboard import Controller as KeyboardController, Key, KeyCode
        from pynput.mouse import Button, Controller as MouseController

        self.mon = monitor
        self.mouse = MouseController()
        self.keyboard = KeyboardController()
        self.KeyCode = KeyCode
        self.buttons = {0: Button.left, 1: Button.middle, 2: Button.right}
        self.pressed: dict[str, object] = {}   # browser e.code -> pynput key
        self._xdisplay = None
        if sys.platform.startswith("linux"):
            try:
                import Xlib.display
                self._xdisplay = Xlib.display.Display()
            except Exception:
                pass
        k = Key
        self.special = {
            "Enter": k.enter, "Backspace": k.backspace, "Tab": k.tab, "Escape": k.esc,
            " ": k.space, "Delete": k.delete, "Home": k.home, "End": k.end,
            "PageUp": k.page_up, "PageDown": k.page_down, "ArrowUp": k.up,
            "ArrowDown": k.down, "ArrowLeft": k.left, "ArrowRight": k.right,
            "Shift": k.shift, "Control": k.ctrl, "Alt": k.alt, "Meta": k.cmd,
            "CapsLock": k.caps_lock, "AltGraph": getattr(k, "alt_gr", k.alt),
            **{f"F{i}": getattr(k, f"f{i}") for i in range(1, 13)},
        }
        for name in ("insert", "menu", "num_lock", "print_screen", "scroll_lock", "pause"):
            if hasattr(k, name):
                js = {"insert": "Insert", "menu": "ContextMenu", "num_lock": "NumLock",
                      "print_screen": "PrintScreen", "scroll_lock": "ScrollLock",
                      "pause": "Pause"}[name]
                self.special[js] = getattr(k, name)

    def _xy(self, ev: dict) -> tuple[int, int]:
        x = min(max(float(ev["x"]), 0.0), 1.0)
        y = min(max(float(ev["y"]), 0.0), 1.0)
        return (self.mon["left"] + round(x * (self.mon["width"] - 1)),
                self.mon["top"] + round(y * (self.mon["height"] - 1)))

    def _key(self, ev: dict):
        key = ev.get("key", "")
        if key in self.special:
            return self.special[key]
        if len(key) == 1:
            if self._xdisplay is not None:
                # On X11 send printable keys through XTest (like a real
                # keyboard). pynput's default XSendEvent path is ignored by
                # some programs, e.g. xterm and many terminal emulators.
                keysym = ord(key) if ord(key) < 0x100 else 0x01000000 + ord(key)
                if self._xdisplay.keysym_to_keycode(keysym):
                    return self.KeyCode.from_vk(keysym)
            return self.KeyCode.from_char(key)
        return None

    def handle(self, ev: dict) -> None:
        t = ev.get("t")
        if t == "move":
            self.mouse.position = self._xy(ev)
        elif t in ("down", "up"):
            self.mouse.position = self._xy(ev)
            btn = self.buttons.get(int(ev.get("b", 0)))
            if btn:
                (self.mouse.press if t == "down" else self.mouse.release)(btn)
        elif t == "wheel":
            dy = -int(max(-10, min(10, float(ev.get("dy", 0)))))
            dx = int(max(-10, min(10, float(ev.get("dx", 0)))))
            self.mouse.scroll(dx, dy)
        elif t == "kd":
            key = self._key(ev)
            if key is not None:
                self.pressed[ev.get("code", "")] = key
                self.keyboard.press(key)
        elif t == "ku":
            key = self.pressed.pop(ev.get("code", ""), None) or self._key(ev)
            if key is not None:
                self.keyboard.release(key)
        elif t == "type":
            self.keyboard.type(str(ev.get("text", ""))[:2000])

    def release_all(self) -> None:
        for key in list(self.pressed.values()):
            try:
                self.keyboard.release(key)
            except Exception:
                pass
        self.pressed.clear()


# ------------------------------------------------------------------ confirmation
def ask_permission(peer: str) -> bool:
    """Ask the local user to allow a connection. Uses a GUI dialog when
    possible, otherwise the console."""
    question = f"Remote connection request from {peer}.\nAllow this computer to be viewed and controlled?"
    try:
        import tkinter
        from tkinter import messagebox

        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        answer = messagebox.askyesno("RemoteDesk", question, parent=root)
        root.destroy()
        return bool(answer)
    except Exception:
        try:
            return input(f"\n{question} [y/N]: ").strip().lower() in ("y", "yes")
        except EOFError:
            return False


# -------------------------------------------------------------------------- main
class HostApp:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.password = args.password or "".join(
            secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
        self.grabber = ScreenGrabber(args.scale, args.quality)
        self.input = InputController(self.grabber.monitor)
        self.stream_task: asyncio.Task | None = None
        self.auth_task: asyncio.Task | None = None
        self.pending_rid: str | None = None

    def screen_info(self) -> dict:
        m = self.grabber.monitor
        return {"width": m["width"], "height": m["height"]}

    async def stream(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        loop = asyncio.get_running_loop()
        interval = 1.0 / self.args.fps
        digest = None
        last_sent = 0.0
        while not ws.closed:
            started = time.monotonic()
            # Re-send an unchanged frame every 2 s so a lost frame heals itself.
            force = started - last_sent > 2.0
            frame, digest = await loop.run_in_executor(
                self.grabber.executor, self.grabber.grab, None if force else digest)
            if frame is not None:
                await ws.send_bytes(frame)
                last_sent = time.monotonic()
            await asyncio.sleep(max(0.0, interval - (time.monotonic() - started)))

    def stop_session(self) -> None:
        if self.stream_task:
            self.stream_task.cancel()
            self.stream_task = None
        self.input.release_all()

    async def authorise(self, ws, data: dict) -> None:
        rid, peer = data["rid"], data.get("peer", "?")
        self.pending_rid = rid
        if not hmac.compare_digest(str(data.get("password", "")).encode(), self.password.encode()):
            print(f"[!] Rejected {peer}: wrong password")
            await ws.send_json({"type": "auth_result", "rid": rid, "ok": False, "reason": "bad_password"})
            return
        if self.args.no_confirm:
            allowed = True
        else:
            allowed = await asyncio.get_running_loop().run_in_executor(None, ask_permission, peer)
        if self.pending_rid != rid:   # viewer gave up while we were asking
            return
        self.pending_rid = None
        if not allowed:
            print(f"[!] Denied {peer}")
            await ws.send_json({"type": "auth_result", "rid": rid, "ok": False, "reason": "denied"})
            return
        print(f"[+] Session started with {peer}  (viewer can now see and control this screen)")
        await ws.send_json({"type": "auth_result", "rid": rid, "ok": True, "screen": self.screen_info()})
        self.stop_session()
        self.stream_task = asyncio.create_task(self.stream(ws))

    async def run_once(self) -> None:
        url = self.args.server.rstrip("/") + "/ws/host"
        preferred = ID_FILE.read_text().strip() if ID_FILE.exists() else None
        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(url, heartbeat=20, max_msg_size=0) as ws:
                await ws.send_json({"type": "register", "preferred_id": preferred})
                async for msg in ws:
                    if msg.type != aiohttp.WSMsgType.TEXT:
                        continue
                    data = json.loads(msg.data)
                    kind = data.get("type")
                    if kind == "registered":
                        ID_FILE.write_text(data["id"])
                        pretty = f"{data['id'][:3]} {data['id'][3:6]} {data['id'][6:]}"
                        print("=" * 44)
                        print(f"  RemoteDesk is ready")
                        print(f"  Your ID   : {pretty}")
                        print(f"  Password  : {self.password}")
                        print("=" * 44)
                        print("Give the ID and password only to people you trust. Ctrl+C to stop.")
                    elif kind == "auth_request":
                        self.auth_task = asyncio.create_task(self.authorise(ws, data))
                    elif kind == "auth_cancel":
                        if self.pending_rid == data.get("rid"):
                            self.pending_rid = None
                    elif kind == "session_end":
                        print("[-] Session ended")
                        self.stop_session()
                    elif kind == "input" and self.stream_task is not None:
                        for ev in data.get("events", []):
                            try:
                                self.input.handle(ev)
                            except Exception as exc:  # bad event must not kill the host
                                print(f"[!] input error: {exc}")
        self.stop_session()

    async def run(self) -> None:
        while True:
            try:
                await self.run_once()
                print("[!] Disconnected from relay server")
            except aiohttp.ClientError as exc:
                print(f"[!] Cannot reach relay server: {exc}")
            self.stop_session()
            await asyncio.sleep(3)
            print("Reconnecting ...")


def main() -> None:
    parser = argparse.ArgumentParser(description="RemoteDesk host")
    parser.add_argument("--server", default="ws://127.0.0.1:8080", help="relay URL, ws:// or wss://")
    parser.add_argument("--password", help="fixed password (default: random each start)")
    parser.add_argument("--fps", type=float, default=12)
    parser.add_argument("--scale", type=float, default=1.0, help="image scale, e.g. 0.75 to save bandwidth")
    parser.add_argument("--quality", type=int, default=60, help="JPEG quality 1-95")
    parser.add_argument("--no-confirm", action="store_true",
                        help="do not ask the local user to allow each session (unattended access)")
    args = parser.parse_args()
    if args.no_confirm and not args.password:
        sys.exit("--no-confirm requires --password with a strong password")
    try:
        asyncio.run(HostApp(args).run())
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
