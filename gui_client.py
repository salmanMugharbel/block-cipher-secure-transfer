#!/usr/bin/env python3
"""
Secure Transfer CLIENT - graphical interface (Tkinter, standard library only).

    python gui_client.py

Connect to the server, type a message or pick a file, and watch the log:
green = plaintext, orange = what actually travels over the network
(nonce, AAD header, ciphertext, authentication tag).

--auto / --screenshot are used by tools/capture_evidence.py to produce
screenshots automatically.
"""
from __future__ import annotations

import argparse
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk
from tkinter.scrolledtext import ScrolledText

from securechat.client_core import DEFAULT_CLIENT_KEYS, SecureClient, ServerRejected, format_event
from securechat.crypto_engine import parse_suites

BASE_DIR = Path(__file__).resolve().parent

TAG_COLORS = {
    "head": "#ffffff", "plain": "#7ee787", "cipher": "#f0a33a",
    "info": "#9aa7b8", "ok": "#3fd16b", "error": "#ff6b6b",
}


def _dpi_aware() -> None:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


class App:
    def __init__(self, root: tk.Tk, args):
        self.root, self.args = root, args
        self.q: queue.Queue = queue.Queue()
        self.client: SecureClient | None = None
        self.busy = False

        root.title("Secure Transfer Client - AES-256-GCM block cipher")
        root.geometry("1100x760+40+40")
        root.minsize(800, 560)
        style = ttk.Style()
        try:
            style.theme_use("vista" if sys.platform == "win32" else "clam")
        except tk.TclError:
            pass

        # --- connection -------------------------------------------------
        conn = ttk.LabelFrame(root, text=" 1. Connect to server ", padding=8)
        conn.pack(fill="x", padx=10, pady=(10, 4))
        self.host = tk.StringVar(value=args.host)
        self.port = tk.StringVar(value=str(args.port))
        self.keyfile = tk.StringVar(value=str(args.server_key))
        ttk.Label(conn, text="Host").grid(row=0, column=0, sticky="w")
        ttk.Entry(conn, textvariable=self.host, width=16).grid(row=0, column=1, padx=4)
        ttk.Label(conn, text="Port").grid(row=0, column=2, sticky="w")
        ttk.Entry(conn, textvariable=self.port, width=7).grid(row=0, column=3, padx=4)
        ttk.Label(conn, text="Pinned server key").grid(row=0, column=4, sticky="w", padx=(10, 0))
        ttk.Entry(conn, textvariable=self.keyfile, width=46).grid(row=0, column=5, padx=4, sticky="ew")
        ttk.Button(conn, text="...", width=3, command=self.pick_key).grid(row=0, column=6)
        self.btn_connect = ttk.Button(conn, text="Connect", command=self.toggle_connect)
        self.btn_connect.grid(row=0, column=7, padx=(10, 0))
        conn.columnconfigure(5, weight=1)
        self.fp = tk.StringVar(value="Not connected")
        ttk.Label(conn, textvariable=self.fp, foreground="#555").grid(
            row=1, column=0, columnspan=8, sticky="w", pady=(6, 0))

        # --- send ----------------------------------------------------------
        send = ttk.LabelFrame(root, text=" 2. Send data (encrypted on this machine before sending) ",
                              padding=8)
        send.pack(fill="x", padx=10, pady=4)
        self.msg = tk.Text(send, height=4, wrap="word", font=("Segoe UI", 10))
        self.msg.grid(row=0, column=0, rowspan=3, sticky="nsew")
        self.msg.insert("1.0", "Hello server! This confidential message is protected with AES-256-GCM.")
        self.btn_send = ttk.Button(send, text="Send message", command=self.send_message)
        self.btn_file = ttk.Button(send, text="Send file...", command=self.send_file)
        self.btn_replay = ttk.Button(send, text="Replay last frame (attack)", command=self.replay)
        self.btn_send.grid(row=0, column=1, padx=(8, 0), sticky="ew")
        self.btn_file.grid(row=1, column=1, padx=(8, 0), pady=4, sticky="ew")
        self.btn_replay.grid(row=2, column=1, padx=(8, 0), sticky="ew")
        self.tamper = tk.BooleanVar(value=False)
        ttk.Checkbutton(send, text="Tamper: flip 1 ciphertext bit in transit (integrity test)",
                        variable=self.tamper).grid(row=3, column=0, sticky="w", pady=(6, 0))
        send.columnconfigure(0, weight=1)

        # --- log -----------------------------------------------------------
        logf = ttk.LabelFrame(root, text=" 3. What happens to the data ", padding=6)
        logf.pack(fill="both", expand=True, padx=10, pady=(4, 4))
        self.log = ScrolledText(logf, font=("Consolas", 9), bg="#0d1117", fg="#c9d1d9",
                                insertbackground="#c9d1d9", wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True)
        for tag, col in TAG_COLORS.items():
            self.log.tag_configure(tag, foreground=col)
        self.log.tag_configure("head", font=("Consolas", 9, "bold"), foreground=TAG_COLORS["head"])
        legend = ttk.Frame(logf)
        legend.pack(fill="x", pady=(4, 0))
        for text, col in (("plaintext", "plain"), ("on the wire (nonce/ciphertext/tag)", "cipher"),
                          ("verified", "ok"), ("rejected / error", "error")):
            tk.Label(legend, text="■ " + text, fg=TAG_COLORS[col], bg="#0d1117",
                     font=("Segoe UI", 9)).pack(side="left", padx=(0, 6), ipadx=4)

        self.status = tk.StringVar(value="Ready")
        ttk.Label(root, textvariable=self.status, anchor="w", relief="sunken").pack(fill="x")

        self._update_buttons()
        root.after(50, self._drain)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        if args.auto:
            root.after(400, self.auto_demo)

    # ------------------------------------------------------------------
    def write(self, text: str, tag: str = "info") -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _on_event(self, kind, data):            # called from worker thread
        self.q.put(("event", (kind, data)))

    def _drain(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "event":
                    ekind, data = payload
                    for text, tag in format_event(ekind, data):
                        self.write(text, tag)
                    if ekind == "handshake":
                        self.fp.set(f"Connected - server fingerprint {data['info'].server_fingerprint}"
                                    f"  |  session {data['info'].session_id.hex()}")
                elif kind == "error":
                    self.write(payload, "error")
                elif kind == "idle":
                    self.busy = False
                    self.status.set(payload or "Ready")
                    if self.client and not self.client.connected:
                        self.fp.set("Not connected (server closed the session)")
                    self._update_buttons()
                elif kind == "call":
                    payload()
        except queue.Empty:
            pass
        self.root.after(50, self._drain)

    def _update_buttons(self):
        connected = bool(self.client and self.client.connected)
        state = "!disabled" if connected and not self.busy else "disabled"
        for b in (self.btn_send, self.btn_file, self.btn_replay):
            b.state([state])
        self.btn_connect.configure(text="Disconnect" if connected else "Connect")
        self.btn_connect.state(["disabled" if self.busy else "!disabled"])

    def _bg(self, label: str, fn, *a):
        if self.busy:
            return
        self.busy = True
        self.status.set(label + " ...")
        self._update_buttons()

        def worker():
            msg = "Ready"
            try:
                fn(*a)
            except ServerRejected as exc:
                self.q.put(("error", f"Server REJECTED the record and closed the session: {exc}"))
                msg = "Rejected by server"
            except Exception as exc:
                self.q.put(("error", f"Error: {exc}"))
                msg = "Error"
            self.q.put(("idle", msg))
        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    def pick_key(self):
        p = filedialog.askopenfilename(title="Server public key", initialdir=BASE_DIR / "keys")
        if p:
            self.keyfile.set(p)

    def _connect(self):
        self.client = SecureClient(self.host.get().strip(), int(self.port.get()),
                                   Path(self.keyfile.get()), self._on_event,
                                   client_key_dir=self.args.client_keys,
                                   suites=parse_suites(self.args.cipher))
        self.client.connect()

    def toggle_connect(self):
        if self.client and self.client.connected:
            self._bg("Disconnecting", self.client.close)
        else:
            self._bg("Connecting", self._connect)

    def send_message(self):
        text = self.msg.get("1.0", "end").strip()
        if text:
            self._bg("Encrypting & sending", self.client.send_text, text, self.tamper.get())
            self.tamper.set(False)

    def send_file(self, path: str | None = None):
        path = path or filedialog.askopenfilename(title="File to send securely")
        if path:
            self._bg("Encrypting & sending file", self.client.send_file, Path(path))

    def replay(self):
        self._bg("Replaying previous frame", self.client.replay_last)

    def on_close(self):
        if self.client and self.client.connected:
            try:
                self.client.close()
            except Exception:
                pass
        self.root.destroy()

    # ------------------------------------------------------------------
    def auto_demo(self):
        """Scripted run for automatic screenshots."""
        def steps():
            try:
                self._connect()
                self.client.send_text("Hello server! This confidential message is protected "
                                      "with AES-256-GCM.")
            except Exception as exc:
                self.q.put(("error", f"Error: {exc}"))
            self.q.put(("idle", "Automatic demo finished"))
            if self.args.screenshot:
                self.q.put(("call", lambda: self.root.after(900, self.capture)))

        self.busy = True
        self._update_buttons()
        threading.Thread(target=steps, daemon=True).start()

    def capture(self):
        from PIL import ImageGrab
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.update()
        x, y = self.root.winfo_rootx(), self.root.winfo_rooty()
        w, h = self.root.winfo_width(), self.root.winfo_height()
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h), all_screens=True)
        out = Path(self.args.screenshot)
        out.parent.mkdir(parents=True, exist_ok=True)
        img.save(out)
        print(f"screenshot saved: {out}")
        self.on_close()


def main():
    ap = argparse.ArgumentParser(description="AES-256-GCM secure transfer GUI client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--server-key", type=Path, default=BASE_DIR / "keys" / "server_identity.pub")
    ap.add_argument("--client-keys", type=Path, default=DEFAULT_CLIENT_KEYS,
                    help="folder with this client's identity key (v3 mutual authentication)")
    ap.add_argument("--cipher", default="aes-256-gcm,chacha20-poly1305",
                    help="cipher suites to offer, in preference order")
    ap.add_argument("--auto", action="store_true", help="run a scripted demo")
    ap.add_argument("--screenshot", type=Path, help="with --auto: save a screenshot and exit")
    args = ap.parse_args()
    _dpi_aware()
    root = tk.Tk()
    App(root, args)
    root.mainloop()


if __name__ == "__main__":
    main()
