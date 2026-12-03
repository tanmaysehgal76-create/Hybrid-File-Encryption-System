"""
SecureVault: Hybrid File Encryption System Using AES-256 and RSA-2048
Domain: Cryptography & Network Security

How it works (hybrid encryption):
  Encrypt:  random AES-256 key -> encrypts the file (AES-GCM)
            receiver's RSA public key -> encrypts the AES key (RSA-OAEP)
            both are stored together in one .svault package
  Decrypt:  RSA private key -> recovers the AES key -> decrypts the file

Install:  pip install cryptography
Run:      python securevault.py
Keys:     F11 = toggle true full screen, Esc = exit full screen
"""

import datetime
import hashlib
import math
import os
import struct
import time
from collections import Counter
import tkinter as tk
from tkinter import filedialog, ttk

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SVLT1"          # file signature of the encrypted package
AES_KEY_BITS = 256
RSA_KEY_BITS = 2048
NONCE_SIZE = 12           # recommended nonce size for GCM


# ==========================================================================
#  CRYPTO CORE
# ==========================================================================
def generate_rsa_keypair(folder, name="securevault"):
    """Generate RSA-2048 key pair and save as PEM files. Returns (pub_path, priv_path)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = os.path.join(folder, f"{name}_private.pem")
    pub_path = os.path.join(folder, f"{name}_public.pem")
    with open(priv_path, "wb") as f:
        f.write(priv_pem)
    with open(pub_path, "wb") as f:
        f.write(pub_pem)
    return pub_path, priv_path


def load_public_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def key_fingerprint(public_key):
    """SHA-256 fingerprint of a public key, e.g. AB:CD:12:..."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, 32, 2))


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def encrypt_file(in_path, out_path, public_key):
    """Encrypt a file. Output package layout:
       MAGIC | ext_len(2) | ext | wrapped_key_len(4) | wrapped_key | nonce(12) | ciphertext+tag
    """
    with open(in_path, "rb") as f:
        plaintext = f.read()

    ext = os.path.splitext(in_path)[1].encode("utf-8")   # remember original file type

    aes_key = AESGCM.generate_key(bit_length=AES_KEY_BITS)  # new random key every time
    nonce = os.urandom(NONCE_SIZE)

    header = MAGIC + struct.pack(">H", len(ext)) + ext
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, header)  # header is authenticated
    wrapped_key = public_key.encrypt(aes_key, _oaep())

    with open(out_path, "wb") as f:
        f.write(header)
        f.write(struct.pack(">I", len(wrapped_key)))
        f.write(wrapped_key)
        f.write(nonce)
        f.write(ciphertext)

    return len(plaintext), os.path.getsize(out_path)


def parse_package(data):
    """Split a .svault package into its parts. Raises ValueError if malformed."""
    if not data.startswith(MAGIC):
        raise ValueError("Not a valid SecureVault package.")
    try:
        pos = len(MAGIC)
        (ext_len,) = struct.unpack(">H", data[pos:pos + 2]); pos += 2
        ext = data[pos:pos + ext_len].decode("utf-8"); pos += ext_len
        header = data[:pos]
        (key_len,) = struct.unpack(">I", data[pos:pos + 4]); pos += 4
        wrapped_key = data[pos:pos + key_len]; pos += key_len
        nonce = data[pos:pos + NONCE_SIZE]; pos += NONCE_SIZE
        ciphertext = data[pos:]
    except (struct.error, UnicodeDecodeError):
        raise ValueError("Package is corrupted.")
    return {"header": header, "ext": ext, "wrapped_key": wrapped_key,
            "nonce": nonce, "ciphertext": ciphertext}


def decrypt_bytes(data, private_key):
    """Decrypt package bytes in memory. Returns (plaintext, extension).
       Raises ValueError for wrong key / corrupted / tampered data."""
    p = parse_package(data)
    try:
        aes_key = private_key.decrypt(p["wrapped_key"], _oaep())
    except Exception:
        raise ValueError("Invalid Key: this private key cannot unlock the file.")
    try:
        plaintext = AESGCM(aes_key).decrypt(p["nonce"], p["ciphertext"], p["header"])
    except InvalidTag:
        raise ValueError("File is corrupted or has been tampered with.")
    return plaintext, p["ext"]


def decrypt_file(pkg_path, out_folder, private_key):
    """Decrypt a .svault package. Returns (output_path, encrypted_size, decrypted_size)."""
    with open(pkg_path, "rb") as f:
        data = f.read()
    plaintext, ext = decrypt_bytes(data, private_key)
    base = os.path.splitext(os.path.basename(pkg_path))[0]
    out_path = os.path.join(out_folder, f"{base}_decrypted{ext}")
    with open(out_path, "wb") as f:
        f.write(plaintext)
    return out_path, len(data), len(plaintext)


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


def fmt_time(sec):
    return f"{sec * 1000:.1f} ms" if sec < 1 else f"{sec:.3f} s"


def shannon_entropy(data):
    """Bits of entropy per byte (0 = totally predictable, 8 = perfectly random)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def hexdump(data, width=8, lines=8):
    out = []
    for i in range(0, min(len(data), width * lines), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{i:04X}  {hx:<{width * 3 - 1}}  {asc}")
    return "\n".join(out)


# ==========================================================================
#  GUI THEME
# ==========================================================================
BG = "#0b1220"
SIDEBAR = "#0f1729"
CARD = "#162033"
INPUT = "#0b1220"
BORDER = "#25324a"
ACCENT = "#3b82f6"
ACCENT_H = "#2563eb"
NAV_ACTIVE = "#1e2d4d"
GREEN = "#22c55e"
RED = "#ef4444"
AMBER = "#f59e0b"
TEXT = "#e5e7eb"
MUTED = "#94a3b8"
FONT = "Segoe UI"


def make_button(parent, text, command, bg=ACCENT, hover=ACCENT_H, **kw):
    b = tk.Button(parent, text=text, command=command, bg=bg, fg="white",
                  activebackground=hover, activeforeground="white", relief="flat",
                  bd=0, font=(FONT, 11, "bold"), cursor="hand2", padx=20, pady=10, **kw)
    b.bind("<Enter>", lambda e: b.config(bg=hover))
    b.bind("<Leave>", lambda e: b.config(bg=bg))
    return b


def make_card(parent):
    return tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)


class ResultPanel(tk.Frame):
    """A card that shows 'label : value' rows for the last operation."""

    def __init__(self, parent, title, rows):
        super().__init__(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        tk.Label(self, text=title, bg=CARD, fg=TEXT,
                 font=(FONT, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 8))
        self.values = {}
        for key in rows:
            row = tk.Frame(self, bg=CARD)
            row.pack(fill="x", padx=18, pady=3)
            tk.Label(row, text=key, bg=CARD, fg=MUTED, width=16, anchor="w",
                     font=(FONT, 10)).pack(side="left", anchor="n")
            v = tk.Label(row, text="-", bg=CARD, fg=TEXT, anchor="w", justify="left",
                         wraplength=620, font=(FONT, 10, "bold"))
            v.pack(side="left", fill="x", expand=True)
            self.values[key] = v
        tk.Frame(self, bg=CARD, height=10).pack()

    def show(self, data, color=TEXT):
        for k, lbl in self.values.items():
            lbl.config(text=data.get(k, "-"), fg=color if k == "Status" else TEXT)

    def clear(self):
        for lbl in self.values.values():
            lbl.config(text="-", fg=TEXT)


# ==========================================================================
#  MAIN APPLICATION
# ==========================================================================
class SecureVaultApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SecureVault - Hybrid File Encryption (AES-256 + RSA-2048)")
        self.geometry("1280x760")
        self.minsize(1000, 640)
        self.configure(bg=BG)
        self._fullscreen = False

        self.file_var = tk.StringVar()
        self.pub_var = tk.StringVar()
        self.pkg_var = tk.StringVar()
        self.priv_var = tk.StringVar()

        self.enc_count = 0
        self.dec_count = 0

        self._setup_styles()
        self._build_layout()
        self.show_page("Dashboard")

        self.bind("<F11>", self._toggle_fullscreen)
        self.bind("<Escape>", self._exit_fullscreen)
        self.after(50, self._maximize)

    # ---------- window helpers ----------
    def _maximize(self):
        try:
            self.state("zoomed")                    # Windows / macOS
        except tk.TclError:
            try:
                self.attributes("-zoomed", True)    # Linux
            except tk.TclError:
                pass

    def _toggle_fullscreen(self, _e=None):
        self._fullscreen = not self._fullscreen
        self.attributes("-fullscreen", self._fullscreen)

    def _exit_fullscreen(self, _e=None):
        self._fullscreen = False
        self.attributes("-fullscreen", False)

    def _setup_styles(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                    rowheight=30, borderwidth=0, font=(FONT, 10))
        s.configure("Treeview.Heading", background="#1e293b", foreground=MUTED,
                    relief="flat", font=(FONT, 10, "bold"), padding=6)
        s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])   # removes white border
        s.map("Treeview", background=[("selected", NAV_ACTIVE)])
        s.map("Treeview.Heading", background=[("active", "#1e293b")])
        s.configure("Vertical.TScrollbar", background="#1e293b", troughcolor=CARD,
                    bordercolor=CARD, arrowcolor=MUTED)

    # ---------- layout ----------
    def _build_layout(self):
        # sidebar
        self.sidebar = tk.Frame(self, bg=SIDEBAR, width=230)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="🔐 SecureVault", bg=SIDEBAR, fg="white",
                 font=(FONT, 17, "bold")).pack(anchor="w", padx=22, pady=(26, 0))
        tk.Label(self.sidebar, text="AES-256 + RSA-2048", bg=SIDEBAR, fg=MUTED,
                 font=(FONT, 9)).pack(anchor="w", padx=24, pady=(0, 26))

        self.nav_buttons = {}
        for name, icon in (("Dashboard", "📊"), ("Generate Keys", "🔑"),
                           ("Encrypt", "🔐"), ("Decrypt", "🔓"),
                           ("Attack Lab", "🛡️")):
            b = tk.Label(self.sidebar, text=f"  {icon}   {name}", bg=SIDEBAR, fg=MUTED,
                         font=(FONT, 12), anchor="w", padx=14, pady=12, cursor="hand2")
            b.pack(fill="x", padx=12, pady=2)
            b.bind("<Button-1>", lambda e, n=name: self.show_page(n))
            b.bind("<Enter>", lambda e, w=b: w.config(bg=NAV_ACTIVE) if w is not self._active_nav() else None)
            b.bind("<Leave>", lambda e, w=b: w.config(bg=SIDEBAR) if w is not self._active_nav() else None)
            self.nav_buttons[name] = b

        tk.Label(self.sidebar, text="F11  Full screen\nEsc  Exit full screen",
                 bg=SIDEBAR, fg=MUTED, font=(FONT, 9), justify="left").pack(
            side="bottom", anchor="w", padx=24, pady=20)

        # main area
        main = tk.Frame(self, bg=BG)
        main.pack(side="left", fill="both", expand=True)

        header = tk.Frame(main, bg=BG)
        header.pack(fill="x", padx=28, pady=(22, 14))
        self.title_lbl = tk.Label(header, text="", bg=BG, fg="white", font=(FONT, 22, "bold"))
        self.title_lbl.pack(side="left")
        self.status_lbl = tk.Label(header, text="●  Ready", bg=CARD, fg=MUTED,
                                   font=(FONT, 11, "bold"), padx=16, pady=8)
        self.status_lbl.pack(side="right")

        self.content = tk.Frame(main, bg=BG)
        self.content.pack(fill="both", expand=True, padx=28, pady=(0, 22))

        self.pages = {
            "Dashboard": self._build_dashboard(),
            "Generate Keys": self._build_keys_page(),
            "Encrypt": self._build_encrypt_page(),
            "Decrypt": self._build_decrypt_page(),
            "Attack Lab": self._build_attack_page(),
        }

    def _active_nav(self):
        return self.nav_buttons.get(getattr(self, "current", None))

    def show_page(self, name):
        for p in self.pages.values():
            p.pack_forget()
        self.pages[name].pack(fill="both", expand=True)
        self.current = name
        self.title_lbl.config(text=name)
        for n, b in self.nav_buttons.items():
            b.config(bg=NAV_ACTIVE if n == name else SIDEBAR,
                     fg="white" if n == name else MUTED)

    def set_status(self, msg, ok=True):
        color = GREEN if ok else RED
        self.status_lbl.config(text=f"●  {msg}", fg=color)

    # ---------- reusable widgets ----------
    def _path_field(self, parent, label, var, command):
        f = tk.Frame(parent, bg=CARD)
        tk.Label(f, text=label, bg=CARD, fg=MUTED, font=(FONT, 10)).pack(anchor="w")
        row = tk.Frame(f, bg=CARD)
        row.pack(fill="x", pady=(5, 0))
        tk.Entry(row, textvariable=var, bg=INPUT, fg=TEXT, insertbackground=TEXT,
                 relief="flat", font=(FONT, 11), highlightthickness=1,
                 highlightbackground=BORDER, highlightcolor=ACCENT).pack(
            side="left", fill="x", expand=True, ipady=9)
        make_button(row, "Browse", command, bg="#334155", hover="#475569").pack(
            side="left", padx=(10, 0))
        return f

    def _stat_card(self, parent, col, title, value, color):
        c = make_card(parent)
        c.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 8, 0))
        tk.Label(c, text=title, bg=CARD, fg=MUTED, font=(FONT, 10)).pack(
            anchor="w", padx=18, pady=(16, 0))
        lbl = tk.Label(c, text=value, bg=CARD, fg=color, font=(FONT, 24, "bold"))
        lbl.pack(anchor="w", padx=18, pady=(2, 16))
        return lbl

    # ---------- pages ----------
    def _build_dashboard(self):
        page = tk.Frame(self.content, bg=BG)

        stats = tk.Frame(page, bg=BG)
        stats.pack(fill="x")
        for i in range(4):
            stats.columnconfigure(i, weight=1, uniform="s")
        self.stat_enc = self._stat_card(stats, 0, "Files Encrypted", "0", ACCENT)
        self.stat_dec = self._stat_card(stats, 1, "Files Decrypted", "0", GREEN)
        self.stat_enc_t = self._stat_card(stats, 2, "Last Encryption Time", "-", AMBER)
        self.stat_dec_t = self._stat_card(stats, 3, "Last Decryption Time", "-", AMBER)

        mid = tk.Frame(page, bg=BG)
        mid.pack(fill="x", pady=14)
        mid.columnconfigure(0, weight=3, uniform="m")
        mid.columnconfigure(1, weight=2, uniform="m")

        self.last_op = ResultPanel(mid, "Last Operation",
                                   ["Operation", "File", "Original size", "Encrypted size", "Time taken", "Status"])
        self.last_op.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        sec = make_card(mid)
        sec.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        tk.Label(sec, text="Security Features", bg=CARD, fg=TEXT,
                 font=(FONT, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 8))
        for line in ("AES-256-GCM file encryption",
                     "RSA-2048 (OAEP, SHA-256) key protection",
                     "New random AES key for every file",
                     "Integrity check detects tampering",
                     "Wrong private key = decryption fails",
                     "Attack Lab: live tamper & wrong-key tests"):
            tk.Label(sec, text=f"✔  {line}", bg=CARD, fg=TEXT, font=(FONT, 10),
                     anchor="w").pack(fill="x", padx=18, pady=3)
        tk.Frame(sec, bg=CARD, height=10).pack()

        log_card = make_card(page)
        log_card.pack(fill="both", expand=True)
        tk.Label(log_card, text="Activity Log", bg=CARD, fg=TEXT,
                 font=(FONT, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 8))
        wrap = tk.Frame(log_card, bg=CARD)
        wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        cols = ("time", "op", "file", "size", "dur", "result")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings")
        for c, t, w in (("time", "Time", 90), ("op", "Operation", 110), ("file", "File", 360),
                        ("size", "Size", 110), ("dur", "Duration", 100), ("result", "Result", 220)):
            self.tree.heading(c, text=t, anchor="w")
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("ok", foreground=GREEN)
        self.tree.tag_configure("fail", foreground=RED)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return page

    def _build_keys_page(self):
        page = tk.Frame(self.content, bg=BG)
        c = make_card(page)
        c.pack(fill="x")
        tk.Label(c, text="Generate RSA-2048 Key Pair", bg=CARD, fg=TEXT,
                 font=(FONT, 14, "bold")).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(c, text="Creates a public key (share with senders) and a private key "
                         "(keep secret). They are saved as .pem files in the folder you choose.",
                 bg=CARD, fg=MUTED, font=(FONT, 10), wraplength=800, justify="left").pack(
            anchor="w", padx=20)
        make_button(c, "🔑  Generate Key Pair", self.generate_keys).pack(
            anchor="w", padx=20, pady=18)

        self.keys_result = ResultPanel(page, "Key Pair Details",
                                       ["Public key", "Private key", "Fingerprint", "Time taken", "Status"])
        self.keys_result.pack(fill="x", pady=14)
        return page

    def _build_encrypt_page(self):
        page = tk.Frame(self.content, bg=BG)
        c = make_card(page)
        c.pack(fill="x")
        tk.Label(c, text="Encrypt a File", bg=CARD, fg=TEXT,
                 font=(FONT, 14, "bold")).pack(anchor="w", padx=20, pady=(18, 12))
        self._path_field(c, "File to encrypt (TXT, PDF, DOCX, JPG, PNG, ZIP ...)",
                         self.file_var, self.browse_file).pack(fill="x", padx=20, pady=6)
        self._path_field(c, "Receiver's public key (.pem)",
                         self.pub_var, self.browse_pub).pack(fill="x", padx=20, pady=6)
        make_button(c, "🔐  Encrypt File", self.encrypt).pack(anchor="w", padx=20, pady=18)

        self.enc_result = ResultPanel(page, "Encryption Report",
                                      ["Input file", "Algorithm", "Original size", "Encrypted size",
                                       "Size added", "Time taken", "Output package", "Status"])
        self.enc_result.pack(fill="x", pady=14)
        return page

    def _build_decrypt_page(self):
        page = tk.Frame(self.content, bg=BG)
        c = make_card(page)
        c.pack(fill="x")
        tk.Label(c, text="Decrypt a File", bg=CARD, fg=TEXT,
                 font=(FONT, 14, "bold")).pack(anchor="w", padx=20, pady=(18, 12))
        self._path_field(c, "Encrypted package (.svault)",
                         self.pkg_var, self.browse_pkg).pack(fill="x", padx=20, pady=6)
        self._path_field(c, "Your private key (.pem)",
                         self.priv_var, self.browse_priv).pack(fill="x", padx=20, pady=6)
        make_button(c, "🔓  Decrypt File", self.decrypt).pack(anchor="w", padx=20, pady=18)

        self.dec_result = ResultPanel(page, "Decryption Report",
                                      ["Package", "Encrypted size", "Restored size",
                                       "Time taken", "Restored file", "Status"])
        self.dec_result.pack(fill="x", pady=14)
        return page

    def _build_attack_page(self):
        page = tk.Frame(self.content, bg=BG)

        top = make_card(page)
        top.pack(fill="x")
        left = tk.Frame(top, bg=CARD)
        left.pack(side="left", fill="x", expand=True, padx=20, pady=16)
        tk.Label(left, text="Attack Simulation Lab", bg=CARD, fg=TEXT,
                 font=(FONT, 14, "bold")).pack(anchor="w")
        tk.Label(left, text="Plays the attacker against your encrypted package: wrong key, "
                            "tampered data, tampered key, tampered header. Uses the file, package "
                            "and private key from the Encrypt / Decrypt pages. Nothing on disk is changed.",
                 bg=CARD, fg=MUTED, font=(FONT, 10), wraplength=700, justify="left").pack(anchor="w", pady=(4, 0))
        make_button(top, "🛡️  Run Security Tests", self.run_attack_tests,
                    bg="#7c3aed", hover="#6d28d9").pack(side="right", padx=20)

        # test results
        res = make_card(page)
        res.pack(fill="x", pady=12)
        self.test_rows = []
        for name in ("Confidentiality (ciphertext looks random)",
                     "Wrong-key attack",
                     "Ciphertext tampering (1 bit flipped)",
                     "Encrypted-key tampering",
                     "Header / metadata tampering",
                     "Integrity round-trip (SHA-256 match)"):
            row = tk.Frame(res, bg=CARD)
            row.pack(fill="x", padx=18, pady=4)
            tk.Label(row, text=name, bg=CARD, fg=TEXT, width=38, anchor="w",
                     font=(FONT, 10, "bold")).pack(side="left")
            badge = tk.Label(row, text="NOT RUN", bg="#1e293b", fg=MUTED, width=10,
                             font=(FONT, 9, "bold"), pady=3)
            badge.pack(side="right")
            detail = tk.Label(row, text="", bg=CARD, fg=MUTED, anchor="w",
                              font=(FONT, 10))
            detail.pack(side="left", fill="x", expand=True, padx=(8, 12))
            self.test_rows.append((badge, detail))
        tk.Frame(res, bg=CARD, height=6).pack()

        # attacker's view
        view = make_card(page)
        view.pack(fill="both", expand=True)
        view.columnconfigure(0, weight=1, uniform="h")
        view.columnconfigure(1, weight=1, uniform="h")
        tk.Label(view, text="What the attacker sees", bg=CARD, fg=TEXT,
                 font=(FONT, 12, "bold")).grid(row=0, column=0, columnspan=2,
                                               sticky="w", padx=18, pady=(12, 6))
        self.hex_orig = self._hex_box(view, 1, 0, "Original file (readable)", GREEN)
        self.hex_enc = self._hex_box(view, 1, 1, "Encrypted package (random noise)", RED)

        self.ent_canvas = tk.Canvas(view, bg=CARD, height=84, highlightthickness=0)
        self.ent_canvas.grid(row=2, column=0, columnspan=2, sticky="ew", padx=18, pady=(8, 12))
        self.ent_canvas.bind("<Configure>", lambda e: self._draw_entropy())
        self._ent = (None, None)
        return page

    def _hex_box(self, parent, row, col, title, color):
        f = tk.Frame(parent, bg=CARD)
        f.grid(row=row, column=col, sticky="nsew", padx=(18 if col == 0 else 8, 8 if col == 0 else 18))
        tk.Label(f, text=title, bg=CARD, fg=color, font=(FONT, 10, "bold")).pack(anchor="w", pady=(0, 4))
        box = tk.Text(f, height=8, bg=INPUT, fg=TEXT, relief="flat", font=("Consolas", 10),
                      highlightthickness=1, highlightbackground=BORDER, wrap="none", state="disabled")
        box.pack(fill="x")
        return box

    def _set_hex(self, box, text):
        box.config(state="normal")
        box.delete("1.0", "end")
        box.insert("end", text)
        box.config(state="disabled")

    def _draw_entropy(self):
        c = self.ent_canvas
        c.delete("all")
        w = max(c.winfo_width(), 300)
        orig, enc = self._ent
        label_w, right_pad = 230, 90
        bar_w = max(w - label_w - right_pad, 100)
        for i, (name, val, col) in enumerate((("Original file entropy", orig, GREEN),
                                              ("Encrypted data entropy", enc, RED))):
            y = 14 + i * 34
            c.create_text(0, y + 9, text=name, anchor="w", fill=MUTED, font=(FONT, 10))
            c.create_rectangle(label_w, y, label_w + bar_w, y + 18, fill=INPUT, outline=BORDER)
            if val is not None:
                c.create_rectangle(label_w, y, label_w + bar_w * val / 8, y + 18, fill=col, outline=col)
                c.create_text(label_w + bar_w + 10, y + 9, text=f"{val:.2f} / 8", anchor="w",
                              fill=TEXT, font=(FONT, 10, "bold"))
            else:
                c.create_text(label_w + 10, y + 9, text="select original file on Encrypt page",
                              anchor="w", fill=MUTED, font=(FONT, 9))

    def _set_test(self, i, status, detail):
        badge, lbl = self.test_rows[i]
        colors = {"PASS": (GREEN, "#10321f"), "FAIL": (RED, "#3a1518"), "SKIPPED": (MUTED, "#1e293b")}
        fg, bg = colors[status]
        badge.config(text=status, fg=fg, bg=bg)
        lbl.config(text=detail)

    # ---------- browse ----------
    def browse_file(self):
        p = filedialog.askopenfilename(title="Select file to encrypt")
        if p:
            self.file_var.set(p)

    def browse_pub(self):
        p = filedialog.askopenfilename(title="Select public key",
                                       filetypes=[("PEM key", "*.pem"), ("All files", "*.*")])
        if p:
            self.pub_var.set(p)

    def browse_pkg(self):
        p = filedialog.askopenfilename(title="Select encrypted package",
                                       filetypes=[("SecureVault package", "*.svault"), ("All files", "*.*")])
        if p:
            self.pkg_var.set(p)

    def browse_priv(self):
        p = filedialog.askopenfilename(title="Select private key",
                                       filetypes=[("PEM key", "*.pem"), ("All files", "*.*")])
        if p:
            self.priv_var.set(p)

    # ---------- logging ----------
    def add_log(self, op, fname, size, dur, result, ok):
        now = datetime.datetime.now().strftime("%H:%M:%S")
        self.tree.insert("", 0, values=(now, op, fname, size, dur, result),
                         tags=("ok" if ok else "fail",))

    def _busy(self, on):
        self.config(cursor="watch" if on else "")
        self.update_idletasks()

    # ---------- actions ----------
    def generate_keys(self):
        folder = filedialog.askdirectory(title="Choose folder to save the key pair")
        if not folder:
            return
        try:
            self.set_status("Generating keys...", True)
            self._busy(True)
            t0 = time.perf_counter()
            pub, priv = generate_rsa_keypair(folder)
            dt = time.perf_counter() - t0
            self._busy(False)
            self.pub_var.set(pub)
            self.priv_var.set(priv)
            self.keys_result.show({
                "Public key": pub, "Private key": priv,
                "Fingerprint": key_fingerprint(load_public_key(pub)),
                "Time taken": fmt_time(dt),
                "Status": "Key pair generated. Keep the private key secret!"}, GREEN)
            self.add_log("Generate Keys", os.path.basename(pub), "-", fmt_time(dt), "Key pair created", True)
            self.set_status("Key Pair Generated", True)
        except Exception as e:
            self._busy(False)
            self.keys_result.show({"Status": f"Error: {e}"}, RED)
            self.set_status("Key generation failed", False)

    def encrypt(self):
        in_path, pub_path = self.file_var.get().strip(), self.pub_var.get().strip()
        if not os.path.isfile(in_path):
            self.enc_result.show({"Status": "Please select a valid file to encrypt."}, RED)
            return self.set_status("No file selected", False)
        if not os.path.isfile(pub_path):
            self.enc_result.show({"Status": "Please select the receiver's public key."}, RED)
            return self.set_status("No public key selected", False)

        out_path = filedialog.asksaveasfilename(
            title="Save encrypted package", defaultextension=".svault",
            initialfile=os.path.basename(in_path) + ".svault",
            filetypes=[("SecureVault package", "*.svault")])
        if not out_path:
            return
        fname = os.path.basename(in_path)
        try:
            pub = load_public_key(pub_path)
            self._busy(True)
            t0 = time.perf_counter()
            orig, enc = encrypt_file(in_path, out_path, pub)
            dt = time.perf_counter() - t0
            self._busy(False)

            self.pkg_var.set(out_path)
            self.enc_count += 1
            self.stat_enc.config(text=str(self.enc_count))
            self.stat_enc_t.config(text=fmt_time(dt))
            data = {"Input file": fname, "Algorithm": "AES-256-GCM + RSA-2048 (OAEP)",
                    "Original size": fmt_size(orig), "Encrypted size": fmt_size(enc),
                    "Size added": f"{fmt_size(enc - orig)} (RSA-encrypted key + header)",
                    "Time taken": fmt_time(dt), "Output package": out_path,
                    "Status": "Encryption Successful"}
            self.enc_result.show(data, GREEN)
            self.last_op.show({"Operation": "Encryption", "File": fname,
                               "Original size": fmt_size(orig), "Encrypted size": fmt_size(enc),
                               "Time taken": fmt_time(dt), "Status": "Encryption Successful"}, GREEN)
            self.add_log("Encrypt", fname, fmt_size(orig), fmt_time(dt), "Encryption Successful", True)
            self.set_status("Encryption Successful", True)
        except ValueError:
            self._busy(False)
            self.enc_result.show({"Status": "Invalid public key file."}, RED)
            self.add_log("Encrypt", fname, "-", "-", "Invalid public key", False)
            self.set_status("Invalid Key", False)
        except Exception as e:
            self._busy(False)
            self.enc_result.show({"Status": f"Error: {e}"}, RED)
            self.set_status("Encryption failed", False)

    def decrypt(self):
        pkg_path, priv_path = self.pkg_var.get().strip(), self.priv_var.get().strip()
        if not os.path.isfile(pkg_path):
            self.dec_result.show({"Status": "Please select a valid encrypted package."}, RED)
            return self.set_status("No package selected", False)
        if not os.path.isfile(priv_path):
            self.dec_result.show({"Status": "Please select your private key."}, RED)
            return self.set_status("No private key selected", False)

        out_folder = filedialog.askdirectory(title="Choose folder to save the decrypted file")
        if not out_folder:
            return
        fname = os.path.basename(pkg_path)
        try:
            priv = load_private_key(priv_path)
            self._busy(True)
            t0 = time.perf_counter()
            out_path, enc, dec = decrypt_file(pkg_path, out_folder, priv)
            dt = time.perf_counter() - t0
            self._busy(False)

            self.dec_count += 1
            self.stat_dec.config(text=str(self.dec_count))
            self.stat_dec_t.config(text=fmt_time(dt))
            self.dec_result.show({"Package": fname, "Encrypted size": fmt_size(enc),
                                  "Restored size": fmt_size(dec), "Time taken": fmt_time(dt),
                                  "Restored file": out_path, "Status": "Decryption Successful"}, GREEN)
            self.last_op.show({"Operation": "Decryption", "File": fname,
                               "Original size": fmt_size(dec), "Encrypted size": fmt_size(enc),
                               "Time taken": fmt_time(dt), "Status": "Decryption Successful"}, GREEN)
            self.add_log("Decrypt", fname, fmt_size(dec), fmt_time(dt), "Decryption Successful", True)
            self.set_status("Decryption Successful", True)
        except ValueError as e:
            self._busy(False)
            msg = str(e)
            invalid = "Invalid Key" in msg
            self.dec_result.show({"Package": fname,
                                  "Status": "Invalid Key - wrong private key, file NOT decrypted" if invalid else msg}, RED)
            self.add_log("Decrypt", fname, "-", "-", "Invalid Key" if invalid else msg, False)
            self.set_status("Invalid Key" if invalid else "Decryption failed", False)
        except Exception as e:
            self._busy(False)
            self.dec_result.show({"Status": f"Error: {e}"}, RED)
            self.set_status("Decryption failed", False)

    def run_attack_tests(self):
        pkg_path, priv_path = self.pkg_var.get().strip(), self.priv_var.get().strip()
        orig_path = self.file_var.get().strip()
        if not os.path.isfile(pkg_path) or not os.path.isfile(priv_path):
            return self.set_status("Encrypt a file first (package + private key needed)", False)
        try:
            priv = load_private_key(priv_path)
            with open(pkg_path, "rb") as f:
                data = f.read()
            parsed = parse_package(data)
        except Exception as e:
            return self.set_status(f"Cannot read package: {e}", False)

        orig = None
        if os.path.isfile(orig_path):
            with open(orig_path, "rb") as f:
                orig = f.read()

        self._busy(True)
        passed = 0
        total = 6

        def expect_fail(mutated, key, needle):
            try:
                decrypt_bytes(bytes(mutated), key)
                return False
            except ValueError as e:
                return needle in str(e)

        # 1. confidentiality
        ct = parsed["ciphertext"]
        ent_ct = shannon_entropy(ct)
        ent_or = shannon_entropy(orig) if orig is not None else None
        ceiling = min(8.0, math.log2(max(len(ct), 2)))
        ok = ent_ct >= 0.85 * ceiling
        self._set_test(0, "PASS" if ok else "FAIL",
                       f"Ciphertext entropy {ent_ct:.2f} / 8 bits (random = unreadable)")
        passed += ok
        self._ent = (ent_or, ent_ct)
        self._draw_entropy()
        self._set_hex(self.hex_orig, hexdump(orig) if orig is not None
                      else "(select the original file on the Encrypt page)")
        self._set_hex(self.hex_enc, hexdump(ct))

        # 2. wrong key
        stranger = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
        ok = expect_fail(data, stranger, "Invalid Key")
        self._set_test(1, "PASS" if ok else "FAIL",
                       "A different RSA private key was rejected" if ok else "Wrong key was accepted!")
        passed += ok

        # 3. ciphertext tampering
        m = bytearray(data)
        m[len(data) - len(ct) + len(ct) // 2] ^= 0x01
        ok = expect_fail(m, priv, "tampered")
        self._set_test(2, "PASS" if ok else "FAIL",
                       "AES-GCM authentication tag detected the change" if ok else "Tampering NOT detected!")
        passed += ok

        # 4. encrypted key tampering
        m = bytearray(data)
        m[len(parsed["header"]) + 4 + 10] ^= 0x01
        ok = expect_fail(m, priv, "Invalid Key")
        self._set_test(3, "PASS" if ok else "FAIL",
                       "RSA-OAEP rejected the modified key blob" if ok else "Modified key accepted!")
        passed += ok

        # 5. header tampering
        if parsed["ext"]:
            m = bytearray(data)
            m[len(MAGIC) + 2] ^= 0x01
            ok = expect_fail(m, priv, "tampered")
            self._set_test(4, "PASS" if ok else "FAIL",
                           "Changed file-type metadata was detected" if ok else "Header change NOT detected!")
            passed += ok
        else:
            self._set_test(4, "SKIPPED", "File has no extension to tamper with")
            total -= 1

        # 6. integrity round-trip
        try:
            plain, _ = decrypt_bytes(data, priv)
            if orig is None:
                self._set_test(5, "SKIPPED", "Select the original file on the Encrypt page")
                total -= 1
            else:
                h1, h2 = hashlib.sha256(orig).hexdigest(), hashlib.sha256(plain).hexdigest()
                ok = h1 == h2
                self._set_test(5, "PASS" if ok else "FAIL",
                               f"SHA-256 original = restored  ({h1[:16]}...)" if ok else "Hashes differ!")
                passed += ok
        except ValueError:
            self._set_test(5, "FAIL", "Selected private key does not match this package")

        self._busy(False)
        all_ok = passed == total
        self.set_status(f"Security tests: {passed}/{total} passed", all_ok)
        self.add_log("Attack Lab", os.path.basename(pkg_path), "-", "-",
                     f"{passed}/{total} tests passed", all_ok)


if __name__ == "__main__":
    SecureVaultApp().mainloop()
