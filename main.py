import sys, types

# Workaround: Anaconda's pyobjc is broken, so replace darkdetect with a stub
_dd = types.ModuleType("darkdetect")
_dd.theme = lambda: "Dark"
_dd.isDark = lambda: True
_dd.isLight = lambda: False
_dd.listener = lambda callback: None
sys.modules["darkdetect"] = _dd
import time
import random
import threading
import tkinter as tk
import customtkinter as ctk
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

# ================= DES logic (same as before) =================
def encrypt(message, key):
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    return cipher.encrypt(pad(message.encode(), 8)).hex()

def decrypt(hex_cipher, key):
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    return unpad(cipher.decrypt(bytes.fromhex(hex_cipher)), 8).decode()

def flip_bit(data, bit_index):
    data = bytearray(data)
    data[bit_index // 8] ^= (1 << (7 - bit_index % 8))
    return bytes(data)

def avalanche(message, key, mode):
    key_bytes = key.encode()
    block = pad(message.encode(), 8)[:8]
    c1 = DES.new(key_bytes, DES.MODE_ECB).encrypt(block)
    if mode == "Message":
        bit = random.randrange(64)
        c2 = DES.new(key_bytes, DES.MODE_ECB).encrypt(flip_bit(block, bit))
    else:
        bit = random.choice([i for i in range(64) if i % 8 != 7])  # skip parity bits
        c2 = DES.new(flip_bit(key_bytes, bit), DES.MODE_ECB).encrypt(block)
    x = int.from_bytes(c1, "big") ^ int.from_bytes(c2, "big")
    # positions (0..63, from the left) where the two ciphertexts differ
    diff = {i for i in range(64) if (x >> (63 - i)) & 1}
    return bit, c1, c2, diff

def key_to_56(key_bytes):
    k = 0
    for b in key_bytes:
        k = (k << 7) | (b >> 1)
    return k

def key56_to_bytes(k56):
    out = bytearray()
    for i in range(8):
        out.append(((k56 >> (7 * (7 - i))) & 0x7F) << 1)
    return bytes(out)

def brute_force(block, target_cipher, known_prefix, unknown_bits, state):
    start = time.time()
    for guess in range(1 << unknown_bits):
        key = key56_to_bytes(known_prefix | guess)
        if DES.new(key, DES.MODE_ECB).encrypt(block) == target_cipher:
            state["found_key"] = key
            state["attempts"] = guess + 1
            break
        if guess % 2000 == 0:
            state["tried"] = guess
    state["elapsed"] = time.time() - start
    state["done"] = True

def valid_key(key):
    return len(key.encode()) == 8 and key.strip() != ""

# ================= Look and feel =================
ctk.set_appearance_mode("dark")

BG, PANEL, SIDE, DIM = "#0b1020", "#121a33", "#0d1326", "#1d2849"
ACCENT, ACCENT_HOVER = "#00e0b8", "#00b896"
BLUE, BLUE_HOVER = "#6c8cff", "#556fe0"
RED, TEXT, MUTED = "#ff5c7a", "#e6ecff", "#8b97c4"
HEX = "0123456789ABCDEF"
LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
RAIN_COLORS = ["#0f6b5a", "#14917a", "#00e0b8", "#0a4a40"]


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("DES Message Encryption System")
        self.geometry("1080x720")
        self.minsize(1000, 700)
        self.configure(fg_color=BG)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.pages, self.nav = {}, {}
        self.current = None
        self.tokens = {}          # used to cancel an older animation when a new one starts
        self.last_speed = None    # keys/sec measured by the brute force
        self.av_token = 0

        self.build_sidebar()
        self.content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.build_encrypt()
        self.build_decrypt()
        self.build_security()
        self.show_page("Encrypt", animate=False)
        self.animate_rain()

    # ---------- small helpers ----------
    def new_token(self, widget):
        self.tokens[id(widget)] = self.tokens.get(id(widget), 0) + 1
        return self.tokens[id(widget)]

    def alive(self, widget, token):
        return self.tokens.get(id(widget)) == token

    def flash(self, label, text, color=RED):
        label.configure(text=text, text_color=color)
        self.after(3500, lambda: label.configure(text=""))

    def set_text(self, box, text):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def make_entry(self, parent, placeholder="", width=200):
        return ctk.CTkEntry(parent, width=width, height=40, corner_radius=10,
                            fg_color=BG, border_color=DIM, border_width=2,
                            text_color=TEXT, placeholder_text=placeholder)

    def make_box(self, parent, height):
        return ctk.CTkTextbox(parent, height=height, fg_color=BG, border_width=2,
                              border_color=DIM, corner_radius=10, text_color=ACCENT,
                              font=("Menlo", 14), wrap="char", state="disabled")

    def make_button(self, parent, text, command, color=ACCENT, hover=ACCENT_HOVER, width=150):
        return ctk.CTkButton(parent, text=text, command=command, width=width, height=42,
                             corner_radius=10, fg_color=color, hover_color=hover,
                             text_color="#04121a", font=("Helvetica", 14, "bold"))

    def label(self, parent, text, size=13, color=MUTED, bold=False, **pack):
        lbl = ctk.CTkLabel(parent, text=text, text_color=color,
                           font=("Helvetica", size, "bold" if bold else "normal"))
        return lbl

    def key_row(self, parent, width=200):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        entry = self.make_entry(row, "8 characters", width)
        entry.pack(side="left")
        counter = ctk.CTkLabel(row, text="0/8", text_color=MUTED, font=("Menlo", 13))
        counter.pack(side="left", padx=10)

        def update(_=None):
            n = len(entry.get().encode())
            ok = n == 8
            counter.configure(text=f"{n}/8", text_color=ACCENT if ok else MUTED)
            entry.configure(border_color=ACCENT if ok else DIM)
        entry.bind("<KeyRelease>", update)
        return row, entry

    # ---------- effects ----------
    def reveal(self, box, final, pool=HEX, step=0, token=None):
        """Scramble effect: random characters settle into the real text."""
        if token is None:
            token = self.new_token(box)
        elif not self.alive(box, token):
            return
        settled = min(len(final), step * 3)
        rest = "".join(c if c.isspace() else random.choice(pool) for c in final[settled:])
        self.set_text(box, final[:settled] + rest)
        if settled < len(final):
            self.after(25, lambda: self.reveal(box, final, pool, step + 1, token))

    def count_up(self, label, target, suffix, step=0, steps=45, token=None):
        if token is None:
            token = self.new_token(label)
        elif not self.alive(label, token):
            return
        p = 1 - (1 - step / steps) ** 3          # starts fast, slows down at the end
        label.configure(text=f"{target * p:,.1f}{suffix}")
        if step < steps:
            self.after(25, lambda: self.count_up(label, target, suffix, step + 1, steps, token))

    # ---------- sidebar with falling hex ----------
    def build_sidebar(self):
        self.side = ctk.CTkFrame(self, width=230, corner_radius=0, fg_color=SIDE)
        self.side.grid(row=0, column=0, sticky="ns")
        self.side.pack_propagate(False)
        ctk.CTkLabel(self.side, text="DES", font=("Helvetica", 44, "bold"),
                     text_color=ACCENT).pack(anchor="w", padx=24, pady=(30, 0))
        ctk.CTkLabel(self.side, text="Message Encryption System", font=("Helvetica", 12),
                     text_color=MUTED).pack(anchor="w", padx=24, pady=(0, 24))
        for name in ["Encrypt", "Decrypt", "Security Analysis"]:
            b = ctk.CTkButton(self.side, text=name, anchor="w", height=44, corner_radius=10,
                              fg_color="transparent", hover_color=DIM, text_color=MUTED,
                              font=("Helvetica", 15, "bold"),
                              command=lambda n=name: self.show_page(n))
            b.pack(fill="x", padx=14, pady=4)
            self.nav[name] = b

        self.rain = tk.Canvas(self.side, width=230, height=250, bg=SIDE, highlightthickness=0)
        self.rain.pack(side="bottom")
        self.drops = []
        for _ in range(32):
            item = self.rain.create_text(random.randrange(8, 222, 14), random.randrange(0, 250),
                                         text=random.choice(HEX), fill=random.choice(RAIN_COLORS),
                                         font=("Menlo", 13))
            self.drops.append((item, random.uniform(1, 3.5)))

    def animate_rain(self):
        for item, speed in self.drops:
            self.rain.move(item, 0, speed)
            y = self.rain.coords(item)[1]
            if y > 255:
                self.rain.coords(item, random.randrange(8, 222, 14), -10)
                self.rain.itemconfig(item, text=random.choice(HEX))
            elif random.random() < 0.03:
                self.rain.itemconfig(item, text=random.choice(HEX))
        self.after(40, self.animate_rain)

    # ---------- pages and slide-in ----------
    def new_page(self, name, title, subtitle):
        page = ctk.CTkFrame(self.content, fg_color=BG, corner_radius=0)
        ctk.CTkLabel(page, text=title, font=("Helvetica", 30, "bold"),
                     text_color=TEXT).pack(anchor="w", padx=36, pady=(30, 0))
        ctk.CTkLabel(page, text=subtitle, font=("Helvetica", 14),
                     text_color=MUTED).pack(anchor="w", padx=36, pady=(2, 16))
        self.pages[name] = page
        return page

    def card(self, page):
        c = ctk.CTkFrame(page, fg_color=PANEL, corner_radius=18)
        c.pack(fill="both", expand=True, padx=36, pady=(0, 30))
        return c

    def show_page(self, name, animate=True):
        if self.current:
            self.pages[self.current].place_forget()
        self.current = name
        for n, b in self.nav.items():
            b.configure(fg_color=DIM if n == name else "transparent",
                        text_color=ACCENT if n == name else MUTED)
        if animate:
            self.slide_in(self.pages[name], 0.08)
        else:
            self.pages[name].place(relx=0, rely=0, relwidth=1, relheight=1)

    def slide_in(self, page, x):
        if self.pages[self.current] is not page:
            return
        page.place(relx=x, rely=0, relwidth=1, relheight=1)
        if x > 0.002:
            self.after(12, lambda: self.slide_in(page, x * 0.72))
        else:
            page.place(relx=0, rely=0, relwidth=1, relheight=1)

    # ================= Encrypt page =================
    def build_encrypt(self):
        page = self.new_page("Encrypt", "Encrypt", "Type a message and an 8-character key to get the DES ciphertext.")
        card = self.card(page)
        self.label(card, "Message").pack(anchor="w", padx=24, pady=(22, 4))
        self.enc_msg = self.make_entry(card, "Type your message", 500)
        self.enc_msg.pack(anchor="w", padx=24)
        self.label(card, "Key").pack(anchor="w", padx=24, pady=(16, 4))
        row, self.enc_key = self.key_row(card)
        row.pack(anchor="w", padx=24)

        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.pack(anchor="w", padx=24, pady=18)
        self.make_button(btns, "Encrypt", self.do_encrypt).pack(side="left")
        self.enc_status = ctk.CTkLabel(btns, text="", text_color=RED)
        self.enc_status.pack(side="left", padx=16)

        self.label(card, "Ciphertext (hex)").pack(anchor="w", padx=24, pady=(4, 4))
        self.enc_out = self.make_box(card, 110)
        self.enc_out.pack(fill="x", padx=24)
        self.copy_btn = self.make_button(card, "Copy", self.copy_cipher, BLUE, BLUE_HOVER, 110)
        self.copy_btn.pack(anchor="w", padx=24, pady=14)

    def do_encrypt(self):
        msg, key = self.enc_msg.get(), self.enc_key.get()
        if not msg:
            return self.flash(self.enc_status, "Please type a message.")
        if not valid_key(key):
            return self.flash(self.enc_status, "Key must be exactly 8 characters (not blank).")
        self.reveal(self.enc_out, encrypt(msg, key))

    def copy_cipher(self):
        text = self.enc_out.get("1.0", "end").strip()
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.copy_btn.configure(text="Copied ✓")
        self.after(1500, lambda: self.copy_btn.configure(text="Copy"))

    # ================= Decrypt page =================
    def build_decrypt(self):
        page = self.new_page("Decrypt", "Decrypt", "Paste the hex ciphertext and the same key to get the message back.")
        card = self.card(page)
        self.label(card, "Ciphertext (hex)").pack(anchor="w", padx=24, pady=(22, 4))
        self.dec_in = self.make_entry(card, "Paste ciphertext here", 500)
        self.dec_in.pack(anchor="w", padx=24)
        self.label(card, "Key").pack(anchor="w", padx=24, pady=(16, 4))
        row, self.dec_key = self.key_row(card)
        row.pack(anchor="w", padx=24)

        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.pack(anchor="w", padx=24, pady=18)
        self.make_button(btns, "Decrypt", self.do_decrypt).pack(side="left")
        self.dec_status = ctk.CTkLabel(btns, text="", text_color=RED)
        self.dec_status.pack(side="left", padx=16)

        self.label(card, "Plaintext").pack(anchor="w", padx=24, pady=(4, 4))
        self.dec_out = self.make_box(card, 110)
        self.dec_out.pack(fill="x", padx=24)

    def do_decrypt(self):
        data, key = self.dec_in.get().strip(), self.dec_key.get()
        if not data:
            return self.flash(self.dec_status, "Please paste the ciphertext.")
        if not valid_key(key):
            return self.flash(self.dec_status, "Key must be exactly 8 characters (not blank).")
        try:
            plain = decrypt(data, key)
        except ValueError:
            return self.flash(self.dec_status, "Wrong key or invalid ciphertext.")
        self.reveal(self.dec_out, plain, LETTERS)

    # ================= Security Analysis page =================
    def build_security(self):
        page = self.new_page("Security Analysis", "Security Analysis", "See why DES is no longer safe.")
        tv = ctk.CTkTabview(page, fg_color=PANEL, corner_radius=18,
                            segmented_button_fg_color=DIM,
                            segmented_button_selected_color=BLUE,
                            segmented_button_selected_hover_color=BLUE_HOVER,
                            segmented_button_unselected_color=DIM,
                            segmented_button_unselected_hover_color="#26335e",
                            text_color=TEXT)
        tv.pack(fill="both", expand=True, padx=36, pady=(0, 30))
        self.build_avalanche(tv.add("Avalanche effect"))
        self.build_brute(tv.add("Brute force"))
        self.build_estimate(tv.add("56-bit estimate"))

    # ---------- Avalanche tab ----------
    def build_avalanche(self, tab):
        left = ctk.CTkFrame(tab, fg_color="transparent")
        left.pack(side="left", fill="y", padx=(10, 20), pady=10)
        right = ctk.CTkFrame(tab, fg_color="transparent")
        right.pack(side="left", fill="both", expand=True, pady=10)

        self.label(left, "Message (8+ characters)").pack(anchor="w", pady=(0, 4))
        self.av_msg = self.make_entry(left, "e.g. HelloWorld", 280)
        self.av_msg.pack(anchor="w")
        self.label(left, "Key").pack(anchor="w", pady=(14, 4))
        row, self.av_key = self.key_row(left, 200)
        row.pack(anchor="w")
        self.label(left, "Flip one bit in").pack(anchor="w", pady=(14, 4))
        self.av_mode = ctk.CTkOptionMenu(left, values=["Message", "Key"], width=160, height=36,
                                         fg_color=DIM, button_color=BLUE, button_hover_color=BLUE_HOVER)
        self.av_mode.pack(anchor="w")
        self.make_button(left, "Run", self.run_avalanche).pack(anchor="w", pady=(18, 4))
        self.av_status = ctk.CTkLabel(left, text="", text_color=RED)
        self.av_status.pack(anchor="w")
        self.av_c1 = ctk.CTkLabel(left, text="", font=("Menlo", 12), text_color=MUTED)
        self.av_c1.pack(anchor="w", pady=(12, 0))
        self.av_c2 = ctk.CTkLabel(left, text="", font=("Menlo", 12), text_color=ACCENT)
        self.av_c2.pack(anchor="w")

        self.av_canvas = tk.Canvas(right, width=290, height=290, bg=PANEL, highlightthickness=0)
        self.av_canvas.pack(pady=(0, 8))
        self.av_cells = []
        for i in range(64):
            r, c = divmod(i, 8)
            x, y = 4 + c * 35, 4 + r * 35
            self.av_cells.append(self.av_canvas.create_rectangle(x, y, x + 30, y + 30, fill=DIM, outline=""))
        self.av_count = ctk.CTkLabel(right, text="Each square = 1 ciphertext bit",
                                     font=("Helvetica", 20, "bold"), text_color=TEXT)
        self.av_count.pack()
        self.av_pct = ctk.CTkLabel(right, text="Lit squares = bits that changed", text_color=MUTED)
        self.av_pct.pack()

    def run_avalanche(self):
        msg, key = self.av_msg.get(), self.av_key.get()
        if not msg:
            return self.flash(self.av_status, "Please type a message.")
        if not valid_key(key):
            return self.flash(self.av_status, "Key must be exactly 8 characters.")
        mode = self.av_mode.get()
        bit, c1, c2, diff = avalanche(msg, key, mode)
        self.av_c1.configure(text=f"Original: {c1.hex().upper()}")
        self.av_c2.configure(text=f"Changed : {c2.hex().upper()}")
        self.av_pct.configure(text=f"Flipped bit {bit} of the {mode.lower()}")
        for cell in self.av_cells:
            self.av_canvas.itemconfig(cell, fill=DIM)
        self.av_count.configure(text="0 / 64 bits changed")
        self.av_token += 1
        self.sweep(0, diff, 0, self.av_token)

    def sweep(self, i, diff, count, token):
        if token != self.av_token:
            return
        if i == 64:
            self.av_pct.configure(text=f"{count / 64 * 100:.1f}% changed  (expected about 50%)")
            return
        if i in diff:
            count += 1
            self.av_canvas.itemconfig(self.av_cells[i], fill=ACCENT)
            self.av_count.configure(text=f"{count} / 64 bits changed")
        else:
            self.av_canvas.itemconfig(self.av_cells[i], fill="#2b3a6b")
        self.after(20, lambda: self.sweep(i + 1, diff, count, token))

    # ---------- Brute force tab ----------
    def build_brute(self, tab):
        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=10)
        form = ctk.CTkFrame(wrap, fg_color="transparent")
        form.pack(fill="x")
        self.label(form, "Message").grid(row=0, column=0, sticky="w")
        self.label(form, "Key").grid(row=0, column=1, sticky="w")
        self.label(form, "Unknown key bits").grid(row=0, column=2, sticky="w")
        self.bf_msg = self.make_entry(form, "e.g. HelloWorld", 220)
        self.bf_msg.grid(row=1, column=0, padx=(0, 16), pady=(4, 0))
        row, self.bf_key = self.key_row(form, 140)
        row.grid(row=1, column=1, padx=(0, 16), pady=(4, 0))
        self.bf_bits = ctk.CTkOptionMenu(form, values=["16", "20", "24"], width=100, height=36,
                                         fg_color=DIM, button_color=BLUE, button_hover_color=BLUE_HOVER)
        self.bf_bits.set("20")
        self.bf_bits.grid(row=1, column=2, pady=(4, 0))

        bar_row = ctk.CTkFrame(wrap, fg_color="transparent")
        bar_row.pack(fill="x", pady=16)
        self.bf_btn = self.make_button(bar_row, "Run attack", self.run_brute)
        self.bf_btn.pack(side="left")
        self.bf_bar = ctk.CTkProgressBar(bar_row, height=14, corner_radius=7,
                                         fg_color=DIM, progress_color=ACCENT)
        self.bf_bar.set(0)
        self.bf_bar.pack(side="left", fill="x", expand=True, padx=16)
        self.bf_status = ctk.CTkLabel(wrap, text="", text_color=RED)
        self.bf_status.pack(anchor="w")
        self.bf_live = ctk.CTkLabel(wrap, text="Pretend the attacker already knows all but the last N key bits.",
                                    font=("Menlo", 13), text_color=MUTED)
        self.bf_live.pack(anchor="w", pady=(0, 8))
        self.bf_out = self.make_box(wrap, 150)
        self.bf_out.pack(fill="x")

    def run_brute(self):
        msg, key = self.bf_msg.get(), self.bf_key.get()
        if not msg:
            return self.flash(self.bf_status, "Please type a message.")
        if not valid_key(key):
            return self.flash(self.bf_status, "Key must be exactly 8 characters.")
        n = int(self.bf_bits.get())
        block = pad(msg.encode(), 8)[:8]
        true56 = key_to_56(key.encode())
        target = DES.new(key56_to_bytes(true56), DES.MODE_ECB).encrypt(block)
        prefix = (true56 >> n) << n          # top bits known, last n bits unknown
        state = {"tried": 0, "done": False, "found_key": None, "attempts": 0, "elapsed": 0}
        self.bf_btn.configure(state="disabled")
        self.bf_bar.set(0)
        self.set_text(self.bf_out, "Searching...")
        t0 = time.time()
        threading.Thread(target=brute_force, args=(block, target, prefix, n, state), daemon=True).start()
        self.poll_brute(state, n, t0)

    def poll_brute(self, state, n, t0):
        total = 1 << n
        tried = state["tried"]
        elapsed = max(time.time() - t0, 1e-9)
        self.bf_bar.set(min(1, tried / total))
        self.bf_live.configure(text=f"{tried:,} / {total:,} keys tried   |   {tried / elapsed:,.0f} keys/sec",
                               text_color=TEXT)
        if not state["done"]:
            self.after(60, lambda: self.poll_brute(state, n, t0))
            return
        self.bf_bar.set(1)
        self.bf_btn.configure(state="normal")
        kps = state["attempts"] / state["elapsed"] if state["elapsed"] > 0 else 0
        self.last_speed = kps
        self.set_text(self.bf_out,
            f"Unknown key bits : {n}  (2^{n} = {total:,} possibilities)\n"
            f"Key found (hex)  : {state['found_key'].hex()}\n"
            f"Attempts         : {state['attempts']:,}\n"
            f"Time taken       : {state['elapsed']:.2f} seconds\n"
            f"Speed            : {kps:,.0f} keys per second")

    # ---------- Estimate tab ----------
    def build_estimate(self, tab):
        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=10)
        top = ctk.CTkFrame(wrap, fg_color="transparent")
        top.pack(fill="x")
        self.make_button(top, "Calculate", self.run_estimate).pack(side="left")
        self.est_status = ctk.CTkLabel(top, text="", text_color=RED)
        self.est_status.pack(side="left", padx=16)

        cards = ctk.CTkFrame(wrap, fg_color="transparent")
        cards.pack(fill="x", pady=20)
        self.est_v1, self.est_s1 = self.est_card(cards, "This laptop (measured speed)")
        self.est_v2, self.est_s2 = self.est_card(cards, "Fast machine (1 billion keys/sec)")

        ctk.CTkLabel(wrap, justify="left", wraplength=640, text_color=MUTED, font=("Helvetica", 14),
                     text=("Worst case = trying all 2^56 keys. On average the key is found in half this time.\n\n"
                           "DES has only a 56-bit key, which is too small for modern hardware. "
                           "Specialised machines have broken DES in days or hours, which is why it is insecure.")
                     ).pack(anchor="w")

    def est_card(self, parent, title):
        c = ctk.CTkFrame(parent, fg_color=BG, corner_radius=16)
        c.pack(side="left", expand=True, fill="both", padx=8)
        ctk.CTkLabel(c, text=title, text_color=MUTED, font=("Helvetica", 13)).pack(pady=(18, 4))
        big = ctk.CTkLabel(c, text="—", text_color=ACCENT, font=("Helvetica", 34, "bold"))
        big.pack()
        sub = ctk.CTkLabel(c, text="", text_color=MUTED)
        sub.pack(pady=(0, 18))
        return big, sub

    def run_estimate(self):
        if not self.last_speed:
            return self.flash(self.est_status, "Run the brute-force attack first so your speed can be measured.")
        total = 2 ** 56
        for big, sub, speed in ((self.est_v1, self.est_s1, self.last_speed),
                                (self.est_v2, self.est_s2, 1_000_000_000)):
            secs = total / speed
            self.count_up(big, secs / (86400 * 365.25), " years")
            sub.configure(text=f"{secs / 86400:,.0f} days  |  worst case")


if __name__ == "__main__":
    App().mainloop()