import tkinter as tk
from tkinter import ttk, messagebox
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

# ---------- Core logic (same as before) ----------
def encrypt(message, key):
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    padded = pad(message.encode(), 8)
    return cipher.encrypt(padded).hex()

def decrypt(hex_cipher, key):
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    padded = cipher.decrypt(bytes.fromhex(hex_cipher))
    return unpad(padded, 8).decode()
import random

# ---------- Avalanche logic ----------
def flip_bit(data, bit_index):
    # bit_index counts from the left: 0..63 for 8 bytes
    data = bytearray(data)
    byte_pos = bit_index // 8
    bit_pos = bit_index % 8
    data[byte_pos] ^= (1 << (7 - bit_pos))   # ^= flips that one bit
    return bytes(data)

def count_diff_bits(a, b):
    # XOR gives 1 where bits differ; then count the 1s
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")

def to_binary(data):
    return format(int.from_bytes(data, "big"), "064b")

def avalanche(message, key, mode):
    key_bytes = key.encode()
    block = pad(message.encode(), 8)[:8]      # first 8-byte block only

    c1 = DES.new(key_bytes, DES.MODE_ECB).encrypt(block)

    if mode == "Message":
        bit = random.randrange(64)
        c2 = DES.new(key_bytes, DES.MODE_ECB).encrypt(flip_bit(block, bit))
    else:
        # skip parity bits (last bit of every key byte)
        bit = random.choice([i for i in range(64) if i % 8 != 7])
        c2 = DES.new(flip_bit(key_bytes, bit), DES.MODE_ECB).encrypt(block)

    diff = count_diff_bits(c1, c2)
    return bit, c1, c2, diff

import time
import threading

# ---------- Brute-force logic ----------
def key_to_56(key_bytes):
    # keep only the 7 real bits of each byte (drop the parity bit)
    k = 0
    for b in key_bytes:
        k = (k << 7) | (b >> 1)
    return k

def key56_to_bytes(k56):
    # rebuild an 8-byte key from 56 bits (parity bit left as 0)
    out = bytearray()
    for i in range(8):
        shift = 7 * (7 - i)
        out.append(((k56 >> shift) & 0x7F) << 1)
    return bytes(out)

def brute_force(block, target_cipher, known_prefix, unknown_bits, state):
    # runs in a background thread; reports progress through the 'state' dictionary
    start = time.time()
    total = 1 << unknown_bits            # 2^unknown_bits guesses
    for guess in range(total):
        key = key56_to_bytes(known_prefix | guess)
        if DES.new(key, DES.MODE_ECB).encrypt(block) == target_cipher:
            state["found_key"] = key
            state["attempts"] = guess + 1
            break
        if guess % 2000 == 0:
            state["tried"] = guess       # the progress bar reads this
    state["elapsed"] = time.time() - start
    state["done"] = True

    # ---------- Full-key estimate logic ----------
def human_time(seconds):
    # turn a number of seconds into the most readable unit
    if seconds < 60:
        return f"{seconds:,.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:,.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:,.1f} hours"
    days = seconds / 86400
    if days < 365:
        return f"{days:,.1f} days"
    return f"{days:,.1f} days (about {days / 365.25:,.1f} years)"

# ---------- Helpers ----------
def key_is_valid(key):
    if len(key.encode()) != 8 or key.strip() == "":
        messagebox.showerror("Invalid key", "Key must be exactly 8 characters (not blank).")
        return False
    return True
    

def set_output(box, text):
    # the output box is read-only, so unlock it, change it, lock it again
    box.config(state="normal")
    box.delete("1.0", tk.END)
    box.insert("1.0", text)
    box.config(state="disabled")

# ---------- Button actions ----------
def do_encrypt():
    msg = enc_msg.get()
    key = enc_key.get()
    if not msg:
        messagebox.showerror("Missing message", "Please type a message.")
        return
    if not key_is_valid(key):
        return
    set_output(enc_out, encrypt(msg, key))

def do_decrypt():
    cipher_hex = dec_in.get().strip()
    key = dec_key.get()
    if not cipher_hex:
        messagebox.showerror("Missing ciphertext", "Please paste the ciphertext.")
        return
    if not key_is_valid(key):
        return
    try:
        set_output(dec_out, decrypt(cipher_hex, key))
    except ValueError:
        # bad hex, wrong length, or wrong key (padding/decoding fails)
        messagebox.showerror("Decryption failed",
                             "Wrong key or invalid ciphertext.")

def copy_cipher():
    root.clipboard_clear()
    root.clipboard_append(enc_out.get("1.0", tk.END).strip())

# ---------- Window ----------
root = tk.Tk()
root.title("DES Message Encryption System")
root.geometry("700x900")

tabs = ttk.Notebook(root)
tabs.pack(fill="both", expand=True)

# ---------- Encrypt tab ----------
tab_enc = ttk.Frame(tabs, padding=15)
tabs.add(tab_enc, text="Encrypt")

ttk.Label(tab_enc, text="Message:").pack(anchor="w")
enc_msg = ttk.Entry(tab_enc, width=60)
enc_msg.pack(anchor="w", pady=(0, 10))

ttk.Label(tab_enc, text="Key (8 characters):").pack(anchor="w")
enc_key = ttk.Entry(tab_enc, width=20)
enc_key.pack(anchor="w", pady=(0, 10))

ttk.Button(tab_enc, text="Encrypt", command=do_encrypt).pack(anchor="w")

ttk.Label(tab_enc, text="Ciphertext (hex):").pack(anchor="w", pady=(10, 0))
enc_out = tk.Text(tab_enc, height=5, width=60, state="disabled", wrap="char")
enc_out.pack(anchor="w")
ttk.Button(tab_enc, text="Copy", command=copy_cipher).pack(anchor="w", pady=5)

# ---------- Decrypt tab ----------
tab_dec = ttk.Frame(tabs, padding=15)
tabs.add(tab_dec, text="Decrypt")

ttk.Label(tab_dec, text="Ciphertext (hex):").pack(anchor="w")
dec_in = ttk.Entry(tab_dec, width=60)
dec_in.pack(anchor="w", pady=(0, 10))

ttk.Label(tab_dec, text="Key (8 characters):").pack(anchor="w")
dec_key = ttk.Entry(tab_dec, width=20)
dec_key.pack(anchor="w", pady=(0, 10))

ttk.Button(tab_dec, text="Decrypt", command=do_decrypt).pack(anchor="w")

ttk.Label(tab_dec, text="Plaintext:").pack(anchor="w", pady=(10, 0))
dec_out = tk.Text(tab_dec, height=5, width=60, state="disabled", wrap="word")
dec_out.pack(anchor="w")

# ---------- Security Analysis tab (placeholder for next step) ----------
tab_sec = ttk.Frame(tabs, padding=15)
tabs.add(tab_sec, text="Security Analysis")

def run_avalanche():
    msg = av_msg.get()
    key = av_key.get()
    if not msg:
        messagebox.showerror("Missing message", "Please type a message.")
        return
    if not key_is_valid(key):
        return
    bit, c1, c2, diff = avalanche(msg, key, av_mode.get())
    text = (f"Flipped bit number {bit} of the {av_mode.get().lower()}\n\n"
            f"Original : {to_binary(c1)}\n"
            f"Changed  : {to_binary(c2)}\n\n"
            f"Bits different: {diff} out of 64 ({diff / 64 * 100:.1f}%)\n"
            f"Expected: about 50%")
    set_output(av_out, text)

av_frame = ttk.LabelFrame(tab_sec, text="Avalanche effect", padding=10)
av_frame.pack(fill="x")

ttk.Label(av_frame, text="Message:").grid(row=0, column=0, sticky="w")
av_msg = ttk.Entry(av_frame, width=30)
av_msg.grid(row=0, column=1, padx=5, pady=2)

ttk.Label(av_frame, text="Key (8 chars):").grid(row=1, column=0, sticky="w")
av_key = ttk.Entry(av_frame, width=15)
av_key.grid(row=1, column=1, sticky="w", padx=5, pady=2)

ttk.Label(av_frame, text="Flip a bit in:").grid(row=2, column=0, sticky="w")
av_mode = ttk.Combobox(av_frame, values=["Message", "Key"],
                       state="readonly", width=12)
av_mode.set("Message")
av_mode.grid(row=2, column=1, sticky="w", padx=5, pady=2)

ttk.Button(av_frame, text="Run", command=run_avalanche).grid(row=3, column=0, pady=5, sticky="w")

av_out = tk.Text(av_frame, height=9, width=75, state="disabled", wrap="char")
av_out.grid(row=4, column=0, columnspan=2, pady=5)

# ---------- Reduced-key brute force ----------
last_speed = {"kps": None}    # keys per second; Step 6 will use this

def run_brute():
    msg = bf_msg.get()
    key = bf_key.get()
    if not msg:
        messagebox.showerror("Missing message", "Please type a message.")
        return
    if not key_is_valid(key):
        return
    n = int(bf_bits.get())

    block = pad(msg.encode(), 8)[:8]
    true56 = key_to_56(key.encode())
    target = DES.new(key56_to_bytes(true56), DES.MODE_ECB).encrypt(block)
    known_prefix = (true56 >> n) << n     # top bits known, last n bits zeroed

    state = {"tried": 0, "done": False, "found_key": None,
             "attempts": 0, "elapsed": 0}
    bf_button.config(state="disabled")
    bf_progress.config(maximum=1 << n, value=0)
    set_output(bf_out, "Searching...")

    threading.Thread(target=brute_force,
                     args=(block, target, known_prefix, n, state),
                     daemon=True).start()

    def poll():
        # runs on the main thread every 100 ms; the GUI is only touched here
        bf_progress.config(value=state["tried"])
        if not state["done"]:
            root.after(100, poll)
            return
        bf_progress.config(value=1 << n)
        bf_button.config(state="normal")
        kps = state["attempts"] / state["elapsed"] if state["elapsed"] > 0 else 0
        last_speed["kps"] = kps
        set_output(bf_out,
            f"Unknown key bits : {n}  (2^{n} = {1 << n:,} possibilities)\n"
            f"Key found (hex)  : {state['found_key'].hex()}\n"
            f"Attempts         : {state['attempts']:,}\n"
            f"Time taken       : {state['elapsed']:.2f} seconds\n"
            f"Speed            : {kps:,.0f} keys per second")
    poll()

bf_frame = ttk.LabelFrame(tab_sec, text="Reduced-key brute force", padding=10)
bf_frame.pack(fill="x", pady=(10, 0))

ttk.Label(bf_frame, text="Message:").grid(row=0, column=0, sticky="w")
bf_msg = ttk.Entry(bf_frame, width=30)
bf_msg.grid(row=0, column=1, padx=5, pady=2)

ttk.Label(bf_frame, text="Key (8 chars):").grid(row=1, column=0, sticky="w")
bf_key = ttk.Entry(bf_frame, width=15)
bf_key.grid(row=1, column=1, sticky="w", padx=5, pady=2)

ttk.Label(bf_frame, text="Unknown bits:").grid(row=2, column=0, sticky="w")
bf_bits = ttk.Combobox(bf_frame, values=["16", "20", "24"],
                       state="readonly", width=12)
bf_bits.set("20")
bf_bits.grid(row=2, column=1, sticky="w", padx=5, pady=2)

bf_button = ttk.Button(bf_frame, text="Run attack", command=run_brute)
bf_button.grid(row=3, column=0, pady=5, sticky="w")

bf_progress = ttk.Progressbar(bf_frame, length=300, mode="determinate")
bf_progress.grid(row=3, column=1, sticky="w", padx=5)

bf_out = tk.Text(bf_frame, height=6, width=75, state="disabled", wrap="char")
bf_out.grid(row=4, column=0, columnspan=2, pady=5)

# ---------- Full-key estimate ----------
def run_estimate():
    kps = last_speed["kps"]
    if not kps:
        messagebox.showerror("No speed yet",
                             "Run the brute-force attack first so we can measure your speed.")
        return
    total_keys = 2 ** 56
    fast_kps = 1_000_000_000
    text = (f"Full DES key space: 2^56 = {total_keys:,} keys\n\n"
            f"This machine ({kps:,.0f} keys/sec):\n"
            f"  {human_time(total_keys / kps)}\n\n"
            f"Fast machine (1,000,000,000 keys/sec):\n"
            f"  {human_time(total_keys / fast_kps)}\n\n"
            f"(Worst case. On average the key is found in half this time.)\n\n"
            f"DES has only a 56-bit key, which is too small for modern hardware.\n"
            f"Specialised machines have broken DES in days or hours, which is\n"
            f"why it is considered insecure.")
    set_output(est_out, text)

est_frame = ttk.LabelFrame(tab_sec, text="Full 56-bit key estimate", padding=10)
est_frame.pack(fill="x", pady=(10, 0))

ttk.Button(est_frame, text="Estimate time", command=run_estimate).pack(anchor="w")

est_out = tk.Text(est_frame, height=11, width=75, state="disabled", wrap="word")
est_out.pack(anchor="w", pady=5)

root.mainloop()
