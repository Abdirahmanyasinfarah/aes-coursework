import tkinter as tk
from tkinter import ttk, messagebox
import base64
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

class AESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AES Encryption / Decryption Tool")
        self.root.geometry("760x620")

        frm = ttk.Frame(root, padding=10)
        frm.pack(fill="x")

        ttk.Label(frm, text="Plaintext:").grid(row=0, column=0, sticky="nw")
        self.plain_txt = tk.Text(frm, height=5, width=70)
        self.plain_txt.grid(row=0, column=1, padx=5, pady=5)

        ttk.Label(frm, text="Secret Key:").grid(row=1, column=0, sticky="w")
        self.key_entry = ttk.Entry(frm, width=72, show="*")
        self.key_entry.grid(row=1, column=1, padx=5, pady=5)

        ttk.Label(frm, text="Key Size:").grid(row=2, column=0, sticky="w")
        self.keysize = ttk.Combobox(frm, values=["128", "192", "256"],
                                    state="readonly", width=10)
        self.keysize.set("128")
        self.keysize.grid(row=2, column=1, sticky="w", padx=5, pady=5)

        self.show_key = tk.BooleanVar()
        ttk.Checkbutton(frm, text="Show key", variable=self.show_key,
                        command=self.toggle_key).grid(row=2, column=1,
                                                      sticky="e", padx=5)

        btns = ttk.Frame(root, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Encrypt", command=self.encrypt).pack(side="left", padx=5)
        ttk.Button(btns, text="Decrypt", command=self.decrypt).pack(side="left", padx=5)
        ttk.Button(btns, text="Clear", command=self.clear).pack(side="left", padx=5)

        out = ttk.Frame(root, padding=10)
        out.pack(fill="both", expand=True)

        ttk.Label(out, text="Ciphertext (Base64):").pack(anchor="w")
        self.cipher_txt = tk.Text(out, height=6, width=90)
        self.cipher_txt.pack(fill="x", pady=5)

        ttk.Label(out, text="Decrypted Message:").pack(anchor="w")
        self.decrypt_txt = tk.Text(out, height=6, width=90)
        self.decrypt_txt.pack(fill="x", pady=5)

    def toggle_key(self):
        self.key_entry.config(show="" if self.show_key.get() else "*")

    def derive_key(self, password: str, length: int) -> bytes:
        salt = b"aes-coursework-salt"
        return PBKDF2(password, salt, dkLen=length, count=100_000,
                      hmac_hash_module=SHA256)

    def encrypt(self):
        try:
            plain = self.plain_txt.get("1.0", "end-1c").encode("utf-8")
            password = self.key_entry.get()
            if not password:
                messagebox.showerror("Error", "Key cannot be empty")
                return
            bits = int(self.keysize.get())
            key = self.derive_key(password, bits // 8)
            cipher = AES.new(key, AES.MODE_GCM)
            ciphertext, tag = cipher.encrypt_and_digest(plain)
            blob = cipher.nonce + tag + ciphertext
            self.cipher_txt.delete("1.0", "end")
            self.cipher_txt.insert("1.0", base64.b64encode(blob).decode())
        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    def decrypt(self):
        try:
            blob = base64.b64decode(self.cipher_txt.get("1.0", "end-1c").strip())
            if len(blob) < 32:
                raise ValueError("Ciphertext too short")
            nonce, tag, ciphertext = blob[:16], blob[16:32], blob[32:]
            password = self.key_entry.get()
            bits = int(self.keysize.get())
            key = self.derive_key(password, bits // 8)
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            plain = cipher.decrypt_and_verify(ciphertext, tag)
            self.decrypt_txt.delete("1.0", "end")
            self.decrypt_txt.insert("1.0", plain.decode("utf-8"))
        except Exception as e:
            messagebox.showerror("Decryption Error", f"Decryption failed: {e}")

    def clear(self):
        for w in (self.plain_txt, self.cipher_txt, self.decrypt_txt):
            w.delete("1.0", "end")
        self.key_entry.delete(0, "end")

if __name__ == "__main__":
    root = tk.Tk()
    AESApp(root)
    root.mainloop()
