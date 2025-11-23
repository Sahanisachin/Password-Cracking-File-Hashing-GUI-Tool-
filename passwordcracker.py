#!/usr/bin/env python3
"""
gui_decrypt_hasher.py

Modern tkinter GUI wrapper for the universal decrypt + hashing tool.

Features:
- Select protected file and wordlist file (txt/csv/xlsx/docx/pptx)
- Shows SHA-256 hash of protected file
- Installs missing Python packages (button)
- Runs dictionary attack (Office/PDF/ZIP/7z/RAR)
- Shows tries/progress and found password
- Computes SHA-256 hash of decrypted content (in-memory) when a password works

Dependencies (some optional; installer button will attempt to install them):
  msoffcrypto-tool, pikepdf, pyzipper, py7zr, rarfile,
  python-docx, python-pptx, pandas, openpyxl
"""

import os
import sys
import threading
import time
import hashlib
import io
import subprocess
import traceback
from tkinter import Tk, StringVar, IntVar, BooleanVar, ttk, filedialog, messagebox

# Minimal builtin UI libs only (tkinter/ttk). Optional libs used dynamically.
OPTIONAL_PIP_PKGS = [
    "msoffcrypto-tool",
    "pikepdf",
    "pyzipper",
    "py7zr",
    "rarfile",
    "python-docx",
    "python-pptx",
    "pandas",
    "openpyxl",
]

PKG_IMPORT_MAP = {
    "msoffcrypto-tool": "msoffcrypto",
    "pikepdf": "pikepdf",
    "pyzipper": "pyzipper",
    "py7zr": "py7zr",
    "rarfile": "rarfile",
    "python-docx": "docx",
    "python-pptx": "pptx",
    "pandas": "pandas",
    "openpyxl": "openpyxl",
}

# ---------- utility: compute sha256 of file-like or bytes ----------
def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def sha256_file_path(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

# ---------- dynamic imports (after possible install) ----------
def dynamic_imports():
    modules = {}
    for pkg, mod in PKG_IMPORT_MAP.items():
        try:
            modules[mod] = __import__(mod)
        except Exception:
            modules[mod] = None
    return modules

# ---------- wordlist loaders ----------
def load_txt(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [line.rstrip("\n").strip() for line in f if line.strip()]

def load_csv(path, pandas_mod):
    df = pandas_mod.read_csv(path, header=None, dtype=str, keep_default_na=False)
    vals = df.values.flatten().tolist()
    return [str(v).strip() for v in vals if str(v).strip()]

def load_excel(path, pandas_mod):
    df = pandas_mod.read_excel(path, header=None, dtype=str, keep_default_na=False)
    vals = df.values.flatten().tolist()
    return [str(v).strip() for v in vals if str(v).strip()]

def load_docx(path, docx_mod):
    doc = docx_mod.Document(path)
    lines = []
    for p in doc.paragraphs:
        if p.text and p.text.strip():
            lines.append(p.text.strip())
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text and cell.text.strip():
                    lines.append(cell.text.strip())
    # treat each line as candidate
    return lines

def load_pptx(path, pptx_mod):
    prs = pptx_mod.Presentation(path)
    lines = []
    for slide in prs.slides:
        for shape in slide.shapes:
            if hasattr(shape, "text") and shape.text and shape.text.strip():
                lines.append(shape.text.strip())
    return lines

def load_candidates(path, modules):
    ext = os.path.splitext(path)[1].lower()
    if ext in ("", ".txt"):
        return load_txt(path)
    if ext == ".csv":
        if modules.get("pandas") is None:
            raise RuntimeError("pandas required to read CSV.")
        return load_csv(path, modules["pandas"])
    if ext in (".xls", ".xlsx", ".xlsm", ".xlsb"):
        if modules.get("pandas") is None:
            raise RuntimeError("pandas required to read Excel.")
        return load_excel(path, modules["pandas"])
    if ext == ".docx":
        if modules.get("docx") is None:
            raise RuntimeError("python-docx required to read docx.")
        return load_docx(path, modules["docx"])
    if ext == ".pptx":
        if modules.get("pptx") is None:
            raise RuntimeError("python-pptx required to read pptx.")
        return load_pptx(path, modules["pptx"])
    # fallback try txt
    return load_txt(path)

# ---------- decryption attempt helpers ----------
def try_office(target_path, pw, modules):
    """Return decrypted bytes on success, else None. Uses msoffcrypto."""
    m = modules.get("msoffcrypto")
    if not m:
        return None
    try:
        with open(target_path, "rb") as f:
            of = m.OfficeFile(f)
            of.load_key(password=pw)
            bio = io.BytesIO()
            of.decrypt(bio)
            return bio.getvalue()
    except Exception:
        return None

def try_pdf(target_path, pw, modules):
    pikepdf = modules.get("pikepdf")
    if not pikepdf:
        return None
    try:
        pdf = pikepdf.open(target_path, password=pw)
        # save decrypted PDF into bytes
        bio = io.BytesIO()
        pdf.save(bio)
        return bio.getvalue()
    except Exception:
        return None

def try_zip(target_path, pw, modules):
    # prefer pyzipper if available
    pyzipper = modules.get("pyzipper")
    if pyzipper:
        try:
            with pyzipper.AESZipFile(target_path) as z:
                names = z.namelist()
                if not names:
                    return None
                t = names[0]
                data = z.read(t, pwd=pw.encode("utf-8", errors="ignore"))
                return data
        except Exception:
            return None
    else:
        import zipfile
        try:
            z = zipfile.ZipFile(target_path)
            names = z.namelist()
            if not names:
                return None
            t = names[0]
            data = z.read(t, pwd=pw.encode("utf-8", errors="ignore"))
            return data
        except Exception:
            return None

def try_7z(target_path, pw, modules):
    py7zr = modules.get("py7zr")
    if not py7zr:
        return None
    try:
        with py7zr.SevenZipFile(target_path, mode="r", password=pw) as z:
            # extract first file's bytes
            namelist = z.getnames()
            if not namelist:
                return None
            first = namelist[0]
            out = z.read([first])
            # out is dict: {filename: bytes}
            return out.get(first)
    except Exception:
        return None

def try_rar(target_path, pw, modules):
    rarfile_mod = modules.get("rarfile")
    if not rarfile_mod:
        return None
    try:
        rf = rarfile_mod.RarFile(target_path)
        names = rf.namelist()
        if not names:
            return None
        first = names[0]
        data = rf.read(first, pwd=pw)
        return data
    except Exception:
        return None

# ---------- main cracking dispatcher ----------
def attempt_passwords(target_path, candidates, modules, progress_callback, stop_flag):
    """
    Try candidates sequentially.
    progress_callback(current_index, tried_count, current_pw, message, found_pw, decrypted_bytes_or_None)
    stop_flag is threading.Event() that can be set to stop early.
    """
    ext = os.path.splitext(target_path)[1].lower()
    total = len(candidates)

    # preferred order depending on extension
    order = []
    if ext in (".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt"):
        order = [("Office", try_office), ("PDF", try_pdf), ("ZIP", try_zip), ("7z", try_7z), ("RAR", try_rar)]
    elif ext == ".pdf":
        order = [("PDF", try_pdf), ("Office", try_office), ("ZIP", try_zip), ("7z", try_7z), ("RAR", try_rar)]
    elif ext == ".zip":
        order = [("ZIP", try_zip), ("7z", try_7z), ("RAR", try_rar), ("Office", try_office), ("PDF", try_pdf)]
    elif ext == ".7z":
        order = [("7z", try_7z), ("ZIP", try_zip), ("RAR", try_rar), ("Office", try_office), ("PDF", try_pdf)]
    elif ext == ".rar":
        order = [("RAR", try_rar), ("7z", try_7z), ("ZIP", try_zip), ("Office", try_office), ("PDF", try_pdf)]
    else:
        order = [("Office", try_office), ("PDF", try_pdf), ("ZIP", try_zip), ("7z", try_7z), ("RAR", try_rar)]

    tried = 0
    for i, pw in enumerate(candidates):
        if stop_flag.is_set():
            progress_callback(i, tried, pw, "Cancelled by user", None, None)
            return None
        # for each candidate try the methods in order (some methods may quickly return None if module missing)
        for label, fn in order:
            progress_callback(i, tried, pw, f"Trying {label} with '{pw}' ...", None, None)
            decrypted = None
            try:
                decrypted = fn(target_path, pw, modules)
            except Exception as e:
                # ignore and continue
                decrypted = None
            tried += 1
            if decrypted:
                progress_callback(i, tried, pw, f"Success using {label}", pw, decrypted)
                return {"password": pw, "method": label, "decrypted_bytes": decrypted, "tries": tried}
        # small yield
        time.sleep(0.001)
    progress_callback(len(candidates), tried, "", "No password matched", None, None)
    return None

# ---------- installer helper ----------
def install_missing_packages(show_output=True):
    missing = []
    for pkg, imp in PKG_IMPORT_MAP.items():
        try:
            __import__(imp)
        except Exception:
            missing.append(pkg)
    if not missing:
        return True, "All packages already installed."

    cmd = [sys.executable, "-m", "pip", "install", "--user"] + missing
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out = proc.stdout
        if proc.returncode == 0:
            return True, out
        return False, out
    except Exception as e:
        return False, str(e)

# ---------- GUI ----------
class App:
    def __init__(self, root):
        self.root = root
        root.title("Universal Decrypt + Hasher (GUI)")
        # make a modern-ish ttk theme if available
        try:
            style = ttk.Style(root)
            style.theme_use("clam")
        except Exception:
            pass

        # Variables
        self.protected_path = StringVar()
        self.wordlist_path = StringVar()
        self.protected_hash = StringVar(value="")
        self.status_text = StringVar(value="Idle")
        self.tried_count = IntVar(value=0)
        self.found_password = StringVar(value="")
        self.decrypted_hash = StringVar(value="")
        self.modules = dynamic_imports()
        self.stop_event = threading.Event()
        self.worker_thread = None

        # Layout
        frm = ttk.Frame(root, padding=12)
        frm.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)

        # Row: Protected file select
        ttk.Label(frm, text="Protected file:").grid(column=0, row=0, sticky="w")
        entry_prot = ttk.Entry(frm, textvariable=self.protected_path, width=70)
        entry_prot.grid(column=0, row=1, sticky="we", columnspan=3, pady=(0,6))
        ttk.Button(frm, text="Browse...", command=self.browse_protected).grid(column=3, row=1, sticky="e", padx=(6,0))

        # Protected file hash
        ttk.Label(frm, text="Protected file SHA-256:").grid(column=0, row=2, sticky="w")
        ttk.Entry(frm, textvariable=self.protected_hash, width=70, state="readonly").grid(column=0, row=3, columnspan=3, sticky="we")

        # Row: Wordlist select
        ttk.Label(frm, text="Wordlist file (txt/csv/xlsx/docx/pptx):").grid(column=0, row=4, sticky="w", pady=(8,0))
        ttk.Entry(frm, textvariable=self.wordlist_path, width=70).grid(column=0, row=5, columnspan=3, sticky="we", pady=(0,6))
        ttk.Button(frm, text="Browse...", command=self.browse_wordlist).grid(column=3, row=5, sticky="e", padx=(6,0))

        # Buttons: Install missing packages, Start, Cancel
        btn_frame = ttk.Frame(frm)
        btn_frame.grid(column=0, row=6, columnspan=4, sticky="we", pady=(6,6))
        self.btn_install = ttk.Button(btn_frame, text="Install missing packages", command=self.install_pkgs)
        self.btn_install.grid(column=0, row=0, padx=(0,6))
        self.btn_start = ttk.Button(btn_frame, text="Start", command=self.start_crack)
        self.btn_start.grid(column=1, row=0, padx=(6,6))
        self.btn_cancel = ttk.Button(btn_frame, text="Cancel", command=self.cancel_crack, state="disabled")
        self.btn_cancel.grid(column=2, row=0, padx=(6,6))

        # Status area
        ttk.Label(frm, text="Status:").grid(column=0, row=7, sticky="w")
        ttk.Entry(frm, textvariable=self.status_text, width=70, state="readonly").grid(column=0, row=8, columnspan=3, sticky="we")
        ttk.Label(frm, text="Tried count:").grid(column=0, row=9, sticky="w", pady=(6,0))
        ttk.Entry(frm, textvariable=self.tried_count, width=20, state="readonly").grid(column=0, row=10, sticky="w")
        ttk.Label(frm, text="Found password:").grid(column=0, row=11, sticky="w", pady=(6,0))
        ttk.Entry(frm, textvariable=self.found_password, width=70, state="readonly").grid(column=0, row=12, columnspan=3, sticky="we")
        ttk.Label(frm, text="Decrypted content SHA-256:").grid(column=0, row=13, sticky="w", pady=(6,0))
        ttk.Entry(frm, textvariable=self.decrypted_hash, width=70, state="readonly").grid(column=0, row=14, columnspan=3, sticky="we")
        ttk.Label(frm, text="Notes:").grid(column=0, row=15, sticky="w", pady=(6,0))
        self.notes = ttk.Label(frm, text="If modules missing use 'Install missing packages'. Only run on files you own.", foreground="gray")
        self.notes.grid(column=0, row=16, columnspan=3, sticky="w")

        # Expand columns
        for i in range(4):
            frm.columnconfigure(i, weight=1)

    # ---------- file dialogs ----------
    def browse_protected(self):
        p = filedialog.askopenfilename(title="Select protected file")
        if p:
            self.protected_path.set(p)
            # compute hash and show
            try:
                h = sha256_file_path(p)
                self.protected_hash.set(h)
            except Exception as e:
                self.protected_hash.set("Error computing hash: " + str(e))

    def browse_wordlist(self):
        p = filedialog.askopenfilename(title="Select wordlist file")
        if p:
            self.wordlist_path.set(p)

    # ---------- installer ----------
    def install_pkgs(self):
        self.btn_install.config(state="disabled")
        self.status_text.set("Installing missing packages...")
        self.root.update_idletasks()
        ok, out = install_missing_packages(show_output=False)
        if ok:
            messagebox.showinfo("Install", "Packages installed (or already present).\nPlease restart the app if needed.")
        else:
            messagebox.showwarning("Install", "Install finished but there may be errors.\nSee console output for details.")
        # refresh modules
        self.modules = dynamic_imports()
        self.btn_install.config(state="normal")
        self.status_text.set("Idle")

    # ---------- start/cancel cracking ----------
    def start_crack(self):
        prot = self.protected_path.get().strip()
        wl = self.wordlist_path.get().strip()
        if not prot or not os.path.isfile(prot):
            messagebox.showerror("Error", "Select a valid protected file first.")
            return
        if not wl or not os.path.isfile(wl):
            messagebox.showerror("Error", "Select a valid wordlist file first.")
            return
        # load candidates (may raise)
        try:
            self.modules = dynamic_imports()
            candidates = load_candidates(wl, self.modules)
        except Exception as e:
            messagebox.showerror("Error loading wordlist", str(e))
            return
        if not candidates:
            messagebox.showerror("Error", "No candidates found in wordlist.")
            return

        # prepare UI and start thread
        self.btn_start.config(state="disabled")
        self.btn_cancel.config(state="normal")
        self.stop_event.clear()
        self.tried_count.set(0)
        self.found_password.set("")
        self.decrypted_hash.set("")
        self.status_text.set("Starting...")
        self.root.update_idletasks()

        # worker thread
        def worker():
            try:
                def progress_callback(idx, tried, current_pw, message, found_pw, decrypted_bytes):
                    # update UI in main thread via after
                    def ui_update():
                        self.tried_count.set(tried)
                        self.status_text.set(message)
                        if found_pw:
                            self.found_password.set(found_pw)
                            # compute decrypted hash
                            if decrypted_bytes is not None:
                                try:
                                    h = sha256_bytes(decrypted_bytes)
                                    self.decrypted_hash.set(h)
                                except Exception:
                                    self.decrypted_hash.set("Error hashing decrypted bytes")
                    self.root.after(1, ui_update)

                result = attempt_passwords(prot, candidates, self.modules, progress_callback, self.stop_event)
                # finish up UI
                def finish_ui():
                    if result:
                        self.status_text.set(f"Done. Password found using {result['method']}.")
                        self.found_password.set(result["password"])
                        try:
                            dec = result.get("decrypted_bytes")
                            if dec:
                                self.decrypted_hash.set(sha256_bytes(dec))
                        except Exception:
                            pass
                    else:
                        if self.stop_event.is_set():
                            self.status_text.set("Cancelled by user.")
                        else:
                            self.status_text.set("Finished. No password matched.")
                    self.btn_start.config(state="normal")
                    self.btn_cancel.config(state="disabled")
                self.root.after(1, finish_ui)
            except Exception as ex:
                tb = traceback.format_exc()
                print(tb)
                def err_ui():
                    messagebox.showerror("Error", f"Unexpected error:\n{ex}")
                    self.status_text.set("Error")
                    self.btn_start.config(state="normal")
                    self.btn_cancel.config(state="disabled")
                self.root.after(1, err_ui)

        self.worker_thread = threading.Thread(target=worker, daemon=True)
        self.worker_thread.start()

    def cancel_crack(self):
        if messagebox.askyesno("Cancel", "Stop the cracking process?"):
            self.stop_event.set()
            self.status_text.set("Cancelling...")

def main():
    root = Tk()
    app = App(root)
    root.geometry("900x620")
    root.mainloop()

if __name__ == "__main__":
    main()
