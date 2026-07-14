#!/usr/bin/env python3
"""Desktop GUI for checking passwords with the HIBP k-anonymity API."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import ttk
import urllib.error

from hibp_password_checker import check_password, sha1_parts


class HIBPApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("HIBP Password Privacy Checker")
        self.geometry("680x500")
        self.minsize(620, 460)
        self.configure(bg="#0f172a")
        self.password = tk.StringVar()
        self.show_password = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="พร้อมตรวจสอบ")
        self.prefix_text = tk.StringVar(value="SHA-1 prefix ที่ส่ง: —")
        self._build_ui()

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Card.TFrame", background="#1e293b")
        style.configure("Title.TLabel", background="#0f172a", foreground="white", font=("Segoe UI", 22, "bold"))
        style.configure("Sub.TLabel", background="#0f172a", foreground="#94a3b8", font=("Segoe UI", 10))
        style.configure("Card.TLabel", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 11))
        style.configure("Info.TLabel", background="#1e293b", foreground="#38bdf8", font=("Consolas", 11, "bold"))
        style.configure("Accent.TButton", font=("Segoe UI", 11, "bold"), padding=10)

        ttk.Label(self, text="HIBP Password Privacy Checker", style="Title.TLabel").pack(pady=(28, 2))
        ttk.Label(self, text="Python Desktop GUI • ตรวจเมื่อกดปุ่ม • ไม่ส่งรหัสผ่านหรือ hash เต็ม", style="Sub.TLabel").pack()

        card = ttk.Frame(self, style="Card.TFrame", padding=24)
        card.pack(fill="both", expand=True, padx=34, pady=24)
        ttk.Label(card, text="รหัสผ่านที่ต้องการตรวจสอบ", style="Card.TLabel").pack(anchor="w")

        row = ttk.Frame(card, style="Card.TFrame")
        row.pack(fill="x", pady=(8, 8))
        self.entry = ttk.Entry(row, textvariable=self.password, show="•", font=("Segoe UI", 13))
        self.entry.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(row, text="แสดง", variable=self.show_password, command=self._toggle_password).pack(side="left", padx=(10, 0))
        self.entry.bind("<Return>", lambda _event: self.start_check())

        ttk.Label(card, textvariable=self.prefix_text, style="Info.TLabel").pack(anchor="w", pady=(4, 12))
        self.check_button = ttk.Button(card, text="ตรวจสอบกับ HIBP", style="Accent.TButton", command=self.start_check)
        self.check_button.pack(fill="x")

        self.progress = ttk.Progressbar(card, mode="indeterminate")
        self.progress.pack(fill="x", pady=(14, 4))
        ttk.Label(card, textvariable=self.status, style="Card.TLabel").pack(anchor="w")

        self.result = tk.Label(card, text="กรอกรหัสผ่านแล้วกดตรวจสอบ", bg="#1e293b", fg="#cbd5e1", font=("Segoe UI", 15, "bold"), wraplength=560, justify="left")
        self.result.pack(fill="x", pady=(22, 10), anchor="w")
        self.advice = tk.Label(card, text="ข้อมูลทั้งหมดถูกเปรียบเทียบภายในเครื่องด้วยหลัก k-anonymity", bg="#1e293b", fg="#94a3b8", font=("Segoe UI", 10), wraplength=560, justify="left")
        self.advice.pack(fill="x", anchor="w")
        self.entry.focus_set()

    def _toggle_password(self) -> None:
        self.entry.configure(show="" if self.show_password.get() else "•")

    def start_check(self) -> None:
        password = self.password.get()
        if not password:
            self.result.configure(text="กรุณากรอกรหัสผ่านก่อนตรวจสอบ", fg="#fbbf24")
            return

        prefix, _ = sha1_parts(password)
        self.prefix_text.set(f"SHA-1 prefix ที่ส่ง: {prefix} (เพียง 5 ตัว)")
        self.password.set("")  # Do not retain the password in the UI while the request runs.
        self.check_button.configure(state="disabled")
        self.status.set("กำลังติดต่อ HIBP…")
        self.result.configure(text="กำลังตรวจสอบ", fg="#38bdf8")
        self.progress.start(12)
        threading.Thread(target=self._check_worker, args=(password,), daemon=True).start()

    def _check_worker(self, password: str) -> None:
        try:
            count = check_password(password)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self.after(0, self._show_error, str(exc))
        else:
            self.after(0, self._show_result, count)

    def _finish(self) -> None:
        self.progress.stop()
        self.check_button.configure(state="normal")
        self.status.set("ตรวจสอบเสร็จแล้ว")
        self.entry.focus_set()

    def _show_result(self, count: int) -> None:
        self._finish()
        if count > 0:
            self.result.configure(text=f"⚠ พบรหัสผ่านนี้ใน HIBP จำนวน {count:,} ครั้ง", fg="#fb7185")
            self.advice.configure(text="ควรหยุดใช้รหัสผ่านนี้ เปลี่ยนเป็นรหัสผ่านที่ยาวและไม่ซ้ำ และเปิดใช้ MFA")
        else:
            self.result.configure(text="✓ ไม่พบรหัสผ่านนี้ใน HIBP (0 ครั้ง)", fg="#4ade80")
            self.advice.configure(text="ไม่พบไม่ได้แปลว่าปลอดภัยเสมอไป ควรใช้รหัสผ่านยาว ไม่ซ้ำ และเปิดใช้ MFA")

    def _show_error(self, message: str) -> None:
        self._finish()
        self.status.set("เกิดข้อผิดพลาด")
        self.result.configure(text="ไม่สามารถติดต่อ HIBP ได้", fg="#fbbf24")
        self.advice.configure(text=f"ตรวจสอบอินเทอร์เน็ตแล้วลองใหม่: {message}")


if __name__ == "__main__":
    HIBPApp().mainloop()
