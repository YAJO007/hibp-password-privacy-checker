#!/usr/bin/env python3
"""Check a password against HIBP Pwned Passwords using k-anonymity."""

from __future__ import annotations

import getpass
import hashlib
import sys
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/{}"
USER_AGENT = "MSU-Bonus6-HIBP-Password-Checker/1.0"


def sha1_parts(password: str) -> tuple[str, str]:
    """Return the five-character prefix and remaining suffix of a SHA-1 hash."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_count(response_text: str, wanted_suffix: str) -> int:
    """Find a hash suffix in an HIBP range response; padded zero rows are harmless."""
    for line in response_text.splitlines():
        try:
            suffix, count = line.strip().split(":", 1)
        except ValueError:
            continue
        if suffix.upper() == wanted_suffix.upper():
            return int(count)
    return 0


def check_password(password: str, timeout: float = 10.0) -> int:
    """Return how many times password appears in HIBP without sending it or its full hash."""
    prefix, suffix = sha1_parts(password)
    request = urllib.request.Request(
        API_URL.format(prefix),
        headers={"Add-Padding": "true", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8")
    return parse_count(body, suffix)


def main() -> int:
    print("=== HIBP Password Checker (k-anonymity) ===")
    print("รหัสผ่านจะไม่แสดงบนจอ และส่งไปยัง HIBP เพียง 5 ตัวแรกของ SHA-1 hash\n")
    password = getpass.getpass("กรอกรหัสผ่านที่ต้องการตรวจสอบ: ")
    if not password:
        print("ข้อผิดพลาด: กรุณากรอกรหัสผ่าน", file=sys.stderr)
        return 2

    try:
        count = check_password(password)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"ติดต่อ HIBP ไม่สำเร็จ: {exc}", file=sys.stderr)
        return 1

    if count:
        print("ผลลัพธ์: พบรหัสผ่านนี้ใน HIBP")
        print(f"จำนวนที่พบ: {count:,} ครั้ง")
        print("คำแนะนำ: หยุดใช้รหัสผ่านนี้ เปลี่ยนเป็นรหัสผ่านที่ไม่ซ้ำ และเปิดใช้ MFA")
    else:
        print("ผลลัพธ์: ไม่พบรหัสผ่านนี้ใน HIBP")
        print("จำนวนที่พบ: 0 ครั้ง")
        print("หมายเหตุ: ไม่พบไม่ได้แปลว่าปลอดภัยเสมอไป ควรใช้รหัสผ่านยาวและไม่ซ้ำ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
