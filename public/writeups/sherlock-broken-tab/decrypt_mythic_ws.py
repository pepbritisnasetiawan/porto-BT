#!/usr/bin/env python3
"""Standalone Mythic WebSocket C2 decryptor for HTB Sherlock: Broken Tab."""
import base64
import json
import re
import subprocess
import sys
import urllib.parse
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

AES_KEY_B64 = "RKO8QXxJUvBOIwdazffk0kuxaP0fU2QeDH1YGEUiVdo="


def decrypt_pcap(pcap_path: str) -> None:
    key = base64.b64decode(AES_KEY_B64)
    out = subprocess.check_output(
        [
            "tshark",
            "-r",
            pcap_path,
            "-Y",
            "websocket",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "frame.time_utc",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "websocket.payload.text",
        ]
    ).decode(errors="ignore")

    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 5 or not parts[4].strip():
            continue
        fno, ts, src, dst, payload = parts[0], parts[1], parts[2], parts[3], parts[4]
        for m in re.finditer(r'"data"\s*:\s*"([^"]+)"', payload):
            raw = base64.b64decode(m.group(1))
            iv, ct = raw[36:52], raw[52:-32]
            pt = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16).decode(errors="ignore")
            if "payment_info" in pt:
                print(f"[Frame {fno}] {ts} {src} -> {dst} (contains payment_info):")
                obj = json.loads(pt)
                for resp in obj.get("responses", []):
                    for cookie in json.loads(resp.get("user_output", "[]")):
                        if cookie.get("name") == "payment_info":
                            print("  Decoded payment_info:", urllib.parse.unquote(cookie["value"]))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <incident.pcap>")
        sys.exit(1)
    decrypt_pcap(sys.argv[1])
