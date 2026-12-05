#!/usr/bin/env python3
"""
Standalone EtherHiding / ClearShort Verification & Offline Deobfuscation Script
Case: HTB Sherlock — Chameleon (ID: 1938)

Capabilities (OPSEC-safe, zero connections to attacker C2/phishing domains):
  1. Extract and Base64-decode the injected ClearShort loader from Site.html.
  2. Optionally query public read-only BNB Smart Chain Testnet JSON-RPC
     (eth_call, selector 0x6d4ce63c = get()) to inspect Stage-1 and Stage-2
     on-chain smart contract payloads.
  3. Decode Stage-3 PowerShell substitution-obfuscated hex payloads ($kkzik)
     from Windows PowerShell Event ID 400 logs.
"""

import argparse
import base64
import gzip
import json
import re
import sys
import urllib.request
from pathlib import Path

BSC_TESTNET_RPC = "https://data-seed-prebsc-1-s1.binance.org:8545/"
STAGE1_CONTRACT = "0xA1decFB75C8C0CA28C10517ce56B710baf727d2e"
STAGE2_WIN_CONTRACT = "0x46790e2Ac7F3CA5a7D1bfCe312d11E91d23383Ff"
GET_SELECTOR = "0x6d4ce63c"  # keccak256("get()")[:4]


def extract_site_loader(site_html: Path) -> str:
    html = site_html.read_text(encoding="utf-8", errors="replace")
    m = re.search(r'<script[^>]+src="data:text/javascript;base64,([^"]+)"', html)
    if not m:
        raise ValueError("No data:text/javascript;base64 script tag found in Site.html")
    return base64.b64decode(m.group(1)).decode("utf-8", errors="replace")


def eth_call_get(contract: str, rpc_url: str = BSC_TESTNET_RPC) -> str:
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 97,
        "method": "eth_call",
        "params": [{"to": contract, "data": GET_SELECTOR}, "latest"],
    }).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "Mozilla/5.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        res = json.loads(resp.read().decode("utf-8"))
    raw = bytes.fromhex(res["result"][2:])
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset : offset + 32], "big")
    return raw[offset + 32 : offset + 32 + length].decode("utf-8", errors="replace")


def decode_kkzik_encoded_command(b64_utf16le: str) -> str:
    outer = base64.b64decode(b64_utf16le).decode("utf-16le", errors="replace")
    m = re.search(r"\('([^']+)'", outer)
    if not m:
        return outer
    hex_str = m.group(1).replace("!", "4").replace(">", "5")
    return bytes.fromhex(hex_str).decode("utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser(description="Chameleon EtherHiding / ClearShort offline verifier")
    ap.add_argument("--site", type=Path, help="Path to evidence Site.html")
    ap.add_argument("--query-bsc", action="store_true", help="Perform read-only eth_call against BSC Testnet RPC")
    ap.add_argument("--kkzik-b64", type=str, help="Decode Stage-3 PowerShell -enCOdeDC Base64 string")
    args = ap.parse_args()

    if args.site:
        loader = extract_site_loader(args.site)
        print(f"[+] Extracted injected data-URI script from {args.site} ({len(loader)} bytes)")
        print(loader[:400] + "\n...")

    if args.query_bsc:
        print(f"[+] Querying Stage-1 contract {STAGE1_CONTRACT} via eth_call({GET_SELECTOR})...")
        s1_b64 = eth_call_get(STAGE1_CONTRACT)
        s1_js = base64.b64decode(s1_b64.strip()).decode("utf-8", errors="replace")
        print(f"    Stage-1 decoded JS length: {len(s1_js)} bytes")
        addrs = re.findall(r"0x[a-fA-F0-9]{40}", s1_js)
        print(f"    Referenced Stage-2 contracts: {addrs}")

        print(f"[+] Querying Stage-2 Windows contract {STAGE2_WIN_CONTRACT} via eth_call({GET_SELECTOR})...")
        s2_b64 = eth_call_get(STAGE2_WIN_CONTRACT)
        s2_js = base64.b64decode(s2_b64.strip()).decode("utf-8", errors="replace")
        m_gz = re.search(r'atob\("([A-Za-z0-9+/=]+)"\)', s2_js)
        if m_gz:
            inner = gzip.decompress(base64.b64decode(m_gz.group(1))).decode("utf-8", errors="replace")
            print(f"    Stage-2 decompressed inner JS length: {len(inner)} bytes")
            track = re.findall(r"0x[a-fA-F0-9]{40}", inner)
            print(f"    Referenced tracking contract(s): {track}")

    if args.kkzik_b64:
        print("[+] Decoded Stage-3 $kkzik payload:")
        print(decode_kkzik_encoded_command(args.kkzik_b64))

    return 0


if __name__ == "__main__":
    sys.exit(main())
