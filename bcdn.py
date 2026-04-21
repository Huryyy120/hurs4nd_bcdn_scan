#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import csv
import ssl
import socket
import json
import time
import concurrent.futures
from dataclasses import dataclass, asdict
from typing import Optional, List


# =========================
# COLORS
# =========================
class C:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    END = '\033[0m'


def color(text, c):
    return f"{c}{text}{C.END}"


def clear():
    os.system("clear")


# =========================
# MODEL
# =========================
@dataclass
class CertResult:
    target: str
    port: int
    matched: bool
    match_type: str
    subject: Optional[str]
    issuer: Optional[str]
    san: Optional[List[str]]
    error: Optional[str]
    response_time_ms: Optional[int]


# =========================
# HELPERS
# =========================
def extract_name_dict(name_tuple):
    """
    Converts cert subject/issuer structure to string.
    """
    parts = []
    try:
        for rdn in name_tuple:
            for k, v in rdn:
                parts.append(f"{k}={v}")
    except Exception:
        pass
    return ", ".join(parts)


def load_targets_from_file(path: str) -> List[str]:
    targets = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(line)
    return sorted(set(targets))


def save_results(results: List[CertResult], prefix: str = "hursand_bcdn"):
    os.makedirs("results", exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")

    csv_path = f"results/{prefix}_{ts}.csv"
    json_path = f"results/{prefix}_{ts}.json"
    matched_path = f"results/{prefix}_{ts}_matched.txt"
    unmatched_path = f"results/{prefix}_{ts}_unmatched.txt"
    errors_path = f"results/{prefix}_{ts}_errors.txt"

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "target", "port", "matched", "match_type",
                "subject", "issuer", "san", "error", "response_time_ms"
            ]
        )
        writer.writeheader()
        for r in results:
            row = asdict(r)
            row["san"] = "; ".join(r.san) if r.san else ""
            writer.writerow(row)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results], f, ensure_ascii=False, indent=2)

    with open(matched_path, "w", encoding="utf-8") as f:
        for r in results:
            if r.matched:
                san_text = ", ".join(r.san or [])
                f.write(f"{r.target} | {r.match_type} | {san_text}\n")

    with open(unmatched_path, "w", encoding="utf-8") as f:
        for r in results:
            if not r.matched and not r.error:
                f.write(f"{r.target}\n")

    with open(errors_path, "w", encoding="utf-8") as f:
        for r in results:
            if r.error:
                f.write(f"{r.target} | {r.error}\n")

    return csv_path, json_path, matched_path, unmatched_path, errors_path


# =========================
# CERT CHECKER
# =========================
def check_bcdn_cert(target: str, timeout: float = 4.0, port: int = 443) -> CertResult:
    start = time.time()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            # server_hostname deliberately set to example.com
            # because we want to inspect what cert this target returns under SNI
            with ctx.wrap_socket(sock, server_hostname="example.com") as ssock:
                cert = ssock.getpeercert()

                if not cert:
                    return CertResult(
                        target=target,
                        port=port,
                        matched=False,
                        match_type="none",
                        subject=None,
                        issuer=None,
                        san=None,
                        error="empty certificate",
                        response_time_ms=int((time.time() - start) * 1000),
                    )

                subject = extract_name_dict(cert.get("subject", []))
                issuer = extract_name_dict(cert.get("issuer", []))

                san_list = []
                for san_type, san_value in cert.get("subjectAltName", []):
                    if san_type == "DNS":
                        san_list.append(san_value)

                joined = " | ".join(
                    [
                        subject or "",
                        issuer or "",
                        " ".join(san_list)
                    ]
                ).lower()

                matched = False
                match_type = "none"

                if "*.b-cdn.net" in joined:
                    matched = True
                    match_type = "wildcard"
                elif "b-cdn.net" in joined:
                    matched = True
                    match_type = "plain"

                return CertResult(
                    target=target,
                    port=port,
                    matched=matched,
                    match_type=match_type,
                    subject=subject,
                    issuer=issuer,
                    san=san_list,
                    error=None,
                    response_time_ms=int((time.time() - start) * 1000),
                )

    except Exception as e:
        return CertResult(
            target=target,
            port=port,
            matched=False,
            match_type="none",
            subject=None,
            issuer=None,
            san=None,
            error=str(e),
            response_time_ms=int((time.time() - start) * 1000),
        )


# =========================
# UI
# =========================
class ScannerApp:
    def __init__(self):
        self.threads = 30
        self.timeout = 4.0
        self.port = 443
        self.last_results: List[CertResult] = []

    def banner(self):
        print(color(r"""
██╗  ██╗██╗   ██╗██████╗ ███████╗ █████╗ ███╗   ██╗██████╗ 
██║  ██║██║   ██║██╔══██╗██╔════╝██╔══██╗████╗  ██║██╔══██╗
███████║██║   ██║██████╔╝███████╗███████║██╔██╗ ██║██║  ██║
██╔══██║██║   ██║██╔══██╗╚════██║██╔══██║██║╚██╗██║██║  ██║
██║  ██║╚██████╔╝██║  ██║███████║██║  ██║██║ ╚████║██████╔╝
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝
        """, C.CYAN))
        print(color("Hursand bcdn scanner", C.WHITE))
        print(color("TXT TLS Banner / Certificate Checker", C.DIM))
        print()

    def pause(self):
        input(color("\nPress Enter...", C.DIM))

    def menu(self):
        print(color("1) Scan from TXT file", C.GREEN))
        print(color("2) Settings", C.YELLOW))
        print(color("3) View last results", C.YELLOW))
        print(color("4) Save last results again", C.YELLOW))
        print(color("0) Exit", C.RED))
        print()

    def settings_menu(self):
        while True:
            clear()
            self.banner()
            print(color("SETTINGS\n", C.BOLD))
            print(f"1) Threads : {self.threads}")
            print(f"2) Timeout : {self.timeout}")
            print(f"3) Port    : {self.port}")
            print("0) Back\n")

            choice = input("Select: ").strip()

            if choice == "0":
                return
            elif choice == "1":
                try:
                    v = int(input("Threads (1-200): ").strip())
                    if 1 <= v <= 200:
                        self.threads = v
                except:
                    pass
            elif choice == "2":
                try:
                    v = float(input("Timeout seconds (1-20): ").strip())
                    if 1 <= v <= 20:
                        self.timeout = v
                except:
                    pass
            elif choice == "3":
                try:
                    v = int(input("Port: ").strip())
                    if 1 <= v <= 65535:
                        self.port = v
                except:
                    pass

    def scan_file(self):
        clear()
        self.banner()

        path = input("Enter TXT file path: ").strip()
        if not path:
            return

        if not os.path.exists(path):
            print(color("[!] File not found", C.RED))
            self.pause()
            return

        targets = load_targets_from_file(path)
        if not targets:
            print(color("[!] No targets found in file", C.RED))
            self.pause()
            return

        print(color(f"\n[+] Targets loaded: {len(targets)}", C.GREEN))
        print(color(f"[+] Threads: {self.threads}", C.CYAN))
        print(color(f"[+] Timeout: {self.timeout}s", C.CYAN))
        print(color(f"[+] Port: {self.port}", C.CYAN))

        confirm = input("\nStart scan? [y/N]: ").strip().lower()
        if confirm != "y":
            return

        results = []
        done = 0
        matched_count = 0
        error_count = 0
        started = time.time()

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_map = {
                executor.submit(check_bcdn_cert, t, self.timeout, self.port): t
                for t in targets
            }

            for future in concurrent.futures.as_completed(future_map):
                done += 1
                result = future.result()
                results.append(result)

                if result.matched:
                    matched_count += 1
                    print(color(
                        f"\n[+] MATCH: {result.target} | {result.match_type} | {result.response_time_ms}ms",
                        C.GREEN
                    ))
                elif result.error:
                    error_count += 1

                print(
                    f"\r[{done}/{len(targets)}] matched={matched_count} errors={error_count}   ",
                    end="",
                    flush=True
                )

        print()
        elapsed = time.time() - started
        self.last_results = results

        csv_path, json_path, matched_path, unmatched_path, errors_path = save_results(results)

        print(color(f"\n[✓] Scan completed in {elapsed:.1f}s", C.GREEN))
        print(color(f"[✓] Total: {len(results)}", C.GREEN))
        print(color(f"[✓] Matched: {matched_count}", C.GREEN))
        print(color(f"[✓] Errors: {error_count}", C.GREEN))
        print()
        print(csv_path)
        print(json_path)
        print(matched_path)
        print(unmatched_path)
        print(errors_path)

        self.pause()

    def view_last_results(self):
        clear()
        self.banner()

        if not self.last_results:
            print(color("No results yet.", C.YELLOW))
            self.pause()
            return

        matched = [r for r in self.last_results if r.matched]
        unmatched = [r for r in self.last_results if not r.matched and not r.error]
        errors = [r for r in self.last_results if r.error]

        print(color(f"Total    : {len(self.last_results)}", C.CYAN))
        print(color(f"Matched  : {len(matched)}", C.GREEN))
        print(color(f"Unmatched: {len(unmatched)}", C.YELLOW))
        print(color(f"Errors   : {len(errors)}", C.RED))
        print()

        print(color("Top matched:\n", C.BOLD))
        for r in matched[:30]:
            san_text = ", ".join(r.san or [])
            print(f"{r.target} | {r.match_type} | {san_text}")

        self.pause()

    def save_again(self):
        clear()
        self.banner()

        if not self.last_results:
            print(color("No results to save.", C.YELLOW))
            self.pause()
            return

        prefix = input("Enter output prefix [hursand_bcdn]: ").strip() or "hursand_bcdn"
        csv_path, json_path, matched_path, unmatched_path, errors_path = save_results(self.last_results, prefix)

        print(color("\nSaved:", C.GREEN))
        print(csv_path)
        print(json_path)
        print(matched_path)
        print(unmatched_path)
        print(errors_path)
        self.pause()

    def run(self):
        while True:
            clear()
            self.banner()
            self.menu()

            choice = input("Select option: ").strip()

            if choice == "0":
                print(color("\nBye.\n", C.CYAN))
                break
            elif choice == "1":
                self.scan_file()
            elif choice == "2":
                self.settings_menu()
            elif choice == "3":
                self.view_last_results()
            elif choice == "4":
                self.save_again()


if __name__ == "__main__":
    ScannerApp().run()
PY