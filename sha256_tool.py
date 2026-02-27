#!/usr/bin/env python3
"""
sha256_tool.py — A command-line SHA-256 hashing utility.

SHA-256 is a cryptographic hash function that produces a fixed-length
256-bit (32-byte) digest from any input. It is deterministic, one-way,
and collision-resistant, making it widely used for data integrity checks,
password storage, and digital signatures.

Usage:
    python sha256_tool.py                  # interactive mode
    python sha256_tool.py -s "hello"       # hash a string directly
    python sha256_tool.py -f path/to/file  # hash a file
    python sha256_tool.py --help           # show help
"""

import hashlib      # Standard library: provides access to SHA-256 and other hash algorithms
import argparse     # Standard library: parses command-line arguments cleanly
import sys          # Standard library: used for sys.exit() and stderr output
import os           # Standard library: used for file existence / size checks


# ─── ANSI colour helpers (gracefully disabled on Windows if unsupported) ──────

def supports_color() -> bool:
    """Return True if the terminal is likely to support ANSI escape codes."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

GREEN  = "\033[92m" if supports_color() else ""
CYAN   = "\033[96m" if supports_color() else ""
YELLOW = "\033[93m" if supports_color() else ""
RED    = "\033[91m" if supports_color() else ""
BOLD   = "\033[1m"  if supports_color() else ""
RESET  = "\033[0m"  if supports_color() else ""


# ─── Core hashing logic ───────────────────────────────────────────────────────

def hash_string(text: str) -> dict:
    """
    Hash a plain-text string using SHA-256 and return diagnostic information.

    Steps:
      1. Encode the Python str → bytes using UTF-8, because hashlib
         operates on raw bytes, not Unicode strings.
      2. Create a new SHA-256 hash object via hashlib.sha256().
      3. Feed the bytes into the hasher with .update().
      4. Retrieve the finished digest with .hexdigest(), which returns
         the 64-character lowercase hexadecimal representation of the
         256-bit (32-byte) binary digest.
    """

    # Step 1 — Encode the string to bytes.
    # SHA-256 works on raw bytes; UTF-8 is the standard encoding choice.
    encoded: bytes = text.encode("utf-8")

    # Step 2 — Instantiate the SHA-256 hash object.
    # hashlib.sha256() initialises the internal state of the algorithm.
    hasher = hashlib.sha256()

    # Step 3 — Feed data into the hasher.
    # .update() can be called multiple times for streaming; here we call
    # it once with the full payload.
    hasher.update(encoded)

    # Step 4 — Finalise and retrieve the hexadecimal digest.
    # .hexdigest() returns a 64-character string (each byte → 2 hex digits).
    hex_digest: str = hasher.hexdigest()

    return {
        "source"     : "string",
        "input"      : text,
        "byte_length": len(encoded),
        "hex_digest" : hex_digest,
        "bit_length" : len(bytes.fromhex(hex_digest)) * 8,   # always 256
    }


def hash_file(filepath: str, chunk_size: int = 65_536) -> dict:
    """
    Hash the contents of a file using SHA-256 and return diagnostic info.

    Files can be arbitrarily large, so we read them in chunks rather than
    loading the entire file into memory at once.  hashlib supports this
    via repeated .update() calls — the final digest is exactly the same
    as if all bytes were passed in a single call.

    Steps:
      1. Validate that the path exists and is a regular file.
      2. Open the file in binary mode ('rb').
      3. Read successive chunks and call hasher.update() for each one.
      4. After EOF, call .hexdigest() to obtain the final hash.
    """

    # Step 1 — Validate the path before attempting to open it.
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"No such file: '{filepath}'")
    if not os.path.isfile(filepath):
        raise ValueError(f"Path is not a regular file: '{filepath}'")

    file_size: int = os.path.getsize(filepath)

    # Step 2 — Instantiate a fresh SHA-256 hasher.
    hasher = hashlib.sha256()

    # Step 3 — Stream the file through the hasher in chunks.
    # Using 'rb' (read binary) ensures no newline translation or encoding
    # conversion happens, which would silently alter the hash on some OSes.
    bytes_read: int = 0
    with open(filepath, "rb") as fh:
        while True:
            chunk: bytes = fh.read(chunk_size)
            if not chunk:           # empty bytes signals end-of-file
                break
            hasher.update(chunk)    # feed this chunk into the running hash
            bytes_read += len(chunk)

    # Step 4 — Retrieve the finished digest.
    hex_digest: str = hasher.hexdigest()

    return {
        "source"     : "file",
        "input"      : filepath,
        "byte_length": bytes_read,
        "file_size"  : file_size,
        "hex_digest" : hex_digest,
        "bit_length" : len(bytes.fromhex(hex_digest)) * 8,   # always 256
    }


# ─── Output formatting ────────────────────────────────────────────────────────

def print_result(result: dict) -> None:
    """
    Pretty-print the hashing result with step-by-step context.

    The 64-character hex digest is split into 8 groups of 8 characters
    to improve readability (this is cosmetic only — the hash itself is
    one continuous string).
    """
    source     = result["source"]
    hex_digest = result["hex_digest"]
    label      = result["input"] if source == "string" else os.path.basename(result["input"])

    # Break the 64-char digest into groups of 8 for easier visual inspection
    grouped = " ".join(hex_digest[i:i+8] for i in range(0, len(hex_digest), 8))

    print()
    print(f"{BOLD}{'─' * 60}{RESET}")
    print(f"{BOLD}  SHA-256 Hash Result{RESET}")
    print(f"{'─' * 60}")

    if source == "string":
        print(f"  {CYAN}Input string  :{RESET} {repr(label)}")
        print(f"  {CYAN}Encoded bytes :{RESET} {result['byte_length']} bytes")
    else:
        print(f"  {CYAN}File          :{RESET} {result['input']}")
        print(f"  {CYAN}File size     :{RESET} {result['file_size']:,} bytes")

    print(f"  {CYAN}Digest length :{RESET} {result['bit_length']} bits / "
          f"{result['bit_length'] // 8} bytes / "
          f"{len(hex_digest)} hex chars")

    print()
    print(f"  {YELLOW}Grouped (8×8) :{RESET}")
    print(f"    {grouped}")
    print()
    print(f"  {GREEN}{BOLD}SHA-256 Hash  :{RESET}")
    print(f"    {GREEN}{hex_digest}{RESET}")
    print(f"{'─' * 60}")
    print()


# ─── Interactive mode ─────────────────────────────────────────────────────────

def interactive_mode() -> None:
    """
    Run a simple REPL-style loop that repeatedly prompts the user to
    hash strings or files until they choose to quit.
    """
    print(f"\n{BOLD}SHA-256 Hashing Tool — Interactive Mode{RESET}")
    print("Type 'q' or 'quit' at any prompt to exit.\n")

    while True:
        # Ask whether the user wants to hash a string or a file
        print(f"What would you like to hash?")
        print(f"  {CYAN}[1]{RESET} String")
        print(f"  {CYAN}[2]{RESET} File")
        print(f"  {CYAN}[q]{RESET} Quit")

        choice = input("\nChoice: ").strip().lower()

        if choice in ("q", "quit"):
            print("\nGoodbye!")
            break

        elif choice == "1":
            # ── Hash a string ──────────────────────────────────────────────
            text = input("Enter string to hash: ")

            # Validation: refuse to hash the empty string silently
            if not text:
                print(f"{YELLOW}⚠  Input is empty. Please enter at least one character.{RESET}\n")
                continue

            try:
                result = hash_string(text)
                print_result(result)
            except Exception as exc:
                print(f"{RED}Error: {exc}{RESET}\n")

        elif choice == "2":
            # ── Hash a file ────────────────────────────────────────────────
            filepath = input("Enter file path: ").strip()

            if not filepath:
                print(f"{YELLOW}⚠  No path entered.{RESET}\n")
                continue

            try:
                result = hash_file(filepath)
                print_result(result)
            except (FileNotFoundError, ValueError, PermissionError) as exc:
                print(f"{RED}Error: {exc}{RESET}\n")

        else:
            print(f"{YELLOW}⚠  Invalid choice. Please enter 1, 2, or q.{RESET}\n")


# ─── CLI argument parsing ─────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sha256_tool",
        description=(
            "A SHA-256 hashing utility that can hash strings and files.\n"
            "Run without arguments to enter interactive mode."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python sha256_tool.py -s 'Hello, World!'\n"
            "  python sha256_tool.py -f /etc/hosts\n"
            "  python sha256_tool.py          # interactive mode\n"
        ),
    )

    # Mutually exclusive: the user can hash either a string OR a file,
    # but not both in a single invocation.
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-s", "--string",
        metavar="TEXT",
        help="Hash the given string.",
    )
    group.add_argument(
        "-f", "--file",
        metavar="PATH",
        help="Hash the contents of the given file.",
    )

    return parser


# ─── Entry point ──────────────────────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    # No flags supplied → drop into the interactive REPL
    if args.string is None and args.file is None:
        interactive_mode()
        return

    # ── Non-interactive: string mode ───────────────────────────────────────
    if args.string is not None:
        if not args.string:
            # argparse passes an empty string if the user writes -s ""
            parser.error("String argument must not be empty.")

        try:
            result = hash_string(args.string)
            print_result(result)
        except Exception as exc:
            print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
            sys.exit(1)

    # ── Non-interactive: file mode ─────────────────────────────────────────
    elif args.file is not None:
        try:
            result = hash_file(args.file)
            print_result(result)
        except (FileNotFoundError, ValueError, PermissionError) as exc:
            print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
