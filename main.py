"""
main.py
-------
Terminal entry point for the Secure LMS cybersecurity system.

Run with:
    source .venv/bin/activate
    python main.py

Or directly:
    .venv/bin/python3 main.py

Module orchestration
--------------------
  auth          → registration, login, session
  steganography → embed/extract key into/from PNG
  file_processor→ split/merge file chunks
  encryption    → AES / Blowfish per-chunk encrypt/decrypt
  hashing       → SHA-256 generate/verify/persist
  database      → user + file metadata persistence
"""

import os
import sys
import shutil
import tempfile
from pathlib import Path

# ── Rich terminal UI ──────────────────────────────────────────────────────────
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.text    import Text
from rich.prompt  import Prompt, Confirm
from rich         import box
from rich.progress import (
    Progress, SpinnerColumn, BarColumn,
    TextColumn, TimeElapsedColumn
)

# ── Questionary interactive menus ─────────────────────────────────────────────
import questionary
from questionary import Style as QStyle

# ── Project modules ───────────────────────────────────────────────────────────
from config import (
    STORAGE_DIR, CARRIER_IMAGE,
    CHUNKS_SUBDIR, HASHES_SUBDIR, STEGO_SUBDIR,
    DEFAULT_CIPHER,
)
from db.database        import init_db, get_file_records, get_file_record, delete_file_record
from modules.auth       import register_user, login_user, clear_session, get_session
from modules.steganography  import embed_key, extract_key
from modules.file_processor import split_file, merge_chunks, get_chunk_paths, get_chunks_dir
from modules.encryption     import generate_key, encrypt_chunk, decrypt_chunk
from modules.hashing        import hash_file, verify_file, save_hash, load_hash

# ── Console + style ───────────────────────────────────────────────────────────
console = Console()

MENU_STYLE = QStyle([
    ("qmark",        "fg:#00d7af bold"),
    ("question",     "fg:#ffffff bold"),
    ("answer",       "fg:#00d7af bold"),
    ("pointer",      "fg:#00d7af bold"),
    ("highlighted",  "fg:#00d7af bold"),
    ("selected",     "fg:#00d7af"),
    ("separator",    "fg:#555555"),
    ("instruction",  "fg:#888888 italic"),
])


# ════════════════════════════════════════════════════════════════
# BANNER
# ════════════════════════════════════════════════════════════════

def show_banner() -> None:
    """Render the ASCII art banner and tagline."""
    art = Text(justify="center")
    art.append("\n")
    art.append("  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗\n",  style="bold cyan")
    art.append("  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝\n",  style="bold cyan")
    art.append("  ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗  \n",  style="bold bright_cyan")
    art.append("  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝  \n",  style="bold bright_cyan")
    art.append("  ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗\n",  style="bold white")
    art.append("  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝\n", style="bold white")
    art.append("\n")
    art.append("       Secure Cloud LMS  ·  Cybersecurity Suite\n",       style="dim white")
    art.append("  AES-256 · Blowfish · SHA-256 · LSB Steganography\n\n",   style="dim cyan")

    console.print(Panel(art, border_style="cyan", padding=(0, 2)))


# ════════════════════════════════════════════════════════════════
# HELPERS
# ════════════════════════════════════════════════════════════════

def _user_storage(username: str) -> dict[str, str]:
    """
    Return a dict of all storage subdirectory paths for *username*.
    Directories are created if they don't exist.
    """
    base   = os.path.join(STORAGE_DIR, username)
    paths  = {
        "base":   base,
        "chunks": os.path.join(base, CHUNKS_SUBDIR),
        "hashes": os.path.join(base, HASHES_SUBDIR),
        "stego":  os.path.join(base, STEGO_SUBDIR),
    }
    for p in paths.values():
        os.makedirs(p, exist_ok=True)
    return paths


def _stego_path(username: str, filename: str) -> str:
    """Canonical path for the stego PNG for a given (user, file) pair."""
    stem = Path(filename).stem
    return os.path.join(STORAGE_DIR, username, STEGO_SUBDIR, f"{stem}.png")


def _hash_path(username: str, filename: str) -> str:
    """Canonical path for the .hash file for a given (user, file) pair."""
    stem = Path(filename).stem
    return os.path.join(STORAGE_DIR, username, HASHES_SUBDIR, f"{stem}.hash")


def _print_success(msg: str) -> None:
    console.print(f"\n  [bold green]✔[/]  {msg}\n")


def _print_error(msg: str) -> None:
    console.print(f"\n  [bold red]✘[/]  {msg}\n")


def _print_info(msg: str) -> None:
    console.print(f"  [bold cyan]→[/]  {msg}")


def _section(title: str) -> None:
    console.print(f"\n[bold cyan]━━  {title}[/]\n")


# ════════════════════════════════════════════════════════════════
# REGISTRATION FLOW
# ════════════════════════════════════════════════════════════════

def register_flow() -> None:
    """Prompt for new credentials and register the user."""
    _section("Create Account")

    username = Prompt.ask("  [bold]Username[/]")
    password = Prompt.ask("  [bold]Password[/]", password=True)
    confirm  = Prompt.ask("  [bold]Confirm Password[/]", password=True)

    if password != confirm:
        _print_error("Passwords do not match.")
        return

    with console.status("[cyan]Creating account…[/]", spinner="dots"):
        ok, msg = register_user(username, password)

    if ok:
        _print_success(msg)
    else:
        _print_error(msg)


# ════════════════════════════════════════════════════════════════
# LOGIN FLOW
# ════════════════════════════════════════════════════════════════

def login_flow() -> str | None:
    """
    Prompt for credentials and authenticate.

    Returns
    -------
    username string on success, None on failure.
    """
    _section("Login")

    username = Prompt.ask("  [bold]Username[/]")
    password = Prompt.ask("  [bold]Password[/]", password=True)

    with console.status("[cyan]Authenticating…[/]", spinner="dots"):
        ok, msg = login_user(username, password)

    if ok:
        _print_success(msg)
        return username
    else:
        _print_error(msg)
        return None


# ════════════════════════════════════════════════════════════════
# LIST FILES FLOW
# ════════════════════════════════════════════════════════════════

def list_files_flow(username: str) -> None:
    """Display a rich table of all files uploaded by *username*."""
    _section("My Uploaded Files")

    records = get_file_records(username)
    if not records:
        _print_info("No files uploaded yet.")
        return

    table = Table(
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=False,
        padding=(0, 1),
    )
    table.add_column("#",             style="dim",         width=4,  justify="right")
    table.add_column("Filename",      style="bold white",  min_width=20)
    table.add_column("Chunks",        style="cyan",        width=8,  justify="center")
    table.add_column("Cipher",        style="green",       width=10, justify="center")
    table.add_column("SHA-256 (prefix)", style="dim",      width=18)
    table.add_column("Uploaded At",   style="dim white",   width=22)

    for i, r in enumerate(records, 1):
        table.add_row(
            str(i),
            r["original_name"],
            str(r["chunk_count"]),
            r["cipher"],
            r["hash_value"][:16] + "…",
            r["uploaded_at"][:19].replace("T", "  "),
        )

    console.print(table)


# ════════════════════════════════════════════════════════════════
# UPLOAD FLOW
# ════════════════════════════════════════════════════════════════

def upload_flow(username: str) -> None:
    """
    Full upload pipeline:
      hash → generate key → embed key (LSB stego) →
      split → encrypt each chunk → save hash → record in DB
    """
    _section("Upload File")

    # ── 1. Resolve file path ──────────────────────────────────────────────────
    raw_path = Prompt.ask("  [bold]File path[/] (absolute or relative)")
    file_path = os.path.expanduser(raw_path.strip())

    if not os.path.isfile(file_path):
        _print_error(f"File not found: {file_path}")
        return

    filename     = os.path.basename(file_path)
    file_size_kb = os.path.getsize(file_path) / 1024
    _print_info(f"File: [bold]{filename}[/]  ({file_size_kb:,.1f} KB)")

    # ── 2. Duplicate check ────────────────────────────────────────────────────
    existing = get_file_record(username, filename)
    if existing:
        overwrite = Confirm.ask(
            f"  [yellow]'{filename}' is already uploaded. Overwrite?[/]",
            default=False,
        )
        if not overwrite:
            _print_info("Upload cancelled.")
            return
        # Clean up old data before re-uploading
        _delete_file_data(username, filename, existing["chunk_count"])

    # ── 3. Cipher selection ───────────────────────────────────────────────────
    cipher = questionary.select(
        "  Choose encryption cipher:",
        choices=["AES (AES-256-CBC)", "BLOWFISH (Blowfish-CBC)"],
        style=MENU_STYLE,
    ).ask()
    cipher_name = "AES" if cipher.startswith("AES") else "BLOWFISH"

    # ── 4. Storage directories ────────────────────────────────────────────────
    dirs       = _user_storage(username)
    stego_out  = _stego_path(username, filename)
    hash_out   = _hash_path(username, filename)
    chunks_dir = get_chunks_dir(STORAGE_DIR, username, filename)
    os.makedirs(chunks_dir, exist_ok=True)

    # Use a temporary directory for plaintext chunks — deleted after encryption
    tmp_dir = tempfile.mkdtemp(prefix="lms_upload_")

    try:
        with Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=30, style="cyan", complete_style="green"),
            TextColumn("[green]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:

            # ── Step A: Hash original file ───────────────────────────────────
            t = progress.add_task("Hashing original file…", total=1)
            original_hash = hash_file(file_path)
            progress.update(t, completed=1, description="[green]Original file hashed ✔")

            # ── Step B: Generate key + embed into carrier image ───────────────
            t2 = progress.add_task("Generating key & embedding into image…", total=1)
            key = generate_key()                        # 32 bytes, in memory only
            embed_key(key, stego_out)                  # key never written as raw file
            progress.update(t2, completed=1, description="[green]Key embedded via LSB steganography ✔")

            # ── Step C: Split file into chunks ────────────────────────────────
            t3 = progress.add_task("Splitting file into chunks…", total=1)
            plain_chunks = split_file(file_path, tmp_dir)
            chunk_count  = len(plain_chunks)
            progress.update(t3, completed=1,
                            description=f"[green]Split into {chunk_count} chunk(s) ✔")

            # ── Step D: Encrypt each chunk → write .enc file ──────────────────
            t4 = progress.add_task("Encrypting chunks…", total=chunk_count)
            for i, plain_path in enumerate(plain_chunks):
                with open(plain_path, "rb") as f:
                    data = f.read()

                encrypted = encrypt_chunk(data, key, cipher=cipher_name)

                enc_path = os.path.join(chunks_dir, f"chunk_{i}.enc")
                with open(enc_path, "wb") as f:
                    f.write(encrypted)

                # Immediately delete plaintext chunk
                os.remove(plain_path)

                progress.update(t4, advance=1,
                                description=f"[green]Encrypting chunks ({i+1}/{chunk_count})…")
            progress.update(t4, description=f"[green]All {chunk_count} chunk(s) encrypted ✔")

            # ── Step E: Save hash file ────────────────────────────────────────
            t5 = progress.add_task("Saving integrity hash…", total=1)
            save_hash(original_hash, hash_out)
            progress.update(t5, completed=1, description="[green]SHA-256 hash saved ✔")

            # ── Step F: Record in DB ──────────────────────────────────────────
            t6 = progress.add_task("Recording metadata…", total=1)
            from db.database import save_file_record
            save_file_record(username, filename, chunk_count, original_hash, cipher_name)
            progress.update(t6, completed=1, description="[green]Metadata saved to database ✔")

    except Exception as e:
        _print_error(f"Upload failed: {e}")
        return
    finally:
        # Guarantee temp dir is always cleaned up
        shutil.rmtree(tmp_dir, ignore_errors=True)
        # Wipe the key from memory (best-effort in CPython)
        key = b"\x00" * len(key)
        del key

    # ── Summary ───────────────────────────────────────────────────────────────
    summary = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    summary.add_column(style="dim cyan",   width=22)
    summary.add_column(style="bold white", min_width=30)
    summary.add_row("File",      filename)
    summary.add_row("Size",      f"{file_size_kb:,.1f} KB")
    summary.add_row("Chunks",    str(chunk_count))
    summary.add_row("Cipher",    cipher_name)
    summary.add_row("SHA-256",   original_hash[:32] + "…")
    summary.add_row("Key stored","LSB steganography (carrier PNG)")

    console.print(Panel(summary, title="[bold green]Upload Complete[/]",
                        border_style="green", padding=(1, 2)))


# ════════════════════════════════════════════════════════════════
# DOWNLOAD FLOW
# ════════════════════════════════════════════════════════════════

def download_flow(username: str) -> None:
    """
    Full download pipeline:
      select file → extract key from stego PNG →
      decrypt chunks → merge → verify SHA-256 → deliver
    """
    _section("Download File")

    # ── 1. Pick a file ────────────────────────────────────────────────────────
    records = get_file_records(username)
    if not records:
        _print_info("No files available to download. Upload something first.")
        return

    choices = [r["original_name"] for r in records]
    filename = questionary.select(
        "  Select file to download:",
        choices=choices,
        style=MENU_STYLE,
    ).ask()

    record = get_file_record(username, filename)
    chunk_count = record["chunk_count"]
    stored_hash = record["hash_value"]
    cipher_name = record["cipher"]

    # ── 2. Choose output destination ──────────────────────────────────────────
    default_out = os.path.join(os.path.expanduser("~"), "Downloads", filename)
    out_raw     = Prompt.ask(
        "  [bold]Save to[/]",
        default=default_out,
    )
    output_path = os.path.expanduser(out_raw.strip())

    if os.path.exists(output_path):
        if not Confirm.ask(f"  [yellow]'{output_path}' exists. Overwrite?[/]", default=False):
            _print_info("Download cancelled.")
            return

    stego_path = _stego_path(username, filename)
    enc_paths  = get_chunk_paths(STORAGE_DIR, username, filename, chunk_count, encrypted=True)
    tmp_dir    = tempfile.mkdtemp(prefix="lms_download_")

    try:
        with Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=30, style="cyan", complete_style="green"),
            TextColumn("[green]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:

            # ── Step A: Extract key from stego image ──────────────────────────
            t = progress.add_task("Extracting key from stego image…", total=1)
            key = extract_key(stego_path)              # 32 bytes, in memory only
            progress.update(t, completed=1, description="[green]Key extracted from LSB image ✔")

            # ── Step B: Decrypt each chunk → write to temp dir ────────────────
            t2 = progress.add_task("Decrypting chunks…", total=chunk_count)
            dec_paths: list[str] = []

            for i, enc_path in enumerate(enc_paths):
                if not os.path.isfile(enc_path):
                    raise FileNotFoundError(f"Encrypted chunk missing: {enc_path}")

                with open(enc_path, "rb") as f:
                    ciphertext = f.read()

                plaintext = decrypt_chunk(ciphertext, key, cipher=cipher_name)

                dec_path = os.path.join(tmp_dir, f"chunk_{i}")
                with open(dec_path, "wb") as f:
                    f.write(plaintext)
                dec_paths.append(dec_path)

                progress.update(t2, advance=1,
                                description=f"[green]Decrypting chunks ({i+1}/{chunk_count})…")
            progress.update(t2, description=f"[green]All {chunk_count} chunk(s) decrypted ✔")

            # ── Step C: Merge decrypted chunks ────────────────────────────────
            t3 = progress.add_task("Merging chunks…", total=1)
            merged_path = os.path.join(tmp_dir, filename)
            merge_chunks(dec_paths, merged_path)
            progress.update(t3, completed=1, description="[green]Chunks merged ✔")

            # ── Step D: Integrity check ───────────────────────────────────────
            t4 = progress.add_task("Verifying integrity (SHA-256)…", total=1)
            integrity_ok = verify_file(merged_path, stored_hash)
            progress.update(t4, completed=1,
                            description="[green]Integrity verified ✔" if integrity_ok
                                        else "[bold red]Integrity check FAILED ✘")

            if not integrity_ok:
                # Don't deliver a tampered file
                raise ValueError(
                    "SHA-256 mismatch — the file may have been tampered with or corrupted.\n"
                    "  The download has been aborted for your security."
                )

            # ── Step E: Move merged file to output path ───────────────────────
            t5 = progress.add_task("Saving file…", total=1)
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            shutil.move(merged_path, output_path)
            progress.update(t5, completed=1, description="[green]File saved ✔")

    except ValueError as e:
        _print_error(str(e))
        return
    except Exception as e:
        _print_error(f"Download failed: {e}")
        return
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        # Wipe the key
        try:
            key = b"\x00" * len(key)
            del key
        except NameError:
            pass

    # ── Summary ───────────────────────────────────────────────────────────────
    out_size_kb = os.path.getsize(output_path) / 1024
    summary = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    summary.add_column(style="dim cyan",   width=22)
    summary.add_column(style="bold white", min_width=30)
    summary.add_row("File",       filename)
    summary.add_row("Saved to",   output_path)
    summary.add_row("Size",       f"{out_size_kb:,.1f} KB")
    summary.add_row("Cipher",     cipher_name)
    summary.add_row("Integrity",  "✔  SHA-256 verified")

    console.print(Panel(summary, title="[bold green]Download Complete[/]",
                        border_style="green", padding=(1, 2)))


# ════════════════════════════════════════════════════════════════
# INTERNAL HELPERS FOR FILE MANAGEMENT
# ════════════════════════════════════════════════════════════════

def _delete_file_data(username: str, filename: str, chunk_count: int) -> None:
    """
    Remove all stored artefacts for a file (chunks, hash, stego image)
    and its DB record.  Used before an overwrite upload.
    """
    # Remove encrypted chunks
    enc_paths = get_chunk_paths(STORAGE_DIR, username, filename, chunk_count, encrypted=True)
    for p in enc_paths:
        if os.path.isfile(p):
            os.remove(p)

    # Remove chunk directory if empty
    chunks_dir = get_chunks_dir(STORAGE_DIR, username, filename)
    if os.path.isdir(chunks_dir) and not os.listdir(chunks_dir):
        os.rmdir(chunks_dir)

    # Remove hash file
    hp = _hash_path(username, filename)
    if os.path.isfile(hp):
        os.remove(hp)

    # Remove stego image
    sp = _stego_path(username, filename)
    if os.path.isfile(sp):
        os.remove(sp)

    # Remove DB record
    delete_file_record(username, filename)


# ════════════════════════════════════════════════════════════════
# USER MENU  (post-login loop)
# ════════════════════════════════════════════════════════════════

def show_user_menu(username: str) -> None:
    """Authenticated menu — loops until the user chooses Logout."""
    while True:
        console.print(
            f"\n  [dim]Logged in as[/] [bold cyan]{username}[/]\n"
        )

        choice = questionary.select(
            "  What would you like to do?",
            choices=[
                "📤  Upload File",
                "📥  Download File",
                "📋  List My Files",
                "🚪  Logout",
            ],
            style=MENU_STYLE,
        ).ask()

        if choice is None or "Logout" in choice:
            clear_session()
            _print_info("You have been logged out.")
            break
        elif "Upload" in choice:
            upload_flow(username)
        elif "Download" in choice:
            download_flow(username)
        elif "List" in choice:
            list_files_flow(username)


# ════════════════════════════════════════════════════════════════
# MAIN MENU  (unauthenticated loop)
# ════════════════════════════════════════════════════════════════

def show_main_menu() -> None:
    """Main unauthenticated menu — loops until Exit."""
    while True:
        choice = questionary.select(
            "  Main Menu:",
            choices=[
                "📝  Register",
                "🔑  Login",
                "❌  Exit",
            ],
            style=MENU_STYLE,
        ).ask()

        if choice is None or "Exit" in choice:
            console.print("\n  [dim]Goodbye.[/]\n")
            sys.exit(0)
        elif "Register" in choice:
            register_flow()
        elif "Login" in choice:
            username = login_flow()
            if username:
                show_user_menu(username)


# ════════════════════════════════════════════════════════════════
# ENTRY POINT
# ════════════════════════════════════════════════════════════════

def main() -> None:
    """
    Application entry point.
    1. Initialise the SQLite database (idempotent).
    2. Display the banner.
    3. Launch the main menu loop.
    """
    init_db()
    show_banner()
    show_main_menu()


if __name__ == "__main__":
    main()
