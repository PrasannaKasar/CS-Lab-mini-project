#!/usr/bin/env python3
import argparse
import glob
import json
import os
import sys

from ehr.keygen import generate_and_save
from ehr.staff import encrypt_and_sign
from ehr.patient import download_and_decrypt


def _role_dir(role: str) -> str:
    return "patients" if role == "patient" else "staff"


def _name_from_missing_key(exc: FileNotFoundError) -> str:
    path = exc.filename or ""
    parts = path.replace("\\", "/").split("/")
    try:
        return parts[-2]
    except IndexError:
        return "<name>"


def cmd_keygen(args):
    role_dir = _role_dir(args.role)
    generate_and_save(args.name, role_dir)
    key_dir = os.path.join("keys", role_dir, args.name)
    print(f"Keys ready:")
    print(f"  {os.path.join(key_dir, 'private.pem')}")
    print(f"  {os.path.join(key_dir, 'public.pem')}")


def cmd_send(args):
    if not os.path.exists(args.file):
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        sys.exit(1)

    try:
        enc, key, sig = encrypt_and_sign(args.file, args.sender, args.to)
    except FileNotFoundError as e:
        name = _name_from_missing_key(e)
        print(f"Error: no keys found for '{name}'.", file=sys.stderr)
        print(f"Run:   python ehr_cli.py keygen --name {name} --role <staff|patient>",
              file=sys.stderr)
        sys.exit(1)

    print(f"Report sent to {args.to}:")
    print(f"  .enc  {enc}")
    print(f"  .key  {key}")
    print(f"  .sig  {sig}")


def cmd_receive(args):
    cloud_dir = os.path.join("cloud", "records", args.patient)
    if not os.path.exists(cloud_dir):
        print(f"No records from '{args.sender}' for '{args.patient}'.")
        sys.exit(0)

    records = []
    for sig_path in sorted(glob.glob(os.path.join(cloud_dir, "*.sig"))):
        try:
            with open(sig_path) as f:
                sig_data = json.load(f)
        except (json.JSONDecodeError, OSError):
            continue
        if sig_data.get("sender") != args.sender:
            continue
        base = sig_path[:-4]
        enc_path, key_path = base + ".enc", base + ".key"
        if os.path.exists(enc_path) and os.path.exists(key_path):
            records.append({
                "enc": enc_path,
                "key": key_path,
                "sig": sig_path,
                "filename": sig_data["original_filename"],
                "timestamp": sig_data["timestamp"],
            })

    if not records:
        print(f"No records from '{args.sender}' for '{args.patient}'.")
        sys.exit(0)

    if len(records) == 1:
        chosen = records[0]
    else:
        print(f"Records from '{args.sender}' for '{args.patient}':")
        for i, r in enumerate(records, 1):
            print(f"  {i}. {r['filename']:<35} sent: {r['timestamp']}")
        while True:
            raw = input(f"Select [1-{len(records)}]: ").strip()
            if raw.isdigit() and 1 <= int(raw) <= len(records):
                chosen = records[int(raw) - 1]
                break
            print(f"  Please enter a number between 1 and {len(records)}.")

    try:
        out_path = download_and_decrypt(
            chosen["enc"], chosen["key"], chosen["sig"],
            args.patient, args.sender, args.output,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError as e:
        name = _name_from_missing_key(e)
        print(f"Error: no keys found for '{name}'.", file=sys.stderr)
        print(f"Run:   python ehr_cli.py keygen --name {name} --role <staff|patient>",
              file=sys.stderr)
        sys.exit(1)

    print(f"Decrypted:  {out_path}")


def main():
    parser = argparse.ArgumentParser(
        prog="ehr_cli.py",
        description="EHR Secure Sharing — encrypt, sign, and decrypt patient reports",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("keygen", help="Generate an ECC key pair for a new user")
    p_key.add_argument("--name", required=True, metavar="NAME",
                       help="User name, e.g. dr_alice or patient_charlie")
    p_key.add_argument("--role", required=True, choices=["staff", "patient"],
                       help="Role: staff or patient")

    p_send = sub.add_parser("send", help="Staff: encrypt and sign a report for a patient")
    p_send.add_argument("--sender", required=True, metavar="NAME",
                        help="Staff member's name, e.g. dr_alice")
    p_send.add_argument("--to", required=True, metavar="NAME",
                        help="Patient's name, e.g. patient_charlie")
    p_send.add_argument("--file", required=True, metavar="PATH",
                        help="Path to the EHR file to send")

    p_recv = sub.add_parser("receive", help="Patient: decrypt a report from a staff member")
    p_recv.add_argument("--patient", required=True, metavar="NAME",
                        help="Patient's name, e.g. patient_charlie")
    p_recv.add_argument("--sender", required=True, metavar="NAME",
                        help="Staff member who sent the report, e.g. dr_alice")
    p_recv.add_argument("--output", default="output/ehr_decrypted", metavar="DIR",
                        help="Directory to save the decrypted file (default: output/ehr_decrypted)")

    args = parser.parse_args()

    if args.command == "keygen":
        cmd_keygen(args)
    elif args.command == "send":
        cmd_send(args)
    elif args.command == "receive":
        cmd_receive(args)


if __name__ == "__main__":
    main()
