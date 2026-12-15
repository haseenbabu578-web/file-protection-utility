import argparse
import base64
import getpass
import hashlib
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
PBKDF2_ITERATIONS = 600_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from password + salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key_material = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key_material)


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Encrypt input_path into output_path with a 16-byte salt prepended."""
    if not os.path.isfile(input_path):
        print(f"Error: Input file '{input_path}' does not exist.", file=sys.stderr)
        sys.exit(1)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(plaintext)

    with open(output_path, "wb") as f:
        f.write(salt + token)

    print(f"Encrypted '{input_path}' -> '{output_path}' successfully.")


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Decrypt input_path into output_path; write nothing if password/token is invalid."""
    if not os.path.isfile(input_path):
        print(f"Error: Encrypted file '{input_path}' does not exist.", file=sys.stderr)
        sys.exit(1)

    with open(input_path, "rb") as f:
        data = f.read()

    if len(data) <= SALT_SIZE:
        print("Error: Encrypted file is too short or corrupted. No output file created.", file=sys.stderr)
        sys.exit(1)

    salt = data[:SALT_SIZE]
    token = data[SALT_SIZE:]
    key = derive_key(password, salt)

    try:
        plaintext = Fernet(key).decrypt(token)
    except InvalidToken:
        print("Error: Invalid password or corrupted file. Decryption failed; no output file was created.", file=sys.stderr)
        sys.exit(1)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted '{input_path}' -> '{output_path}' successfully.")


def sha256_file(file_path: str) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="File Protection Utility (PBKDF2-SHA256 + Fernet)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    enc_parser = subparsers.add_parser("encrypt", help="Encrypt a file")
    enc_parser.add_argument("input_file", help="Path to the source file")
    enc_parser.add_argument("output_file", help="Path to write the encrypted file")

    dec_parser = subparsers.add_parser("decrypt", help="Decrypt a file")
    dec_parser.add_argument("input_file", help="Path to the encrypted file")
    dec_parser.add_argument("output_file", help="Path to write the restored file")

    hash_parser = subparsers.add_parser("hash", help="Print SHA-256 hash of a file")
    hash_parser.add_argument("file_path", help="Path to the file")

    args = parser.parse_args()

    if args.command == "hash":
        if not os.path.isfile(args.file_path):
            print(f"Error: File '{args.file_path}' does not exist.", file=sys.stderr)
            sys.exit(1)
        print(sha256_file(args.file_path))
        return

    password = getpass.getpass("Enter password: ")
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    if args.command == "encrypt":
        encrypt_file(args.input_file, args.output_file, password)
    elif args.command == "decrypt":
        decrypt_file(args.input_file, args.output_file, password)


if __name__ == "__main__":
    main()