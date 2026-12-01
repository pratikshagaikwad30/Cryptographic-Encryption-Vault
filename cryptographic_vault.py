
import os
import argparse
from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag


# Security configuration
KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
ITERATIONS = 600000

KEY_MAGIC = b"CVK1"
FILE_MAGIC = b"CVF1"


def derive_key(passphrase, salt):
    """Derive a secure key from the master passphrase."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS
    )

    return kdf.derive(passphrase.encode("utf-8"))


def create_key_backup(master_key, vault_path, passphrase):
    """Encrypt and save the master key using the passphrase."""

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    wrapping_key = derive_key(passphrase, salt)

    encrypted_key = AESGCM(wrapping_key).encrypt(
        nonce,
        master_key,
        KEY_MAGIC
    )

    backup_data = KEY_MAGIC + salt + nonce + encrypted_key

    (vault_path / "vault.key").write_bytes(backup_data)


def load_master_key(vault_path, passphrase):
    """Restore the master key from its encrypted backup."""

    backup_data = (vault_path / "vault.key").read_bytes()

    if not backup_data.startswith(KEY_MAGIC):
        raise ValueError("Invalid key backup file.")

    offset = len(KEY_MAGIC)

    salt = backup_data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = backup_data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    encrypted_key = backup_data[offset:]

    wrapping_key = derive_key(passphrase, salt)

    return AESGCM(wrapping_key).decrypt(
        nonce,
        encrypted_key,
        KEY_MAGIC
    )


def encrypt_file(source_file, target_file, master_key, relative_path):
    """Encrypt one file using AES-256-GCM."""

    data = source_file.read_bytes()
    nonce = os.urandom(NONCE_SIZE)

    encrypted_data = AESGCM(master_key).encrypt(
        nonce,
        data,
        relative_path.as_posix().encode("utf-8")
    )

    target_file.parent.mkdir(parents=True, exist_ok=True)

    target_file.write_bytes(
        FILE_MAGIC + nonce + encrypted_data
    )


def decrypt_file(source_file, target_file, master_key, relative_path):
    """Decrypt one file and verify its integrity."""

    encrypted_data = source_file.read_bytes()

    if not encrypted_data.startswith(FILE_MAGIC):
        raise ValueError(f"Invalid encrypted file: {source_file}")

    offset = len(FILE_MAGIC)

    nonce = encrypted_data[offset:offset + NONCE_SIZE]
    ciphertext = encrypted_data[offset + NONCE_SIZE:]

    decrypted_data = AESGCM(master_key).decrypt(
        nonce,
        ciphertext,
        relative_path.as_posix().encode("utf-8")
    )

    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_bytes(decrypted_data)


def encrypt_directory(source, vault):
    """Recursively encrypt all files in a directory."""

    source = Path(source).resolve()
    vault = Path(vault).resolve()

    if not source.is_dir():
        raise ValueError("Source directory does not exist.")

    if source == vault or source in vault.parents or vault in source.parents:
        raise ValueError("Source and vault directories must be separate.")

    if vault.exists():
        raise FileExistsError("Vault directory already exists.")

    passphrase = getpass("Enter master passphrase: ")

    if len(passphrase) < 12:
        raise ValueError("Passphrase must contain at least 12 characters.")

    confirm = getpass("Confirm master passphrase: ")

    if passphrase != confirm:
        raise ValueError("Passphrases do not match.")

    master_key = AESGCM.generate_key(bit_length=256)

    vault.mkdir(parents=True)
    data_folder = vault / "data"
    data_folder.mkdir()

    create_key_backup(master_key, vault, passphrase)

    count = 0

    for file_path in source.rglob("*"):
        if file_path.is_symlink():
            continue

        if file_path.is_file():
            relative_path = file_path.relative_to(source)

            target_file = data_folder / relative_path

            encrypt_file(
                file_path,
                target_file,
                master_key,
                relative_path
            )

            count += 1
            print(f"[ENCRYPTED] {relative_path}")

    print(f"\nEncryption completed! Files encrypted: {count}")
    print(f"Vault location: {vault}")
    print("Original files were not deleted.")


def decrypt_directory(vault, destination):
    """Restore all files from an encrypted directory vault."""

    vault = Path(vault).resolve()
    destination = Path(destination).resolve()

    data_folder = vault / "data"

    if not data_folder.is_dir():
        raise ValueError("Encrypted data directory not found.")

    if not (vault / "vault.key").is_file():
        raise ValueError("Encrypted key backup not found.")

    if destination == vault or destination in vault.parents or vault in destination.parents:
        raise ValueError("Vault and restore directories must be separate.")

    if destination.exists():
        raise FileExistsError("Restore directory already exists.")

    passphrase = getpass("Enter master passphrase: ")

    master_key = load_master_key(vault, passphrase)

    destination.mkdir(parents=True)

    count = 0

    try:
        for file_path in data_folder.rglob("*"):
            if file_path.is_symlink():
                continue

            if file_path.is_file():
                relative_path = file_path.relative_to(data_folder)

                target_file = destination / relative_path

                decrypt_file(
                    file_path,
                    target_file,
                    master_key,
                    relative_path
                )

                count += 1
                print(f"[RESTORED] {relative_path}")

    except InvalidTag:
        raise ValueError(
            "Integrity verification failed. "
            "Wrong passphrase or modified encrypted data."
        )

    print(f"\nRestoration completed! Files restored: {count}")
    print(f"Restored location: {destination}")


def main():
    parser = argparse.ArgumentParser(
        description="Cryptographic Encryption Vault"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("source")
    encrypt_parser.add_argument("vault")

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("vault")
    decrypt_parser.add_argument("destination")

    args = parser.parse_args()

    try:
        if args.command == "encrypt":
            encrypt_directory(args.source, args.vault)

        elif args.command == "decrypt":
            decrypt_directory(args.vault, args.destination)

    except (ValueError, FileExistsError, InvalidTag) as error:
        print(f"\nOperation failed: {error}")

    except KeyboardInterrupt:
        print("\nOperation cancelled.")


if __name__ == "__main__":
    main()
