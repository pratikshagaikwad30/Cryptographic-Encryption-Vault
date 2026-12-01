# Cryptographic Encryption Vault

## Project Overview
A Python-based tool to securely encrypt and decrypt multiple files inside directories.

## Features
- Recursively scans directories and subdirectories.
- Uses AES-256-GCM encryption.
- Uses PBKDF2-HMAC-SHA256 for secure key derivation.
- Creates an encrypted master key backup.
- Verifies file integrity during decryption.
- Preserves original files.

## Technologies Used
- Python
- Cryptography Library
- AES-256-GCM
- PBKDF2-HMAC-SHA256

## Installation
Install the required library:

pip install cryptography

## Usage

### Encrypt a directory
python cryptographic_vault.py encrypt Sample_Folder Encrypted_Vault

### Decrypt a directory
python cryptographic_vault.py decrypt Encrypted_Vault Restored_Folder

## Testing and Results
- Successfully encrypted 2 sample files.
- Successfully restored both files.
- Verified original and restored files using SHA-256 hashes.
- All corresponding hashes matched.
- No data corruption was detected.

## Screenshots
Execution screenshots are available in the screenshots folder.

## Security Note
Keep your master passphrase safe. Never share your passphrase or publish your private vault key backup.

## Author
Pratiksha Gaikwad
