import os
import getpass
from pgpy import PGPKey, PGPUID, PGPMessage
from pgpy.constants import (
    PubKeyAlgorithm,
    KeyFlags,
    HashAlgorithm,
    SymmetricKeyAlgorithm,
    CompressionAlgorithm,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def generate_keys(role: str):
    print(f"\n=== Generate {role.capitalize()} Key Pair ===")

    name = input("Name: ").strip()
    email = input("Email: ").strip()
    if not name or not email:
        print("Name and email are required.")
        return

    # ONLY FILENAMES — saved in same folder as script
    priv_filename = input(f"{role.capitalize()} PRIVATE key filename: ").strip()
    pub_filename = input(f"{role.capitalize()} PUBLIC key filename: ").strip()

    if not priv_filename or not pub_filename:
        print("Both filenames are required.")
        return

    priv_path = os.path.join(BASE_DIR, priv_filename)
    pub_path = os.path.join(BASE_DIR, pub_filename)

    # Create key
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    uid = PGPUID.new(name, email=email)

    key.add_uid(
        uid,
        usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.ZLIB],
    )

    # Optional passphrase
    passphrase = getpass.getpass("Private key passphrase (optional): ").strip()
    if passphrase:
        key.protect(passphrase, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)

    # Save
    with open(priv_path, "w", encoding="utf-8") as f:
        f.write(str(key))

    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(str(key.pubkey))

    print("\nKeys saved:")
    print("Private key:", priv_path)
    print("Public key :", pub_path)


def encrypt_message():
    print("\n=== Encrypt Message (Sender) ===")

    # You enter ONLY filename — must be next to the script
    pub_filename = input("Receiver PUBLIC key filename: ").strip()
    pub_path = os.path.join(BASE_DIR, pub_filename)

    if not os.path.exists(pub_path):
        print("Public key not found.")
        return

    # Load key
    with open(pub_path, "r", encoding="utf-8") as f:
        receiver_pub, _ = PGPKey.from_blob(f.read())

    plaintext = input("Message to encrypt: ").strip()
    if not plaintext:
        print("Nothing to encrypt.")
        return

    encrypted = receiver_pub.encrypt(PGPMessage.new(plaintext))

    # Output filename (only filename)
    out_filename = input("Encrypted output filename: ").strip()
    out_path = os.path.join(BASE_DIR, out_filename)

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(str(encrypted))

    print("\nMessage encrypted successfully:")
    print("Encrypted file:", out_path)


def decrypt_message():
    print("\n=== Decrypt Message (Receiver) ===")

    # Private key filename only
    priv_filename = input("Receiver PRIVATE key filename: ").strip()
    priv_path = os.path.join(BASE_DIR, priv_filename)

    if not os.path.exists(priv_path):
        print("Private key not found.")
        return

    enc_filename = input("Encrypted message filename: ").strip()
    enc_path = os.path.join(BASE_DIR, enc_filename)

    if not os.path.exists(enc_path):
        print("Encrypted file not found.")
        return

    # Load private key
    with open(priv_path, "r", encoding="utf-8") as f:
        receiver_priv, _ = PGPKey.from_blob(f.read())

    # Load encrypted message
    with open(enc_path, "r", encoding="utf-8") as f:
        encmsg = PGPMessage.from_blob(f.read())

    try:
        # Unlock if protected
        if receiver_priv.is_protected:
            pw = getpass.getpass("Private key passphrase: ").strip()
            with receiver_priv.unlock(pw):
                decrypted = receiver_priv.decrypt(encmsg)
        else:
            decrypted = receiver_priv.decrypt(encmsg)

        print("\n=== Decrypted Message ===")
        print(decrypted.message)

    except Exception as e:
        print("\nDecryption error:", e)


def main():
    while True:
        print("\n==============================")
        print(" OpenPGP Encryption Tool")
        print("==============================")
        print("1) Generate Sender key pair")
        print("2) Generate Receiver key pair")
        print("3) Encrypt message (Sender)")
        print("4) Decrypt message (Receiver)")
        print("5) Exit")

        choice = input("Choose: ").strip()

        if choice == "1":
            generate_keys("sender")
        elif choice == "2":
            generate_keys("receiver")
        elif choice == "3":
            encrypt_message()
        elif choice == "4":
            decrypt_message()
        elif choice == "5":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()
