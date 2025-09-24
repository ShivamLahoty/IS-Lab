#!/usr/bin/env python3
"""
Simple MediSecure - RSA + ElGamal Healthcare System
pip install pycryptodome
"""

import sys
from datetime import datetime
from Crypto.PublicKey import RSA, ElGamal
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA512
from Crypto.Random import get_random_bytes
from Crypto.Util import number

# Global storage
patients = {}
doctors = {}
records = []
record_id = 0


class User:
    def __init__(self, uid, role):
        self.uid = uid
        self.role = role
        self.rsa_key = RSA.generate(2048)
        self.elgamal_key = ElGamal.generate(1024, get_random_bytes)
        if role == 'patient':
            self.aes_key = get_random_bytes(32)


# Helper functions
def sha512_hash(data):
    return SHA512.new(data).digest()


def elgamal_sign(private_key, hash_bytes):
    p, g, x = private_key.p, private_key.g, private_key.x
    h = int.from_bytes(hash_bytes, 'big') % (p - 1)
    k = number.getRandomRange(2, p - 1)
    r = pow(g, k, p)
    k_inv = number.inverse(k, p - 1)
    s = ((h - x * r) * k_inv) % (p - 1)
    return (r, s)


def elgamal_verify(public_key, hash_bytes, signature):
    try:
        p, g, y = public_key.p, public_key.g, public_key.y
        r, s = signature
        h = int.from_bytes(hash_bytes, 'big') % (p - 1)
        left = pow(g, h, p)
        right = (pow(y, r, p) * pow(r, s, p)) % p
        return left == right
    except:
        return False


def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return ct, cipher.nonce, tag


def aes_decrypt(ct, nonce, tag, key):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


# Main functions
def register_user():
    uid = input("User ID: ").strip()
    role = input("Role (patient/doctor/auditor): ").strip()

    user = User(uid, role)
    if role == 'patient':
        patients[uid] = user
    elif role == 'doctor':
        doctors[uid] = user

    print(f"{role.title()} {uid} registered with RSA+ElGamal keys.")


def patient_upload():
    global record_id
    pid = input("Patient ID: ").strip()
    if pid not in patients:
        print("Patient not found.")
        return

    patient = patients[pid]
    content = input("Medical record content: ").strip()

    # Encrypt with AES
    data = content.encode()
    ct, nonce, tag = aes_encrypt(data, patient.aes_key)

    # Hash and sign with ElGamal
    hash_val = sha512_hash(data)
    signature = elgamal_sign(patient.elgamal_key, hash_val)

    record_id += 1
    record = {
        'id': record_id,
        'patient': pid,
        'ciphertext': ct,
        'nonce': nonce,
        'tag': tag,
        'hash': hash_val.hex(),
        'signature': signature,
        'timestamp': datetime.now().isoformat()
    }

    records.append(record)
    print(f"Record {record_id} uploaded and signed.")


def doctor_verify():
    did = input("Doctor ID: ").strip()
    if did not in doctors:
        print("Doctor not found.")
        return

    rid = int(input("Record ID to verify: "))
    record = next((r for r in records if r['id'] == rid), None)
    if not record:
        print("Record not found.")
        return

    pid = record['patient']
    patient = patients[pid]

    # Get AES key (simplified - assume shared)
    print("Enter AES key (hex): ", end="")
    aes_key_hex = input().strip()
    try:
        aes_key = bytes.fromhex(aes_key_hex)
    except:
        print("Invalid key.")
        return

    # Decrypt
    try:
        data = aes_decrypt(record['ciphertext'], record['nonce'], record['tag'], aes_key)
        print(f"Decrypted content: {data.decode()}")

        # Verify hash
        computed_hash = sha512_hash(data)
        hash_match = computed_hash.hex() == record['hash']
        print(f"Hash verified: {hash_match}")

        # Verify ElGamal signature
        sig_valid = elgamal_verify(patient.elgamal_key.publickey(), computed_hash, record['signature'])
        print(f"ElGamal signature valid: {sig_valid}")

    except Exception as e:
        print(f"Verification failed: {e}")


def auditor_view():
    print("\n=== AUDIT VIEW ===")
    for r in records:
        print(f"ID: {r['id']}, Patient: {r['patient']}, Time: {r['timestamp']}")
        print(f"Hash: {r['hash'][:32]}...")

        # Verify signature without decryption
        patient = patients[r['patient']]
        hash_bytes = bytes.fromhex(r['hash'])
        sig_valid = elgamal_verify(patient.elgamal_key.publickey(), hash_bytes, r['signature'])
        print(f"Signature valid: {sig_valid}\n")


def share_keys():
    pid = input("Patient ID: ").strip()
    did = input("Doctor ID: ").strip()

    if pid not in patients or did not in doctors:
        print("User not found.")
        return

    patient = patients[pid]
    doctor = doctors[did]

    # Encrypt AES key with doctor's RSA public key
    cipher = PKCS1_OAEP.new(doctor.rsa_key.publickey())
    encrypted_key = cipher.encrypt(patient.aes_key)

    print("Encrypted AES key (give to doctor):")
    print(encrypted_key.hex())


def main():
    print("🏥 Simple MediSecure - RSA + ElGamal System")

    while True:
        print("\n1) Register user")
        print("2) Patient upload record")
        print("3) Doctor verify record")
        print("4) Auditor view records")
        print("5) Share AES key (Patient->Doctor)")
        print("6) List users")
        print("0) Exit")

        choice = input("> ").strip()

        if choice == '1':
            register_user()
        elif choice == '2':
            patient_upload()
        elif choice == '3':
            doctor_verify()
        elif choice == '4':
            auditor_view()
        elif choice == '5':
            share_keys()
        elif choice == '6':
            print(f"Patients: {list(patients.keys())}")
            print(f"Doctors: {list(doctors.keys())}")
            print(f"Records: {len(records)}")
        elif choice == '0':
            break
        else:
            print("Invalid choice")


if __name__ == '__main__':
    main()
