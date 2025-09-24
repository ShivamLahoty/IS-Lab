import hashlib
import time
import random

# -------------------
# Simulated Rabin encryption (x^2 mod n)
# -------------------
p = 101  # prime
q = 113  # prime
n = p * q

def encrypt_rabin(plaintext):
    # Convert string to numbers
    cipher_nums = [(ord(c) ** 2) % n for c in plaintext]
    return cipher_nums

def decrypt_rabin(cipher_nums):
    # Try all roots and pick the one that makes sense (simplified)
    plain = ''.join([chr(int(c ** 0.5)) for c in cipher_nums])
    return plain

# -------------------
# ElGamal signature simulation
# -------------------
# Public parameters
g = 2
y = 5
x = 3  # private key

def sign_elgamal(msg_hash):
    k = random.randint(1, n-1)
    r = pow(g, k, n)
    s = ((int(msg_hash, 16) - x*r) * pow(k, -1, n)) % n
    return (r, s)

def verify_elgamal(msg_hash, signature):
    r, s = signature
    left = pow(g, int(msg_hash,16), n)
    right = (pow(y,r,n) * pow(r,s,n)) % n
    return left == right

# -------------------
transactions = []

def customer():
    details = input("Enter payment details: ")
    ts = time.ctime()
    cipher = encrypt_rabin(details)
    h = hashlib.sha256(details.encode()).hexdigest()
    sig = sign_elgamal(h)
    transactions.append({"cipher": cipher, "hash": h, "sig": sig, "time": ts, "processed": False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_rabin(tx["cipher"])
            h2 = hashlib.sha256(plain.encode()).hexdigest()
            if h2 == tx["hash"] and verify_elgamal(tx["hash"], tx["sig"]):
                print("✅ Verified and processed")
            else:
                print("❌ Verification failed")
            tx["processed"] = True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash']}, Signature OK: {verify_elgamal(tx['hash'], tx['sig'])}")

while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
