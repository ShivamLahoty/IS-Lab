# Simple Rabin Encryption (x^2 mod n) + RSA signature
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import random, time

# Rabin parameters (simplified)
p, q = 107, 131
n = p * q

rsa_key = RSA.generate(2048)
rsa_pub = rsa_key.publickey()

transactions = []

def encrypt_rabin(msg):
    nums = [ord(c) for c in msg]
    return [ (x**2) % n for x in nums]

def decrypt_rabin(cipher):
    # simplified: take sqrt mod n (lab demo)
    return ''.join([chr(int(x**0.5)) for x in cipher])

def sign_message(hash_val):
    return pkcs1_15.new(rsa_key).sign(hash_val)

def verify_signature(hash_val, sig):
    try:
        pkcs1_15.new(rsa_pub).verify(hash_val, sig)
        return True
    except:
        return False

def customer():
    details = input("Enter payment details: ")
    ts = time.ctime()
    cipher = encrypt_rabin(details)
    h = SHA256.new(details.encode())
    sig = sign_message(h)
    transactions.append({"cipher": cipher, "hash": h, "sig": sig, "time": ts, "processed": False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_rabin(tx["cipher"])
            h2 = SHA256.new(plain.encode())
            if h2.hexdigest() == tx["hash"].hexdigest() and verify_signature(tx["hash"], tx["sig"]):
                print("✅ Transaction verified")
            else:
                print("❌ Verification failed")
            tx["processed"] = True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash'].hexdigest()}, Signature valid: {verify_signature(tx['hash'], tx['sig'])}")

while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
