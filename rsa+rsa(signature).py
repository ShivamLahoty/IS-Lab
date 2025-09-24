from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import time

# Key generation
key = RSA.generate(2048)
pub = key.publickey()
transactions = []

def encrypt_message(msg):
    return pub.encrypt(msg.encode(), 32)[0]

def decrypt_message(cipher):
    return key.decrypt(cipher).decode()

def sign_message(hash_val):
    return pkcs1_15.new(key).sign(hash_val)

def verify_signature(hash_val, sig):
    try:
        pkcs1_15.new(pub).verify(hash_val, sig)
        return True
    except:
        return False

def customer():
    details = input("Enter payment details: ")
    ts = time.ctime()
    cipher = encrypt_message(details)
    h = SHA256.new(details.encode())
    sig = sign_message(h)
    transactions.append({"cipher": cipher, "hash": h, "sig": sig, "time": ts, "processed": False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_message(tx["cipher"])
            h2 = SHA256.new(plain.encode())
            if h2.hexdigest() == tx["hash"].hexdigest() and verify_signature(tx["hash"], tx["sig"]):
                print("✅ Verified")
            else:
                print("❌ Failed")
            tx["processed"] = True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash'].hexdigest()}, Signature OK: {verify_signature(tx['hash'], tx['sig'])}")

while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
