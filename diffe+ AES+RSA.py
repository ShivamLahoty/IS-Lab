from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import time

# DH params
p = 23
g = 5
a = 6  # Customer private
b = 15 # Merchant private

A = pow(g,a,p)
B = pow(g,b,p)
shared_key = pow(B,a,p)  # Simplified DH shared key

aes_key = shared_key.to_bytes(16,'big')
rsa_key = RSA.generate(2048)
rsa_pub = rsa_key.publickey()
transactions = []

def encrypt_aes(msg):
    cipher = AES.new(aes_key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(msg.encode())
    return (cipher.nonce, ciphertext, tag)

def decrypt_aes(enc):
    nonce, ciphertext, tag = enc
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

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
    cipher = encrypt_aes(details)
    h = SHA256.new(details.encode())
    sig = sign_message(h)
    transactions.append({"cipher": cipher,"hash":h,"sig":sig,"time":ts,"processed":False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_aes(tx["cipher"])
            h2 = SHA256.new(plain.encode())
            if h2.hexdigest()==tx["hash"].hexdigest() and verify_signature(tx["hash"],tx["sig"]):
                print("✅ Verified")
            else:
                print("❌ Failed")
            tx["processed"]=True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash'].hexdigest()}, Signature OK: {verify_signature(tx['hash'],tx['sig'])}")

while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
