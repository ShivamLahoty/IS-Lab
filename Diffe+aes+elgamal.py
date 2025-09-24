import hashlib, time, random
from Crypto.Cipher import AES

# ------------------------
# Diffie–Hellman params
p = 467
g = 2
a = 127  # Customer private
b = 211  # Merchant private

A = pow(g,a,p)
B = pow(g,b,p)
shared_key = pow(B,a,p)

aes_key = shared_key.to_bytes(16,'big')  # AES key
transactions = []

# ------------------------
# AES encrypt/decrypt
def encrypt_aes(msg):
    cipher = AES.new(aes_key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(msg.encode())
    return (cipher.nonce, ciphertext, tag)

def decrypt_aes(enc):
    nonce, ciphertext, tag = enc
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

# ------------------------
# ElGamal signature (simplified)
elg_p = 467
elg_g = 2
elg_x = 127  # private
elg_y = pow(elg_g, elg_x, elg_p)  # public

def sign_elgamal(msg_hash):
    k = random.randint(1, elg_p-1)
    r = pow(elg_g, k, elg_p)
    s = ((int(msg_hash,16)-elg_x*r) * pow(k,-1,elg_p-1)) % (elg_p-1)
    return (r,s)

def verify_elgamal(msg_hash,sig):
    r,s = sig
    left = pow(elg_g,int(msg_hash,16),elg_p)
    right = (pow(elg_y,r,elg_p) * pow(r,s,elg_p)) % elg_p
    return left == right

# ------------------------
# Workflow
def customer():
    details = input("Enter payment details: ")
    ts = time.ctime()
    cipher = encrypt_aes(details)
    h = hashlib.sha256(details.encode()).hexdigest()
    sig = sign_elgamal(h)
    transactions.append({"cipher": cipher,"hash":h,"sig":sig,"time":ts,"processed":False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_aes(tx["cipher"])
            h2 = hashlib.sha256(plain.encode()).hexdigest()
            if h2 == tx["hash"] and verify_elgamal(tx["hash"],tx["sig"]):
                print("✅ Verified")
            else:
                print("❌ Failed")
            tx["processed"]=True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash']}, Signature OK: {verify_elgamal(tx['hash'],tx['sig'])}")

# ------------------------
while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
