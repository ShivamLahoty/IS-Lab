import hashlib, time, random

# Public params
p = 467
g = 2
x = 127  # private
y = pow(g, x, p)

transactions = []

# Encryption
def encrypt_elgamal(msg):
    cipher = []
    k = random.randint(1,p-1)
    a = pow(g, k, p)
    for c in msg:
        b = (ord(c) * pow(y,k,p)) % p
        cipher.append((a,b))
    return cipher

def decrypt_elgamal(cipher):
    plain = ""
    for a,b in cipher:
        m = (b * pow(a, p-1-x, p)) % p
        plain += chr(m)
    return plain

# Signature
def sign_elgamal(msg_hash):
    k = random.randint(1,p-1)
    r = pow(g,k,p)
    s = ((int(msg_hash,16)-x*r) * pow(k,-1,p-1)) % (p-1)
    return (r,s)

def verify_signature(msg_hash,sig):
    r,s = sig
    left = pow(g,int(msg_hash,16),p)
    right = (pow(y,r,p) * pow(r,s,p)) % p
    return left == right

def customer():
    details = input("Enter payment details: ")
    ts = time.ctime()
    cipher = encrypt_elgamal(details)
    h = hashlib.sha256(details.encode()).hexdigest()
    sig = sign_elgamal(h)
    transactions.append({"cipher": cipher, "hash": h, "sig": sig, "time": ts, "processed": False})
    print("Transaction created!")

def merchant():
    for tx in transactions:
        if not tx["processed"]:
            plain = decrypt_elgamal(tx["cipher"])
            h2 = hashlib.sha256(plain.encode()).hexdigest()
            if h2 == tx["hash"] and verify_signature(tx["hash"], tx["sig"]):
                print("✅ Verified")
            else:
                print("❌ Failed")
            tx["processed"] = True

def auditor():
    for tx in transactions:
        if tx["processed"]:
            print(f"Hash: {tx['hash']}, Signature OK: {verify_signature(tx['hash'], tx['sig'])}")

while True:
    print("\n1.Customer 2.Merchant 3.Auditor 4.Exit")
    ch = input("Choice: ")
    if ch=='1': customer()
    elif ch=='2': merchant()
    elif ch=='3': auditor()
    else: break
