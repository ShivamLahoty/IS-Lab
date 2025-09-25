# secure_payments_dh_schnorr.py
import sys, random
from datetime import datetime
from Crypto.Util import number
from Crypto.Hash import SHA512

# ---- helpers for bytes/int conversions ----
def int_to_bytes(i, length):
    return i.to_bytes(length, byteorder='big')

def int_to_min_bytes(i):
    if i == 0:
        return b'\x00'
    return i.to_bytes((i.bit_length() + 7) // 8, 'big')

def bytes_to_int(b):
    return int.from_bytes(b, byteorder='big')

# ---- KDF / keystream generator from shared secret (SHA-512 based) ----
def kdf_shared_to_keystream(shared_int, length):
    """
    Derive `length` bytes keystream from shared_int using repeated SHA-512(block).
    Keystream construction: SHA512(shared_bytes || counter(4 bytes)) || ...
    """
    shared_bytes = int_to_min_bytes(shared_int)
    out = bytearray()
    counter = 0
    while len(out) < length:
        h = SHA512.new(shared_bytes + counter.to_bytes(4, 'big')).digest()
        out.extend(h)
        counter += 1
    return bytes(out[:length])

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# ---- Diffie-Hellman (merchant long-term key) ----
def generate_dh_keypair(bits=512):
    # For demo: generate prime p and generator g=2 (not guaranteed safe prime).
    # We will use a safe-prime generator elsewhere for Schnorr; for DH we can reuse same p/g.
    p = number.getPrime(bits)
    g = 2
    priv = random.randint(2, p - 2)
    pub = pow(g, priv, p)
    return {'p': p, 'g': g, 'priv': priv, 'pub': pub}

# ---- Schnorr parameters & keypair generation (safe prime) ----
def generate_schnorr_group(bits=512):
    # Generate safe prime p = 2*q + 1 where q is prime.
    while True:
        q = number.getPrime(bits - 1)
        p = 2 * q + 1
        if number.isPrime(p):
            break
    # choose generator of subgroup of order q: pick h and compute g = h^((p-1)/q) mod p
    for h in range(2, p - 1):
        g = pow(h, (p - 1) // q, p)
        if g != 1:
            return {'p': p, 'q': q, 'g': g}
    # fallback (shouldn't normally happen)
    raise RuntimeError("Failed to find Schnorr generator")

def schnorr_keypair(params):
    q = params['q']
    p = params['p']
    g = params['g']
    x = random.randint(1, q - 1)  # private
    y = pow(g, x, p)              # public
    return {'p': p, 'q': q, 'g': g, 'x': x, 'y': y}

# ---- Schnorr sign / verify (signing a digest, uses q as order) ----
def schnorr_sign_digest(key_priv, digest_bytes):
    p = key_priv['p']; q = key_priv['q']; g = key_priv['g']; x = key_priv['x']
    # choose random k in [1, q-1]
    k = random.randint(1, q - 1)
    r = pow(g, k, p)
    # canonicalize r to bytes
    r_bytes = int_to_bytes(r, (p.bit_length() + 7) // 8)
    e = int.from_bytes(SHA512.new(r_bytes + digest_bytes).digest(), 'big') % q
    s = (k + x * e) % q
    return (e, s)

def schnorr_verify_digest(key_pub, signature, digest_bytes):
    p = key_pub['p']; q = key_pub['q']; g = key_pub['g']; y = key_pub['y']
    e, s = signature
    if not (0 <= e < q and 0 <= s < q):
        return False
    # r' = g^s * y^{-e} mod p
    # y^{-e} mod p = pow(y, (-e) % (p-1), p)
    y_inv_e = pow(y, (-e) % (p - 1), p)
    r_prime = (pow(g, s, p) * y_inv_e) % p
    r_bytes = int_to_bytes(r_prime, (p.bit_length() + 7) // 8)
    e_prime = int.from_bytes(SHA512.new(r_bytes + digest_bytes).digest(), 'big') % q
    return e_prime == e

# ---- DH-based encrypt/decrypt (ephemeral sender -> merchant long-term) ----
def dh_encrypt_to_merchant(merchant_pub_info, plaintext_bytes):
    """
    merchant_pub_info: dict with p,g,pub
    returns: ciphertext_bytes, ephemeral_pub_int
    """
    p = merchant_pub_info['p']; g = merchant_pub_info['g']; y = merchant_pub_info['pub']
    # ephemeral key
    epriv = random.randint(2, p - 2)
    eph_pub = pow(g, epriv, p)
    # shared secret = y^epriv mod p
    shared = pow(y, epriv, p)
    # derive keystream and XOR
    ks = kdf_shared_to_keystream(shared, len(plaintext_bytes))
    ciphertext = xor_bytes(plaintext_bytes, ks)
    return ciphertext, eph_pub

def dh_decrypt_with_merchant(priv_info, eph_pub, ciphertext_bytes):
    """
    priv_info: merchant private dict with p,g,priv
    returns: plaintext_bytes
    """
    p = priv_info['p']; g = priv_info['g']; priv = priv_info['priv']
    shared = pow(eph_pub, priv, p)
    ks = kdf_shared_to_keystream(shared, len(ciphertext_bytes))
    plaintext = xor_bytes(ciphertext_bytes, ks)
    return plaintext

# ---- Transactions store & keys (global for demo) ----
transactions = []
# Merchant long-term DH keypair (used to decrypt)
merchant_dh = generate_dh_keypair(bits=512)
# Schnorr group and customer's signing keypair
schnorr_group = generate_schnorr_group(bits=512)
customer_schnorr = schnorr_keypair(schnorr_group)

# ---- Menus: Customer, Merchant, Auditor ----
def customer_menu():
    while True:
        print("\n--- CUSTOMER MENU ---")
        print("1) Create & send transaction")
        print("2) Show my Schnorr public key")
        print("0) Back")
        choice = input("> ").strip()
        if choice == "1":
            plaintext = input("Enter payment details (e.g., 'Send 55000 to Bob using Mastercard ...'): ").strip()
            if plaintext == "":
                print("Empty transaction aborted."); continue
            tstamp = datetime.utcnow().isoformat() + "Z"
            plaintext_bytes = plaintext.encode()
            # Encrypt to merchant using ephemeral DH
            ciphertext_bytes, eph_pub = dh_encrypt_to_merchant({'p': merchant_dh['p'], 'g': merchant_dh['g'], 'pub': merchant_dh['pub']}, plaintext_bytes)
            # Compute SHA-512 digest of plaintext (what we sign)
            digest = SHA512.new(plaintext_bytes).digest()
            # Schnorr sign the digest
            sig = schnorr_sign_digest(customer_schnorr, digest)
            tx = {
                'id': len(transactions) + 1,
                'timestamp': tstamp,
                'ciphertext_hex': ciphertext_bytes.hex(),
                'ephemeral_pub': eph_pub,   # merchant will need this to compute shared secret
                'received_hash_hex': digest.hex(),   # customer sends this (auditor sees it)
                'signature': sig,
                'customer_pub': {'p': customer_schnorr['p'], 'q': customer_schnorr['q'], 'g': customer_schnorr['g'], 'y': customer_schnorr['y']},
                'processed': False,
                'merchant_result': None
            }
            transactions.append(tx)
            print("Transaction created and recorded with ID:", tx['id'])
        elif choice == "2":
            pub = customer_schnorr
            print("Schnorr public key (customer):")
            print("p:", pub['p'])
            print("q:", pub['q'])
            print("g:", pub['g'])
            print("y:", pub['y'])
        elif choice == "0":
            return
        else:
            print("Invalid choice")

def merchant_menu():
    while True:
        print("\n--- MERCHANT MENU ---")
        print("1) List pending transactions")
        print("2) Process pending transactions")
        print("3) Show processed transaction details (except plaintext)")
        print("0) Back")
        choice = input("> ").strip()
        if choice == "1":
            pend = [t for t in transactions if not t['processed']]
            if not pend:
                print("No pending transactions.")
            else:
                for t in pend:
                    print(f"ID:{t['id']} ts:{t['timestamp']} hash:{t['received_hash_hex'][:16]}... sig_e:{t['signature'][0]}")
        elif choice == "2":
            for t in transactions:
                if t['processed']: continue
                print(f"\nProcessing transaction ID {t['id']} ...")
                try:
                    ciphertext_bytes = bytes.fromhex(t['ciphertext_hex'])
                    eph_pub = t['ephemeral_pub']
                    payload = dh_decrypt_with_merchant(merchant_dh, eph_pub, ciphertext_bytes)
                except Exception as exc:
                    print("Decryption failed:", exc)
                    t['processed'] = True
                    t['merchant_result'] = {'success': False, 'reason': 'decryption_failed'}
                    continue
                computed_digest = SHA512.new(payload).digest()
                computed_hex = computed_digest.hex()
                received_hex = t['received_hash_hex']
                hash_match = (computed_hex == received_hex)
                # Verify Schnorr signature on the received hash (customer_pub provided)
                sig_ok = schnorr_verify_digest(t['customer_pub'], t['signature'], computed_digest)
                t['processed'] = True
                t['merchant_result'] = {
                    'success': True,
                    'plaintext': payload.decode(errors='replace'),
                    'computed_hash_hex': computed_hex,
                    'hash_match': hash_match,
                    'signature_valid': sig_ok,
                    'processing_time': datetime.utcnow().isoformat() + "Z"
                }
                print("Decryption successful.")
                print("Computed hash matches received hash:", hash_match)
                print("Schnorr signature valid:", sig_ok)
        elif choice == "3":
            for t in transactions:
                if not t['processed']: continue
                mr = t['merchant_result'] or {}
                print(f"\nID: {t['id']}")
                print("Timestamp:", t['timestamp'])
                print("Received hash:", t['received_hash_hex'])
                print("Computed hash:", mr.get('computed_hash_hex'))
                print("Hash match:", mr.get('hash_match'))
                print("Signature valid:", mr.get('signature_valid'))
                print("Processed at:", mr.get('processing_time'))
        elif choice == "0":
            return
        else:
            print("Invalid choice")

def auditor_menu():
    while True:
        print("\n--- AUDITOR MENU ---")
        print("1) List processed transactions (hashes only)")
        print("2) Verify signature for a processed transaction")
        print("0) Back")
        choice = input("> ").strip()
        if choice == "1":
            processed = [t for t in transactions if t['processed']]
            if not processed:
                print("No processed transactions.")
            else:
                for t in processed:
                    mr = t['merchant_result'] or {}
                    print(f"ID:{t['id']} ts:{t['timestamp']} received_hash:{t['received_hash_hex'][:20]}... computed_hash:{mr.get('computed_hash_hex','')[:20]}...")
        elif choice == "2":
            tid = input("Enter transaction ID to verify: ").strip()
            if not tid.isdigit(): print("Invalid ID"); continue
            tid = int(tid)
            t = next((x for x in transactions if x['id'] == tid), None)
            if not t: print("Transaction not found"); continue
            if not t['processed']: print("Transaction not processed yet"); continue
            received_hash_hex = t['received_hash_hex']
            received_hash_bytes = bytes.fromhex(received_hash_hex)
            ok = schnorr_verify_digest(t['customer_pub'], t['signature'], received_hash_bytes)
            print("Signature valid on received hash (auditor check):", ok)
        elif choice == "0":
            return
        else:
            print("Invalid choice")

def main_menu():
    print("Secure Payment Processing Simulation (Diffie-Hellman + Schnorr)")
    print("Merchant long-term DH public (p,g,pub):")
    print("p (len bits):", merchant_dh['p'].bit_length())
    print("g:", merchant_dh['g'])
    print("pub (y):", merchant_dh['pub'])
    while True:
        print("\nMain Menu:")
        print("1) Customer")
        print("2) Merchant")
        print("3) Auditor")
        print("4) Show system keys (debug)")
        print("0) Exit")
        choice = input("> ").strip()
        if choice == "1":
            customer_menu()
        elif choice == "2":
            merchant_menu()
        elif choice == "3":
            auditor_menu()
        elif choice == "4":
            print("\nMerchant DH private (debug):", merchant_dh['priv'])
            print("Merchant DH public (p,g,pub):", merchant_dh['p'], merchant_dh['g'], merchant_dh['pub'])
            print("Customer Schnorr pub (p,q,g,y):", customer_schnorr['p'], customer_schnorr['q'], customer_schnorr['g'], customer_schnorr['y'])
        elif choice == "0":
            print("Exiting."); sys.exit(0)
        else:
            print("Invalid choice")

if __name__ == "__main__":
    main_menu()
