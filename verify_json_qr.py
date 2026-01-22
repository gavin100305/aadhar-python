import json
import base64
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

STORAGE = 'saved_aadhar.json'
CERT = 'uidai_auth_prod.cer'

def load_saved():
    with open(STORAGE, 'r', encoding='utf-8') as f:
        return json.load(f)


def save_file(name, data):
    with open(name, 'wb') as f:
        f.write(data)


def verify_signature(pubkey, signature, data):
    try:
        pubkey.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception as e:
        return False


def main():
    data = load_saved()
    entry = data.get('json_qr_292924')
    if not entry:
        print('json_qr_292924 not found in saved_aadhar.json')
        return

    encoded = entry.get('care_of')  # we saved encoded info into care_of earlier
    # But in our earlier parsing we saved some fields differently; try to get raw fields
    # Best: load original QR JSON string - we don't have it saved. Try reading district which mentions bytes
    print('Entry keys:', list(entry.keys()))
    # For this test, ask user to paste raw JSON QR string instead
    raw = input('Paste full JSON QR string (e.g. ["5005","1","Y","...","sig..."]):\n')
    try:
        arr = json.loads(raw)
    except Exception as e:
        print('Invalid JSON:', e)
        return

    if len(arr) < 4:
        print('JSON QR array too short')
        return

    encoded_b64 = arr[3]
    sig_b64 = arr[4] if len(arr) > 4 else None

    decoded = base64.b64decode(encoded_b64)
    save_file('decoded_payload.bin', decoded)
    print('Saved decoded_payload.bin ({} bytes)'.format(len(decoded)))

    if not os.path.exists(CERT):
        print('Certificate not found:', CERT)
        return

    cert = x509.load_pem_x509_certificate(open(CERT, 'rb').read())
    pubkey = cert.public_key()

    if sig_b64:
        try:
            sig = base64.b64decode(sig_b64)
        except Exception as e:
            print('Signature decode failed:', e)
            sig = None

        if sig:
            ok = verify_signature(pubkey, sig, decoded)
            if ok:
                print('Signature verified over decoded bytes')
            else:
                # try signature over base64 string
                ok2 = verify_signature(pubkey, sig, encoded_b64.encode())
                print('Signature verified over base64 string' if ok2 else 'Signature verification failed')
    else:
        print('No signature present in JSON array')

if __name__ == '__main__':
    main()
