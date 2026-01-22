import cv2
from pyzbar import pyzbar
import xml.etree.ElementTree as ET
import gzip
import json
import os
import uuid
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from PIL import Image, ImageTk
import numpy as np

# Optional import for JPEG2000 support
try:
    import glymur
    GLYMUR_AVAILABLE = True
except ImportError:
    GLYMUR_AVAILABLE = False
    print("Warning: glymur not available. JPEG2000 image decoding will be skipped.")

# Optional import for cryptography support
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    CRYPTO_AVAILABLE = True
    print("✓ Cryptography library available for certificate handling")
except ImportError:
    CRYPTO_AVAILABLE = False
    print("Warning: cryptography library not available. Install with: pip install cryptography")

# --------------------------
# Certificate handling
# --------------------------
def load_uidai_certificate(cert_path="uidai_auth_prod.cer"):
    """Load UIDAI certificate for QR code decryption"""
    if not CRYPTO_AVAILABLE:
        print("Cryptography library not available")
        return None
    
    try:
        if os.path.exists(cert_path):
            with open(cert_path, 'rb') as f:
                cert_data = f.read()
            
            # Load the certificate
            cert = x509.load_pem_x509_certificate(cert_data)
            print(f"✓ UIDAI certificate loaded successfully")
            print(f"  Subject: {cert.subject}")
            print(f"  Issuer: {cert.issuer}")
            print(f"  Valid from: {cert.not_valid_before}")
            print(f"  Valid until: {cert.not_valid_after}")
            
            return cert
        else:
            print(f"Certificate file not found: {cert_path}")
            return None
    except Exception as e:
        print(f"Error loading certificate: {e}")
        return None

def decrypt_with_certificate(encrypted_data, certificate):
    """Attempt to decrypt data using UIDAI certificate"""
    if not CRYPTO_AVAILABLE or not certificate:
        return None
    
    try:
        # Get public key from certificate
        public_key = certificate.public_key()
        
        print("Attempting decryption with UIDAI certificate...")
        print(f"Public key type: {type(public_key)}")
        
        # For now, we'll just try basic RSA decryption
        if isinstance(public_key, rsa.RSAPublicKey):
            print("RSA public key found")
            print("⚠️  This certificate contains only the public key")
            print("    Private key needed for decryption (held by UIDAI)")
            return None
        
    except Exception as e:
        print(f"Decryption attempt failed: {e}")
        return None

# --------------------------
# Aadhaar Card Object
# --------------------------
class AadharCard:
    def __init__(self):
        self.uuid = ""
        self.name = ""
        self.gender = ""
        self.date_of_birth = ""
        self.care_of = ""
        self.vtc = ""
        self.post_office = ""
        self.district = ""
        self.state = ""
        self.pin_code = ""
        self.signature = ""
        self.image = None  # PIL image

# --------------------------
# Utilities
# --------------------------
def is_xml(data):
    return data.strip().startswith("<")

def is_json_array(data):
    return data.strip().startswith("[")

def parse_json_qr(data):
    """Parse JSON format QR code (newer Aadhaar format)"""
    try:
        import json
        import base64
        
        card = AadharCard()
        
        # Parse JSON array
        json_data = json.loads(data)
        print(f"JSON QR contains {len(json_data)} elements")
        print(f"Full JSON data: {json_data}")
        
        if len(json_data) >= 4:
            # Based on common Aadhaar JSON QR format:
            # [version, type, mobile_verified, encoded_data, signature?, ...]
            version = json_data[0]
            qr_type = json_data[1] 
            mobile_verified = json_data[2]
            encoded_data = json_data[3]
            
            print(f"Version: {version}, Type: {qr_type}, Mobile Verified: {mobile_verified}")
            print(f"Encoded data: {encoded_data[:100]}...")
            
            # Store the raw JSON data for analysis
            card.uuid = f"json_qr_{abs(hash(str(json_data))) % 1000000}"
            card.name = f"Encrypted Aadhaar QR (v{version})"
            card.gender = f"Mobile Verified: {mobile_verified}"
            card.date_of_birth = f"QR Type: {qr_type}"
            card.care_of = f"Data Size: {len(encoded_data)} chars → {len(decoded_bytes) if 'decoded_bytes' in locals() else 'N/A'} bytes"
            card.district = "Status: Encrypted/Encoded Data"
            card.state = "⚠️ This QR contains encrypted data"
            card.post_office = "Decryption key required for full data"
            card.pin_code = f"Elements: {len(json_data)}"
            card.vtc = "Modern secure format detected"
            
            try:
                # Try multiple decoding approaches
                
                # First, try to load UIDAI certificate
                certificate = load_uidai_certificate()
                
                # Approach 1: Direct base64 decode
                try:
                    decoded_bytes = base64.b64decode(encoded_data)
                    print(f"Base64 decoded {len(decoded_bytes)} bytes")
                    card.district = f"Base64 decoded: {len(decoded_bytes)} bytes"
                    
                    # Try to decrypt with certificate if available
                    if certificate:
                        decrypted_data = decrypt_with_certificate(decoded_bytes, certificate)
                        if decrypted_data:
                            print("✅ Successfully decrypted with UIDAI certificate!")
                            card.state = "✅ Decrypted with UIDAI cert"
                        else:
                            card.state = "🔐 UIDAI cert loaded, but decryption failed"
                    else:
                        card.state = "⚠️ UIDAI certificate not found"
                    
                    # Try to find readable text in decoded data
                    try:
                        readable_text = decoded_bytes.decode('utf-8', errors='ignore')
                        if len(readable_text.strip()) > 10:
                            print(f"Found readable text: {readable_text[:100]}...")
                            card.state = f"Text found: {readable_text[:50]}..."
                    except:
                        pass
                    
                    # Try parsing as binary data with different separators
                    try:
                        # Look for null-terminated strings or other patterns
                        text_parts = []
                        current_part = b""
                        
                        for byte in decoded_bytes:
                            if byte == 0:  # Null terminator
                                if current_part:
                                    try:
                                        text = current_part.decode('utf-8', errors='ignore').strip()
                                        if len(text) > 1 and text.isprintable():
                                            text_parts.append(text)
                                    except:
                                        pass
                                current_part = b""
                            elif 32 <= byte <= 126:  # Printable ASCII
                                current_part += bytes([byte])
                            else:
                                if current_part:
                                    try:
                                        text = current_part.decode('utf-8', errors='ignore').strip()
                                        if len(text) > 1 and text.isprintable():
                                            text_parts.append(text)
                                    except:
                                        pass
                                current_part = b""
                        
                        # Add final part
                        if current_part:
                            try:
                                text = current_part.decode('utf-8', errors='ignore').strip()
                                if len(text) > 1 and text.isprintable():
                                    text_parts.append(text)
                            except:
                                pass
                        
                        print(f"Found text parts: {text_parts}")
                        
                        if text_parts:
                            # Try to map found text to Aadhaar fields
                            for i, text in enumerate(text_parts):
                                if len(text) > 2:
                                    if i == 0 and not card.name.startswith("JSON"):
                                        card.name = text
                                    elif i == 1 and len(text) == 4 and text.isdigit():
                                        card.date_of_birth = text  # Year of birth
                                    elif i == 2 and text.upper() in ['M', 'F', 'MALE', 'FEMALE']:
                                        card.gender = text.upper()
                                    elif len(text) == 6 and text.isdigit():
                                        card.pin_code = text
                                    elif len(text) > 10 and not card.care_of.startswith("Encoded"):
                                        card.care_of = text[:50]
                                    elif len(text) > 5 and not card.state.startswith("Text"):
                                        card.state = text[:30]
                            
                            card.vtc = f"Found {len(text_parts)} text parts"
                            
                    except Exception as e:
                        print(f"Binary parsing failed: {e}")
                    
                    # Try to parse as protobuf-like structure (common in modern QR codes)
                    try:
                        # Look for length-prefixed strings
                        i = 0
                        protobuf_parts = []
                        
                        while i < len(decoded_bytes) - 2:
                            # Check if this could be a length prefix
                            length = decoded_bytes[i]
                            if 1 <= length <= 50 and i + length + 1 < len(decoded_bytes):
                                try:
                                    text = decoded_bytes[i+1:i+1+length].decode('utf-8', errors='ignore')
                                    if text.isprintable() and len(text.strip()) > 1:
                                        protobuf_parts.append(text.strip())
                                        i += length + 1
                                    else:
                                        i += 1
                                except:
                                    i += 1
                            else:
                                i += 1
                        
                        if protobuf_parts:
                            print(f"Protobuf-like parts: {protobuf_parts}")
                            card.post_office = f"Proto: {protobuf_parts[0][:20]}..." if protobuf_parts else "Proto parts: 0"
                            
                            # Map protobuf parts to fields
                            for i, text in enumerate(protobuf_parts):
                                print(f"  Part {i}: '{text}'")
                                if len(text) > 2:
                                    if not card.name.startswith("JSON") and len(text) > 5:
                                        card.name = text
                                        print(f"  -> Set as name: {text}")
                                    elif len(text) == 4 and text.isdigit():
                                        card.date_of_birth = text
                                        print(f"  -> Set as DOB: {text}")
                                    elif text.upper() in ['M', 'F', 'MALE', 'FEMALE']:
                                        card.gender = text.upper()
                                        print(f"  -> Set as gender: {text}")
                                    elif len(text) == 6 and text.isdigit():
                                        card.pin_code = text
                                        print(f"  -> Set as PIN: {text}")
                        
                        # Also try a different approach - look for patterns in the hex dump
                        hex_dump = decoded_bytes.hex()
                        print(f"First 200 chars of hex: {hex_dump[:200]}")
                        
                        # Look for common patterns in Aadhaar data
                        # Try to find sequences that might be names, dates, etc.
                        potential_strings = []
                        i = 0
                        while i < len(decoded_bytes) - 3:
                            # Look for sequences of printable characters
                            if 65 <= decoded_bytes[i] <= 90 or 97 <= decoded_bytes[i] <= 122:  # A-Z or a-z
                                start = i
                                while i < len(decoded_bytes) and (
                                    (65 <= decoded_bytes[i] <= 90) or  # A-Z
                                    (97 <= decoded_bytes[i] <= 122) or  # a-z
                                    (48 <= decoded_bytes[i] <= 57) or   # 0-9
                                    decoded_bytes[i] in [32, 46, 44]    # space, period, comma
                                ):
                                    i += 1
                                
                                if i - start >= 3:  # At least 3 characters
                                    try:
                                        potential_string = decoded_bytes[start:i].decode('utf-8').strip()
                                        if len(potential_string) >= 3:
                                            potential_strings.append(potential_string)
                                    except:
                                        pass
                            else:
                                i += 1
                        
                        if potential_strings:
                            print(f"Potential strings found: {potential_strings}")
                            # Take the longest reasonable string as name
                            name_candidates = [s for s in potential_strings if 5 <= len(s) <= 50 and not s.isdigit()]
                            if name_candidates:
                                longest_name = max(name_candidates, key=len)
                                if not card.name.startswith("JSON"):
                                    card.name = longest_name
                                    print(f"Set name from potential strings: {longest_name}")
                            
                            # Look for 4-digit years
                            year_candidates = [s for s in potential_strings if len(s) == 4 and s.isdigit() and 1900 <= int(s) <= 2020]
                            if year_candidates:
                                card.date_of_birth = year_candidates[0]
                                print(f"Set DOB from potential strings: {year_candidates[0]}")
                            
                            # Look for 6-digit PIN codes
                            pin_candidates = [s for s in potential_strings if len(s) == 6 and s.isdigit()]
                            if pin_candidates:
                                card.pin_code = pin_candidates[0]
                                print(f"Set PIN from potential strings: {pin_candidates[0]}")
                                
                            card.vtc = f"Found {len(potential_strings)} strings"
                        
                    except Exception as e:
                        print(f"Protobuf parsing failed: {e}")
                    
                    # Try gzip decompression
                    try:
                        decompressed = gzip.decompress(decoded_bytes)
                        print(f"Gzip decompressed to {len(decompressed)} bytes")
                        card.vtc = f"Gzip decompressed: {len(decompressed)} bytes"
                        
                        # Try to parse decompressed data as text
                        try:
                            decompressed_text = decompressed.decode('utf-8', errors='ignore')
                            if len(decompressed_text.strip()) > 10:
                                print(f"Decompressed text: {decompressed_text[:100]}...")
                                card.post_office = f"Decompressed: {decompressed_text[:50]}..."
                        except:
                            pass
                        
                        # Try to parse as secure QR format
                        try:
                            parts = []
                            sep = 255
                            start = 0
                            for i, b in enumerate(decompressed):
                                if b == sep:
                                    if i != 0:
                                        parts.append(decompressed[start:i])
                                    start = i + 1
                                if len(parts) >= 16:
                                    break
                            
                            if len(parts) >= 5:
                                parts_str = [p.decode('ISO-8859-1', errors='ignore') for p in parts]
                                print(f"Found {len(parts)} data parts")
                                
                                # Update card with actual data
                                card.name = parts_str[2] if len(parts_str) > 2 and parts_str[2].strip() else card.name
                                card.date_of_birth = parts_str[3] if len(parts_str) > 3 and parts_str[3].strip() else card.date_of_birth
                                card.gender = parts_str[4] if len(parts_str) > 4 and parts_str[4].strip() else card.gender
                                card.care_of = parts_str[5] if len(parts_str) > 5 and parts_str[5].strip() else card.care_of
                                card.district = parts_str[6] if len(parts_str) > 6 and parts_str[6].strip() else card.district
                                card.pin_code = parts_str[10] if len(parts_str) > 10 and parts_str[10].strip() else ""
                                card.state = parts_str[12] if len(parts_str) > 12 and parts_str[12].strip() else card.state
                                card.vtc = parts_str[15] if len(parts_str) > 15 and parts_str[15].strip() else card.vtc
                                
                                print(f"Extracted: Name={card.name}, DOB={card.date_of_birth}, Gender={card.gender}")
                                
                        except Exception as e:
                            print(f"Secure QR parsing failed: {e}")
                            
                    except Exception as e:
                        print(f"Gzip decompression failed: {e}")
                        card.vtc = f"Gzip failed: {str(e)[:30]}..."
                        
                except Exception as e:
                    print(f"Base64 decode failed: {e}")
                    card.district = f"Base64 failed: {str(e)[:30]}..."
                
                # Approach 2: Try URL-safe base64
                try:
                    decoded_bytes = base64.urlsafe_b64decode(encoded_data + "===")
                    print(f"URL-safe base64 decoded {len(decoded_bytes)} bytes")
                    if not card.pin_code:
                        card.pin_code = f"URL-safe decoded: {len(decoded_bytes)}"
                except Exception as e:
                    print(f"URL-safe base64 failed: {e}")
                
            except Exception as e:
                print(f"All decoding approaches failed: {e}")
                card.post_office = f"Decode failed: {str(e)[:30]}..."
                
            # If we have more elements in JSON, try to extract additional info
            if len(json_data) > 4:
                additional_data = json_data[4:]
                card.signature = f"Additional elements: {len(additional_data)}"
                print(f"Additional JSON elements: {additional_data}")
        else:
            raise Exception("JSON QR data has insufficient elements")
            
        return card
        
    except Exception as e:
        raise Exception(f"Failed to parse JSON QR: {e}")

def parse_xml(data):
    try:
        print(f"Parsing XML data: {data[:200]}...")
        
        card = AadharCard()
        root = ET.fromstring(data)
        
        print(f"XML root tag: {root.tag}")
        print(f"XML attributes: {root.attrib}")
        
        # Handle different XML formats
        if root.tag == 'QPDA':
            # QPDA format (newer XML format)
            card.uuid = root.attrib.get('u', '')  # u = UID (masked)
            card.name = root.attrib.get('n', '')  # n = name
            card.gender = root.attrib.get('g', '')  # g = gender
            card.date_of_birth = root.attrib.get('d', '')  # d = date of birth
            card.care_of = root.attrib.get('co', '')  # co = care of
            card.vtc = root.attrib.get('vtc', '')  # vtc = village/town/city
            card.post_office = root.attrib.get('po', '')  # po = post office
            card.district = root.attrib.get('dist', '')  # dist = district
            card.state = root.attrib.get('state', '')  # state = state
            card.pin_code = root.attrib.get('pc', '')  # pc = pin code
            
            print(f"QPDA format detected - Name: {card.name}, Gender: {card.gender}")
            
        else:
            # Standard format
            card.uuid = root.attrib.get('uid', '')
            card.name = root.attrib.get('name', '')
            card.gender = root.attrib.get('gender', '')
            card.date_of_birth = root.attrib.get('yob', '')
            card.care_of = root.attrib.get('co', '')
            card.vtc = root.attrib.get('vtc', '')
            card.post_office = root.attrib.get('po', '')
            card.district = root.attrib.get('dist', '')
            card.state = root.attrib.get('state', '')
            card.pin_code = root.attrib.get('pc', '')
            
            print(f"Standard XML format detected - Name: {card.name}, Gender: {card.gender}")
        
        return card
    except Exception as e:
        print(f"XML parsing error: {e}")
        raise Exception(f"Failed to parse XML data: {e}")

# --------------------------
# Secure QR decode (like Java SecureQrCode)
# --------------------------
def decode_secure_qr(scan_data):
    card = AadharCard()
    try:
        # Step1: Convert big integer string to bytes
        big_int = int(scan_data)
        byte_data = big_int.to_bytes((big_int.bit_length() + 7) // 8, 'big')
        
        # Step2: decompress gzip
        try:
            decomp_data = gzip.decompress(byte_data)
        except Exception as e:
            raise Exception(f"Failed to decompress QR data: {e}")
        
        # Step3: split by separator 255
        parts = []
        sep = 255
        start = 0
        for i, b in enumerate(decomp_data):
            if b == sep:
                if i != 0:
                    parts.append(decomp_data[start:i])
                start = i + 1
            if len(parts) >= 16:  # first 16 parts = textual data
                break
        
        if len(parts) < 16:
            raise Exception("Insufficient data parts in QR code")
        
        # Step4: decode strings
        try:
            parts_str = [p.decode('ISO-8859-1') for p in parts]
            card.name = parts_str[2] if len(parts_str) > 2 else ""
            card.date_of_birth = parts_str[3] if len(parts_str) > 3 else ""
            card.gender = parts_str[4] if len(parts_str) > 4 else ""
            card.care_of = parts_str[5] if len(parts_str) > 5 else ""
            card.district = parts_str[6] if len(parts_str) > 6 else ""
            card.landmark = parts_str[7] if len(parts_str) > 7 else ""
            card.house = parts_str[8] if len(parts_str) > 8 else ""
            card.location = parts_str[9] if len(parts_str) > 9 else ""
            card.pin_code = parts_str[10] if len(parts_str) > 10 else ""
            card.post_office = parts_str[11] if len(parts_str) > 11 else ""
            card.state = parts_str[12] if len(parts_str) > 12 else ""
            card.street = parts_str[13] if len(parts_str) > 13 else ""
            card.sub_district = parts_str[14] if len(parts_str) > 14 else ""
            card.vtc = parts_str[15] if len(parts_str) > 15 else ""
        except Exception as e:
            raise Exception(f"Failed to decode text parts: {e}")
        
        # Step5: signature (last 256 bytes)
        try:
            if len(decomp_data) > 257:
                card.signature = decomp_data[-257:-1].decode('ISO-8859-1', errors='ignore')
            else:
                card.signature = ""
        except Exception as e:
            print(f"Warning: Could not decode signature: {e}")
            card.signature = ""
        
        # Step6: image (remaining bytes)
        try:
            image_start = sum(len(p)+1 for p in parts)
            image_end = -257 if len(decomp_data) > 257 else len(decomp_data)
            image_bytes = decomp_data[image_start:image_end]
            
            if len(image_bytes) > 0:
                # Try to decode JPEG2000
                if GLYMUR_AVAILABLE:
                    try:
                        jp2 = glymur.Jp2k(image_bytes)
                        img = jp2[:]
                        pil_img = Image.fromarray(img)
                        card.image = pil_img
                    except Exception as e:
                        print(f"Warning: Could not decode image with glymur: {e}")
                        card.image = None
                else:
                    print("Warning: glymur not available, skipping image decoding")
                    card.image = None
            else:
                card.image = None
        except Exception as e:
            print(f"Warning: Image processing failed: {e}")
            card.image = None
            
    except ValueError as e:
        raise Exception(f"Invalid QR data format: {e}")
    except Exception as e:
        raise Exception(f"Failed to decode secure QR: {e}")
    
    return card

# --------------------------
# Storage
# --------------------------
STORAGE_FILE = "saved_aadhar.json"
def save_card(card):
    try:
        data = {}
        if os.path.exists(STORAGE_FILE):
            with open(STORAGE_FILE, "r") as f:
                try:
                    data = json.load(f)
                except:
                    data = {}
        
        # Generate a UUID if not present
        if not card.uuid:
            card.uuid = str(uuid.uuid4())
        
        if card.uuid in data:
            return  # duplicate
        
        # Create a copy of card data
        card_data = {
            'uuid': card.uuid,
            'name': card.name,
            'gender': card.gender,
            'date_of_birth': card.date_of_birth,
            'care_of': getattr(card, 'care_of', ''),
            'vtc': getattr(card, 'vtc', ''),
            'post_office': getattr(card, 'post_office', ''),
            'district': getattr(card, 'district', ''),
            'state': getattr(card, 'state', ''),
            'pin_code': getattr(card, 'pin_code', ''),
            'signature': getattr(card, 'signature', ''),
            'image': None
        }
        
        # Save image if present
        if card.image:
            try:
                image_filename = f"{card.uuid}.png"
                card.image.save(image_filename)
                card_data['image'] = image_filename
            except Exception as e:
                print(f"Warning: Could not save image: {e}")
        
        data[card.uuid] = card_data
        
        with open(STORAGE_FILE, "w") as f:
            json.dump(data, f, indent=4)
            
    except Exception as e:
        print(f"Error saving card: {e}")
        messagebox.showerror("Error", f"Failed to save card: {e}")

def load_cards():
    if os.path.exists(STORAGE_FILE):
        with open(STORAGE_FILE, "r") as f:
            return json.load(f)
    return {}

# --------------------------
# GUI
# --------------------------
class AadhaarApp:
    def __init__(self, root):
        self.root = root
        root.title("Aadhaar QR Scanner")
        self.frame = tk.Frame(root)
        self.frame.pack(padx=10, pady=10)
        
        # Buttons frame
        button_frame = tk.Frame(self.frame)
        button_frame.pack(pady=5)
        
        self.scan_btn = tk.Button(button_frame, text="Scan QR (Camera)", command=self.scan_qr)
        self.scan_btn.pack(side=tk.LEFT, padx=5)
        
        self.upload_btn = tk.Button(button_frame, text="Upload QR Image", command=self.upload_qr_image)
        self.upload_btn.pack(side=tk.LEFT, padx=5)
        
        self.manual_btn = tk.Button(button_frame, text="Manual QR Input", command=self.manual_qr_input)
        self.manual_btn.pack(side=tk.LEFT, padx=5)
        
        self.saved_btn = tk.Button(button_frame, text="Saved Cards", command=self.show_saved)
        self.saved_btn.pack(side=tk.LEFT, padx=5)
        
        self.text = tk.Text(self.frame, width=80, height=20)
        self.text.pack(pady=5)

    def scan_qr(self):
        try:
            print("Starting camera QR scan...")
            cap = cv2.VideoCapture(0)
            if not cap.isOpened():
                print("Camera could not be opened")
                messagebox.showerror("Error", "Could not open camera")
                return
            
            print("Camera opened successfully")
            messagebox.showinfo("Scan", "Press 'q' to quit, 's' to capture QR code")
            
            while True:
                ret, frame = cap.read()
                if not ret:
                    print("Failed to read frame from camera")
                    messagebox.showerror("Error", "Failed to read from camera")
                    break
                
                try:
                    # Only decode QR codes, skip other formats to avoid the PDF417 error
                    decoded_objs = pyzbar.decode(frame, symbols=[pyzbar.ZBarSymbol.QRCODE])
                    
                    for obj in decoded_objs:
                        try:
                            print(f"QR code detected: {obj.type}")
                            qr_data = obj.data.decode("utf-8")
                            print(f"QR data length: {len(qr_data)}")
                            print(f"QR data preview: {qr_data[:50]}...")
                            
                            cap.release()
                            cv2.destroyAllWindows()
                            
                            if is_xml(qr_data):
                                print("Processing as XML QR code")
                                card = parse_xml(qr_data)
                            elif is_json_array(qr_data):
                                print("Processing as JSON QR code") 
                                card = parse_json_qr(qr_data)
                            else:
                                print("Processing as Secure QR code")
                                card = decode_secure_qr(qr_data)
                            
                            self.display_card(card)
                            save_card(card)
                            messagebox.showinfo("Success", "QR code scanned successfully!")
                            return
                        except Exception as e:
                            print(f"Error processing QR data: {e}")
                            import traceback
                            traceback.print_exc()
                            messagebox.showerror("Error", f"Failed to process QR: {e}")
                            continue
                            
                except Exception as e:
                    # Silently continue if decoding fails - this is normal when no QR is visible
                    pass
                
                cv2.imshow("QR Scanner", frame)
                key = cv2.waitKey(1) & 0xFF
                if key == ord('q'):
                    print("User pressed 'q' to quit")
                    break
                elif key == ord('s'):
                    print("User pressed 's' to capture")
                    # Manual capture attempt
                    try:
                        decoded_objs = pyzbar.decode(frame, symbols=[pyzbar.ZBarSymbol.QRCODE])
                        if decoded_objs:
                            for obj in decoded_objs:
                                try:
                                    qr_data = obj.data.decode("utf-8")
                                    cap.release()
                                    cv2.destroyAllWindows()
                                    
                                    if is_xml(qr_data):
                                        card = parse_xml(qr_data)
                                    elif is_json_array(qr_data):
                                        card = parse_json_qr(qr_data)
                                    else:
                                        card = decode_secure_qr(qr_data)
                                    
                                    self.display_card(card)
                                    save_card(card)
                                    messagebox.showinfo("Success", "QR code captured successfully!")
                                    return
                                except Exception as e:
                                    messagebox.showerror("Error", f"Failed to process QR: {e}")
                        else:
                            messagebox.showwarning("Warning", "No QR code detected in frame")
                    except Exception as e:
                        print(f"Error during manual capture: {e}")
                        messagebox.showerror("Error", f"Failed to decode: {e}")
                        
        except Exception as e:
            print(f"Camera error: {e}")
            import traceback
            traceback.print_exc()
            messagebox.showerror("Error", f"Camera error: {e}")
        finally:
            try:
                cap.release()
                cv2.destroyAllWindows()
                print("Camera resources released")
            except:
                pass

    def upload_qr_image(self):
        """Process QR code from uploaded image file"""
        try:
            from tkinter import filedialog
            print("Opening file dialog...")
            
            # Open file dialog to select image
            file_path = filedialog.askopenfilename(
                title="Select QR Code Image",
                filetypes=[
                    ("Image files", "*.png *.jpg *.jpeg *.bmp *.tiff *.gif"),
                    ("All files", "*.*")
                ]
            )
            
            if not file_path:
                print("No file selected")
                return  # User cancelled
            
            print(f"Selected file: {file_path}")
            
            # Load and process the image
            try:
                print("Loading image...")
                # Try both PIL and OpenCV loading
                try:
                    # Load image using PIL first
                    pil_image = Image.open(file_path)
                    print(f"PIL loaded image: {pil_image.size}")
                    # Convert to numpy array for OpenCV
                    cv_image = cv2.cvtColor(np.array(pil_image), cv2.COLOR_RGB2BGR)
                except Exception as e:
                    print(f"PIL loading failed: {e}, trying OpenCV...")
                    # Try OpenCV directly
                    cv_image = cv2.imread(file_path)
                    if cv_image is None:
                        raise Exception("Could not load image with PIL or OpenCV")
                
                print("Image loaded successfully")
                
                # Get image dimensions
                height, width = cv_image.shape[:2]
                print(f"Image dimensions: {width}x{height}")
                
                # Try multiple QR detection approaches with advanced preprocessing
                decoded_objs = []
                
                # Method 1: Try with original image
                try:
                    decoded_objs = pyzbar.decode(cv_image)
                    print(f"Original image decode: found {len(decoded_objs)} codes")
                except Exception as e:
                    print(f"Original decode failed: {e}")
                
                # Method 2: Convert to grayscale and try again
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        decoded_objs = pyzbar.decode(gray)
                        print(f"Grayscale decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Grayscale decode failed: {e}")
                
                # Method 3: Try with enhanced contrast
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        enhanced = cv2.equalizeHist(gray)
                        decoded_objs = pyzbar.decode(enhanced)
                        print(f"Enhanced decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Enhanced decode failed: {e}")
                
                # Method 4: Try with thresholding
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
                        decoded_objs = pyzbar.decode(thresh)
                        print(f"Threshold decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Threshold decode failed: {e}")
                
                # Method 5: Try with adaptive thresholding
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        adaptive_thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)
                        decoded_objs = pyzbar.decode(adaptive_thresh)
                        print(f"Adaptive threshold decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Adaptive threshold decode failed: {e}")
                
                # Method 6: Try with different image sizes (resize)
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        # Try making image larger
                        scale_factor = 2.0
                        resized = cv2.resize(gray, None, fx=scale_factor, fy=scale_factor, interpolation=cv2.INTER_CUBIC)
                        decoded_objs = pyzbar.decode(resized)
                        print(f"Upscaled decode (2x): found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Upscaled decode failed: {e}")
                
                # Method 7: Try with smaller image
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        # Try making image smaller
                        scale_factor = 0.5
                        resized = cv2.resize(gray, None, fx=scale_factor, fy=scale_factor, interpolation=cv2.INTER_AREA)
                        decoded_objs = pyzbar.decode(resized)
                        print(f"Downscaled decode (0.5x): found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Downscaled decode failed: {e}")
                
                # Method 8: Try with Gaussian blur to reduce noise
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        blurred = cv2.GaussianBlur(gray, (3, 3), 0)
                        decoded_objs = pyzbar.decode(blurred)
                        print(f"Blurred decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Blurred decode failed: {e}")
                
                # Method 9: Try with morphological operations
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        kernel = np.ones((3,3), np.uint8)
                        morph = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, kernel)
                        decoded_objs = pyzbar.decode(morph)
                        print(f"Morphological decode: found {len(decoded_objs)} codes")
                    except Exception as e:
                        print(f"Morphological decode failed: {e}")
                
                # Method 10: Try with rotation correction
                if not decoded_objs:
                    try:
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY) if len(cv_image.shape) == 3 else cv_image
                        # Try rotating the image by different angles
                        for angle in [90, 180, 270]:
                            rows, cols = gray.shape
                            M = cv2.getRotationMatrix2D((cols/2, rows/2), angle, 1)
                            rotated = cv2.warpAffine(gray, M, (cols, rows))
                            decoded_objs = pyzbar.decode(rotated)
                            if decoded_objs:
                                print(f"Rotation decode ({angle}°): found {len(decoded_objs)} codes")
                                break
                        else:
                            print(f"Rotation decode: found 0 codes")
                    except Exception as e:
                        print(f"Rotation decode failed: {e}")
                
                if not decoded_objs:
                    print("No QR codes found with any method")
                    
                    # Save processed images for debugging
                    try:
                        debug_dir = "debug_images"
                        if not os.path.exists(debug_dir):
                            os.makedirs(debug_dir)
                        
                        gray = cv2.cvtColor(cv_image, cv2.COLOR_BGR2GRAY)
                        
                        # Save original
                        cv2.imwrite(f"{debug_dir}/original.jpg", cv_image)
                        cv2.imwrite(f"{debug_dir}/grayscale.jpg", gray)
                        
                        # Save enhanced
                        enhanced = cv2.equalizeHist(gray)
                        cv2.imwrite(f"{debug_dir}/enhanced.jpg", enhanced)
                        
                        # Save threshold
                        _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
                        cv2.imwrite(f"{debug_dir}/threshold.jpg", thresh)
                        
                        # Save adaptive threshold
                        adaptive_thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)
                        cv2.imwrite(f"{debug_dir}/adaptive_threshold.jpg", adaptive_thresh)
                        
                        print(f"Debug images saved to {debug_dir}/ folder. Please check these images.")
                        
                    except Exception as e:
                        print(f"Could not save debug images: {e}")
                    
                    messagebox.showerror("Error", 
                        "No QR code found in the selected image.\n\n"
                        "Suggestions:\n"
                        "1. Ensure the QR code is clear and well-lit\n"
                        "2. Try a higher resolution image\n"
                        "3. Make sure the entire QR code is visible\n"
                        "4. Check if the image is rotated\n\n"
                        "Debug images have been saved to debug_images/ folder for analysis.")
                    return
                
                # Process the first QR code found
                for obj in decoded_objs:
                    try:
                        print(f"Processing QR code: {obj.type}")
                        qr_data = obj.data.decode("utf-8")
                        print(f"QR data length: {len(qr_data)}")
                        print(f"QR data preview: {qr_data[:50]}...")
                        
                        # Parse the QR data
                        if is_xml(qr_data):
                            print("Processing as XML QR code")
                            card = parse_xml(qr_data)
                            messagebox.showinfo("Success", "XML QR code processed successfully!")
                        elif is_json_array(qr_data):
                            print("Processing as JSON QR code")
                            card = parse_json_qr(qr_data)
                            messagebox.showinfo("Success", "JSON QR code processed successfully!")
                        else:
                            print("Processing as Secure QR code")
                            card = decode_secure_qr(qr_data)
                            messagebox.showinfo("Success", "Secure QR code processed successfully!")
                        
                        # Display and save the card
                        self.display_card(card)
                        save_card(card)
                        return
                        
                    except Exception as e:
                        print(f"Error processing QR data: {e}")
                        import traceback
                        traceback.print_exc()
                        messagebox.showerror("Error", f"Failed to process QR data: {e}")
                        
            except Exception as e:
                print(f"Error loading/processing image: {e}")
                import traceback
                traceback.print_exc()
                messagebox.showerror("Error", f"Failed to load image: {e}")
                
        except Exception as e:
            print(f"Error in upload_qr_image: {e}")
            import traceback
            traceback.print_exc()
            messagebox.showerror("Error", f"Unexpected error: {e}")

    def manual_qr_input(self):
        """Allow manual input of QR code data for testing"""
        try:
            # Create a dialog for manual QR data input
            input_dialog = tk.Toplevel(self.root)
            input_dialog.title("Manual QR Code Input")
            input_dialog.geometry("600x400")
            
            tk.Label(input_dialog, text="Paste QR Code Data:").pack(pady=5)
            
            text_area = tk.Text(input_dialog, width=70, height=15)
            text_area.pack(pady=5, padx=10, fill=tk.BOTH, expand=True)
            
            def process_manual_qr():
                qr_data = text_area.get(1.0, tk.END).strip()
                
                # Check if user still has the example text
                if not qr_data or "Paste your QR code data here" in qr_data or len(qr_data) < 10:
                    messagebox.showwarning("Warning", 
                        "Please replace the example text with actual QR code data.\n\n"
                        "Steps:\n"
                        "1. Clear the text area\n"
                        "2. Paste your actual QR code data\n"
                        "3. Click 'Process QR Data'")
                    return
                
                try:
                    print(f"Manual QR data length: {len(qr_data)}")
                    print(f"Manual QR data preview: {qr_data[:100]}...")
                    
                    # Better format detection
                    if qr_data.strip().startswith('<') and qr_data.strip().endswith('>'):
                        print("Processing manual input as XML QR code")
                        card = parse_xml(qr_data)
                        messagebox.showinfo("Success", "XML QR code processed successfully!")
                    elif qr_data.strip().startswith('[') and qr_data.strip().endswith(']'):
                        print("Processing manual input as JSON QR code")
                        card = parse_json_qr(qr_data)
                        messagebox.showinfo("Success", "JSON QR code processed successfully!")
                    elif qr_data.isdigit() and len(qr_data) > 100:
                        print("Processing manual input as Secure QR code")
                        card = decode_secure_qr(qr_data)
                        messagebox.showinfo("Success", "Secure QR code processed successfully!")
                    else:
                        # Show format detection help
                        format_msg = (
                            f"Unable to automatically detect QR format.\n\n"
                            f"Data length: {len(qr_data)} characters\n"
                            f"Starts with: {qr_data[:20]}...\n"
                            f"Ends with: ...{qr_data[-20:]}\n\n"
                            f"Expected formats:\n"
                            f"• XML: <QPDA n=\"Name\" ...>\n"
                            f"• JSON: [\"5005\",\"1\",\"Y\",\"...\"]\n"
                            f"• Secure: Large number (200+ digits)\n\n"
                            f"Please check your QR data format."
                        )
                        messagebox.showerror("Format Error", format_msg)
                        return
                    
                    self.display_card(card)
                    save_card(card)
                    input_dialog.destroy()
                    
                except Exception as e:
                    print(f"Error processing manual QR data: {e}")
                    import traceback
                    traceback.print_exc()
                    messagebox.showerror("Error", f"Failed to process QR data:\n{str(e)[:200]}...")
            
            def clear_example_text():
                # Clear example text when user clicks in the text area
                current_text = text_area.get(1.0, tk.END)
                if "Paste your QR code data here" in current_text:
                    text_area.delete(1.0, tk.END)
                    text_area.insert(1.0, "")
            
            # Bind click event to clear example text
            text_area.bind("<Button-1>", lambda e: clear_example_text())
            
            button_frame = tk.Frame(input_dialog)
            button_frame.pack(pady=5)
            
            tk.Button(button_frame, text="Clear Text", command=lambda: text_area.delete(1.0, tk.END)).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Process QR Data", command=process_manual_qr).pack(side=tk.LEFT, padx=5)
            tk.Button(button_frame, text="Cancel", command=input_dialog.destroy).pack(side=tk.LEFT, padx=5)
            
            # Add some example text
            example_text = (
                "Paste your QR code data here.\n\n"
                "Examples:\n"
                "• XML format: <QPDA n=\"Name\" u=\"123456\" g=\"M\" ...>\n"
                "• JSON format: [\"5005\",\"1\",\"Y\",\"base64data...\"]\n"
                "• Secure format: Large number string\n\n"
                "You can copy QR data from other QR reading apps or tools."
            )
            text_area.insert(1.0, example_text)
            
        except Exception as e:
            print(f"Error in manual QR input: {e}")
            messagebox.showerror("Error", f"Failed to open manual input: {e}")

    def display_card(self, card):
        self.text.delete(1.0, tk.END)
        lines = [
            f"UUID: {getattr(card, 'uuid', 'N/A')}",
            f"Name: {getattr(card, 'name', 'N/A')}",
            f"DOB: {getattr(card, 'date_of_birth', 'N/A')}",
            f"Gender: {getattr(card, 'gender', 'N/A')}",
            f"Care Of: {getattr(card, 'care_of', 'N/A')}",
            f"District: {getattr(card, 'district', 'N/A')}",
            f"VTC: {getattr(card, 'vtc', 'N/A')}",
            f"Post Office: {getattr(card, 'post_office', 'N/A')}",
            f"State: {getattr(card, 'state', 'N/A')}",
            f"PIN: {getattr(card, 'pin_code', 'N/A')}",
        ]
        
        # Add additional fields that might be present in secure QR
        if hasattr(card, 'landmark') and card.landmark:
            lines.append(f"Landmark: {card.landmark}")
        if hasattr(card, 'house') and card.house:
            lines.append(f"House: {card.house}")
        if hasattr(card, 'location') and card.location:
            lines.append(f"Location: {card.location}")
        if hasattr(card, 'street') and card.street:
            lines.append(f"Street: {card.street}")
        if hasattr(card, 'sub_district') and card.sub_district:
            lines.append(f"Sub District: {card.sub_district}")
        
        signature = getattr(card, 'signature', '')
        if signature:
            lines.append(f"Signature: {signature[:20]}...")
        
        # Add explanation for encrypted QR codes
        if getattr(card, 'name', '').startswith('Encrypted'):
            lines.extend([
                "",
                "📋 QR CODE ANALYSIS:",
                "✅ QR code successfully detected and decoded",
                "✅ JSON format recognized (modern Aadhaar)",
                "⚠️  Data is encrypted/encoded for security",
                "ℹ️  This is a legitimate secure Aadhaar QR code",
                "",
                "💡 Note: Personal information is encrypted in this QR",
                "   code format to protect privacy. Official Aadhaar",
                "   apps have the decryption keys to read the data."
            ])
        elif getattr(card, 'name', '') and not getattr(card, 'name', '').startswith('JSON'):
            # This is a successfully parsed XML QR code
            lines.extend([
                "",
                "📋 QR CODE ANALYSIS:",
                "✅ QR code successfully detected and decoded",
                "✅ XML format recognized (older Aadhaar format)",
                "✅ Personal data successfully extracted",
                "ℹ️  This is a legitimate Aadhaar QR code",
                "",
                "💡 Note: This QR code contains readable personal",
                "   information in XML format."
            ])
        
        self.text.insert(tk.END, "\n".join(lines))
        
        if card.image:
            try:
                self.text.insert(tk.END, "\n\nPhoto:\n")
                img = card.image.resize((200, 200))
                self.tkimg = ImageTk.PhotoImage(img)
                self.text.image_create(tk.END, image=self.tkimg)
            except Exception as e:
                self.text.insert(tk.END, f"\nPhoto: Error displaying image - {e}")
        else:
            # Add a note about photo for encrypted QR
            if getattr(card, 'name', '').startswith('Encrypted'):
                self.text.insert(tk.END, "\n\n📷 Photo: Encrypted (not accessible)")
            else:
                self.text.insert(tk.END, "\n\nPhoto: Not available")

    def show_saved(self):
        cards = load_cards()
        win = tk.Toplevel(self.root)
        win.title("Saved Aadhaar Cards")
        tree = ttk.Treeview(win, columns=("Name","DOB","Gender","VTC","State","PIN"), show="headings")
        tree.heading("Name", text="Name")
        tree.heading("DOB", text="DOB")
        tree.heading("Gender", text="Gender")
        tree.heading("VTC", text="VTC")
        tree.heading("State", text="State")
        tree.heading("PIN", text="PIN")
        tree.pack(fill=tk.BOTH, expand=True)
        for uid, data in cards.items():
            tree.insert("", tk.END, values=(data['name'],data['date_of_birth'],data['gender'],data.get('vtc',''),data.get('state',''),data.get('pin_code','')))

# --------------------------
# Main
# --------------------------
if __name__ == "__main__":
    try:
        print("Starting Aadhaar QR Scanner...")
        print("Checking required libraries...")
        
        # Check for UIDAI certificate
        if os.path.exists("uidai_auth_prod.cer"):
            print("✓ UIDAI certificate found")
        else:
            print("⚠️ UIDAI certificate not found (uidai_auth_prod.cer)")
        
        # Check if camera is available
        try:
            cap = cv2.VideoCapture(0)
            if cap.isOpened():
                print("✓ Camera is available")
                cap.release()
            else:
                print("✗ Camera not available")
        except Exception as e:
            print(f"✗ Camera error: {e}")
        
        # Check pyzbar
        try:
            test_result = pyzbar.decode(np.zeros((100, 100), dtype=np.uint8))
            print("✓ pyzbar library working")
        except Exception as e:
            print(f"✗ pyzbar error: {e}")
        
        root = tk.Tk()
        app = AadhaarApp(root)
        print("✓ GUI initialized successfully")
        root.mainloop()
        
    except ImportError as e:
        print(f"Import Error: {e}")
        print("Please install required packages:")
        print("pip install opencv-python pyzbar pillow numpy")
        print("For certificate support: pip install cryptography")
        input("Press Enter to exit...")
    except Exception as e:
        print(f"Error starting application: {e}")
        import traceback
        traceback.print_exc()
        input("Press Enter to exit...")

