
import hashlib
from pathlib import Path

from PIL import Image

from src.crypto.key_derivation import (
    ARGON2_VERSION,
    MEMORY_COST,
    TIME_COST,
    PARALLELISM,
    generate_salt,
    derive_master_key,
)
from src.crypto.key_separation import derive_subkeys
from src.crypto.payload_crypto import encrypt_payload
from src.crypto.metadata_authentication import (
    generate_metadata_nonce,
    build_metadata_aad,
    encrypt_metadata,
)
from src.crypto.metadata_serialization import serialize_metadata
from src.crypto.image_binding import calculate_image_sha256
from src.crypto.public_header_validation import validate_public_header

from src.steganography.image_handler import load_image
from src.steganography.capacity import validate_payload_capacity
from src.steganography.pls import generate_pls, validate_pls
from src.steganography.lsb_embedding import embed_payload


FORMAT_NAME = "SecureStego"
FORMAT_VERSION = "1.0"
ENCRYPTION_ALGORITHM = "AES-256-GCM"
KDF_ALGORITHM = "Argon2id"
TAG_LENGTH = 16


def hide_message(
    image_path: str | Path,
    message: str,
    password: str,
) -> tuple[Image.Image, dict]:
    """
    Encrypt a message, embed it into an RGB image and create
    an authenticated public sidecar dictionary.

    Returns:
        stego_image: Embedded RGB image.
        sidecar: Public header containing encrypted metadata.
    """

    # 1. Validate input.
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    plaintext = message.encode("utf-8")

    # 2. Load and normalize the cover image.
    cover_image = load_image(image_path)
    width, height = cover_image.size
    pixel_count = width * height

    # 3. Validate capacity before encryption or modification.
    validate_payload_capacity(width, height, len(plaintext))

    # 4. Derive independent encryption keys.
    salt = generate_salt()
    master_key = derive_master_key(password, salt)

    payload_key, metadata_key = derive_subkeys(master_key)

    # 5. Encrypt the message.
    payload_nonce, ciphertext = encrypt_payload(
        plaintext,
        payload_key,
    )

    ciphertext_length = len(ciphertext)

    # 6. Generate and validate the pixel locator sequence.
    required_pixels = 3 * ciphertext_length

    pls = generate_pls(
        pixel_count,
        required_pixels,
    )

    validate_pls(
        pls,
        pixel_count,
        required_pixels,
    )

    # 7. Embed encrypted payload into a copy of the image.
    stego_image = embed_payload(
        cover_image,
        ciphertext,
        pls,
    )

    # 8. Bind metadata to the final stego image.
    image_sha256 = calculate_image_sha256(stego_image)

    # 9. Build the public header.
    metadata_nonce = generate_metadata_nonce()

    public_header = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "algorithm": ENCRYPTION_ALGORITHM,
        "kdf": {
            "algorithm": KDF_ALGORITHM,
            "version": ARGON2_VERSION,
            "memory_cost": MEMORY_COST,
            "time_cost": TIME_COST,
            "parallelism": PARALLELISM,
            "salt_hex": salt.hex(),
        },
        "payload_nonce": payload_nonce.hex(),
        "metadata_nonce": metadata_nonce.hex(),
        "tag_length": TAG_LENGTH,
        "ciphertext_length": ciphertext_length,
        "image": {
            "width": width,
            "height": height,
            "mode": "RGB",
            "pixel_count": pixel_count,
        },
        "image_sha256": image_sha256,
    }

    # 10. Serialize protected metadata.
    payload_sha256 = hashlib.sha256(plaintext).hexdigest()

    metadata_bytes = serialize_metadata(
        pls=pls,
        payload_sha256=payload_sha256,
        plaintext_length=len(plaintext),
    )

    # 11. Authenticate metadata against the public header.
    associated_data = build_metadata_aad(public_header)

    protected_metadata = encrypt_metadata(
        metadata_bytes,
        metadata_key,
        metadata_nonce,
        associated_data,
    )

    # 12. Complete and validate the public sidecar.
    public_header["protected_metadata"] = protected_metadata.hex()

    validate_public_header(public_header)

    return stego_image, public_header

def extract_message(
    image_path: str | Path,
    sidecar: dict,
    password: str,
) -> str:
    """
    Authenticate a SecureStego sidecar, extract the encrypted
    payload and return the original UTF-8 message.
    """

    import hmac

    from src.crypto.key_derivation import derive_master_key
    from src.crypto.key_separation import derive_subkeys
    from src.crypto.payload_crypto import decrypt_payload
    from src.crypto.metadata_authentication import (
        build_metadata_aad,
        decrypt_metadata,
    )
    from src.crypto.metadata_serialization import parse_metadata
    from src.crypto.image_binding import calculate_image_sha256
    from src.crypto.public_header_validation import validate_public_header
    from src.crypto.payload_length_validation import (
        validate_payload_capacity as validate_encrypted_capacity,
        validate_plaintext_length,
    )

    from src.steganography.pls import validate_pls
    from src.steganography.lsb_extraction import extract_payload

    # 1. Validate inputs and public header.
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    validate_public_header(sidecar)

    # 2. Load and verify the stego image.
    stego_image = load_image(image_path)

    width, height = stego_image.size
    pixel_count = width * height

    image_header = sidecar["image"]

    if (
        width != image_header["width"]
        or height != image_header["height"]
        or pixel_count != image_header["pixel_count"]
        or stego_image.mode != image_header["mode"]
    ):
        raise ValueError("Stego image parameters do not match the sidecar.")

    actual_image_digest = calculate_image_sha256(stego_image)

    if not hmac.compare_digest(
        actual_image_digest,
        sidecar["image_sha256"].lower(),
    ):
        raise ValueError("Stego image integrity verification failed.")

    # 3. Recover salt and derive independent keys.
    salt = bytes.fromhex(sidecar["kdf"]["salt_hex"])

    master_key = derive_master_key(password, salt)
    payload_key, metadata_key = derive_subkeys(master_key)

    # 4. Authenticate and decrypt protected metadata.
    metadata_nonce = bytes.fromhex(sidecar["metadata_nonce"])
    protected_metadata = bytes.fromhex(sidecar["protected_metadata"])

    associated_data = build_metadata_aad(sidecar)

    metadata_bytes = decrypt_metadata(
        protected_metadata,
        metadata_key,
        metadata_nonce,
        associated_data,
    )

    metadata = parse_metadata(metadata_bytes)

    # 5. Validate recovered payload information and PLS.
    ciphertext_length = sidecar["ciphertext_length"]
    plaintext_length = metadata["plaintext_length"]

    validate_plaintext_length(
        plaintext_length,
        ciphertext_length,
    )

    validate_encrypted_capacity(
        ciphertext_length,
        pixel_count,
    )

    pls = metadata["pls"]

    validate_pls(
        pls,
        pixel_count,
        3 * ciphertext_length,
    )

    # 6. Extract encrypted payload from the image.
    ciphertext = extract_payload(
        stego_image,
        ciphertext_length,
        pls,
    )

    # 7. Decrypt and authenticate the original message.
    payload_nonce = bytes.fromhex(sidecar["payload_nonce"])

    plaintext = decrypt_payload(
        ciphertext,
        payload_key,
        payload_nonce,
    )

    if len(plaintext) != plaintext_length:
        raise ValueError("Recovered plaintext length is incorrect.")

    # 8. Verify the recovered plaintext digest.
    actual_payload_digest = hashlib.sha256(plaintext).hexdigest()

    if not hmac.compare_digest(
        actual_payload_digest,
        metadata["payload_sha256"].lower(),
    ):
        raise ValueError("Recovered payload digest verification failed.")

    # 9. Return the original UTF-8 message.
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Recovered payload is not valid UTF-8 text.") from None
