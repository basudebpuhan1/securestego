
from src.steganography.image_handler import MAX_IMAGE_PIXELS


AES_GCM_TAG_SIZE = 16
PIXELS_PER_ENCRYPTED_BYTE = 3


def calculate_encrypted_capacity(
    width: int,
    height: int
) -> int:
    """Calculate maximum encrypted payload bytes supported by an image."""

    validate_dimensions(width, height)

    pixel_count = width * height

    return pixel_count // PIXELS_PER_ENCRYPTED_BYTE


def calculate_max_plaintext_capacity(
    width: int,
    height: int
) -> int:
    """Calculate maximum plaintext bytes after AES-GCM tag overhead."""

    encrypted_capacity = calculate_encrypted_capacity(
        width,
        height
    )

    return max(
        0,
        encrypted_capacity - AES_GCM_TAG_SIZE
    )


def validate_payload_capacity(
    width: int,
    height: int,
    plaintext_length: int
) -> bool:
    """Reject plaintext payloads that exceed image capacity."""

    validate_dimensions(width, height)

    if type(plaintext_length) is not int:
        raise TypeError("Plaintext length must be an integer.")

    if plaintext_length < 0:
        raise ValueError("Plaintext length cannot be negative.")

    encrypted_length = plaintext_length + AES_GCM_TAG_SIZE

    encrypted_capacity = calculate_encrypted_capacity(
        width,
        height
    )

    if encrypted_length > encrypted_capacity:
        raise ValueError("Payload exceeds image capacity.")

    return True


def validate_dimensions(width: int, height: int) -> None:
    """Validate image dimensions and application pixel limit."""

    if type(width) is not int or type(height) is not int:
        raise TypeError("Image dimensions must be integers.")

    if width <= 0 or height <= 0:
        raise ValueError("Image dimensions must be positive.")

    if width * height > MAX_IMAGE_PIXELS:
        raise ValueError("Image exceeds the application pixel limit.")
