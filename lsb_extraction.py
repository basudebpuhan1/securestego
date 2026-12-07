from PIL import Image

from src.steganography.payload_framing import bits_to_bytes
from src.steganography.pls import validate_pls


def extract_payload(image: Image.Image, payload_length: int, pls: list[int]) -> bytes:
    """
    Extract encrypted payload bytes from an RGB stego image.

    Each byte is stored across three PLS-selected pixels.
    The first eight RGB channel parities reconstruct the byte.
    The ninth channel is ignored.

    Returns the extracted payload as bytes.
    """

    if not isinstance(image, Image.Image):
        raise TypeError("Input must be a Pillow image.")

    if image.mode != "RGB":
        raise ValueError("Image must be in RGB mode.")

    if type(payload_length) is not int:
        raise TypeError("Payload length must be an integer.")

    if payload_length < 0:
        raise ValueError("Payload length cannot be negative.")

    width, height = image.size
    pixel_count = width * height

    required_pixels = 3 * payload_length

    # Validate PLS before reading image data.
    validate_pls(pls, pixel_count, required_pixels)

    pixels = image.load()
    extracted_bits = []

    # Extract eight bits from every group of three pixels.
    for byte_index in range(payload_length):
        pixel_indices = pls[byte_index * 3 : (byte_index + 1) * 3]

        channels = []

        # Collect nine RGB channel values.
        for pixel_index in pixel_indices:
            row = pixel_index // width
            column = pixel_index % width

            channels.extend(pixels[column, row])

        # Only the first eight channel parities
        # contain the original byte.
        for channel_index in range(8):
            extracted_bits.append(channels[channel_index] % 2)

    # Reconstruct the original bytes.
    extracted_payload = bits_to_bytes(extracted_bits)

    if len(extracted_payload) != payload_length:
        raise ValueError("Extracted payload length is incorrect.")

    return extracted_payload
