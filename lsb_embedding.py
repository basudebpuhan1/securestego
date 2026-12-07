
from PIL import Image

from src.steganography.pls import validate_pls
from src.steganography.payload_framing import bytes_to_bits


def embed_payload(
    image: Image.Image,
    payload: bytes,
    pls: list[int]
) -> Image.Image:
    """
    Embed encrypted payload bytes into an RGB image using PLS.

    Each byte uses three pixels (nine RGB channels).
    The first eight channel parities store the byte.
    The ninth channel remains unchanged.

    Returns a new stego image without modifying the original.
    """

    if not isinstance(image, Image.Image):
        raise TypeError("Input must be a Pillow image.")

    if image.mode != "RGB":
        raise ValueError("Image must be in RGB mode.")

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    width, height = image.size
    pixel_count = width * height

    required_pixels = 3 * len(payload)

    # Validate PLS before modifying any pixels.
    validate_pls(
        pls,
        pixel_count,
        required_pixels
    )

    # Convert payload bytes into MSB-first bits.
    bits = bytes_to_bits(payload)

    # Work on a copy so the original image stays unchanged.
    stego_image = image.copy()
    pixels = stego_image.load()

    bit_position = 0

    for byte_index in range(len(payload)):

        # Each byte uses exactly three PLS-selected pixels.
        pixel_indices = pls[
            byte_index * 3:(byte_index + 1) * 3
        ]

        channels = []

        # Collect nine RGB channel values.
        for pixel_index in pixel_indices:
            row = pixel_index // width
            column = pixel_index % width

            red, green, blue = pixels[column, row]

            channels.extend([red, green, blue])

        # Modify the first eight channel parities.
        for channel_index in range(8):

            original_value = channels[channel_index]
            target_bit = bits[bit_position]

            if original_value % 2 != target_bit:

                if target_bit == 0:
                    channels[channel_index] -= 1
                else:
                    channels[channel_index] += 1

            bit_position += 1

        # Reconstruct the three RGB pixels.
        # Channel 9 is preserved without modification.
        for pixel_number in range(3):

            pixel_index = pixel_indices[pixel_number]

            row = pixel_index // width
            column = pixel_index % width

            channel_start = pixel_number * 3

            pixels[column, row] = tuple(
                channels[channel_start:channel_start + 3]
            )

    return stego_image
