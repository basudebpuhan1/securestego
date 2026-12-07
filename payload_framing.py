
def bytes_to_bits(payload: bytes) -> list[int]:
    """
    Convert encrypted payload bytes into MSB-first bits.

    Each byte produces exactly 8 bits, including leading zeros.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    bits = []

    for byte in payload:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)

    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    """
    Convert an MSB-first bit sequence back into bytes.
    """

    if not isinstance(bits, list):
        raise TypeError("Bit sequence must be a list.")

    if len(bits) % 8 != 0:
        raise ValueError("Bit sequence length must be a multiple of 8.")

    result = bytearray()

    for bit in bits:
        if type(bit) is not int or bit not in (0, 1):
            raise ValueError("Bit sequence can contain only integer 0 or 1.")

    for i in range(0, len(bits), 8):
        value = 0

        for bit in bits[i:i + 8]:
            value = (value << 1) | bit

        result.append(value)

    return bytes(result)


def validate_payload_length(
    payload: bytes,
    expected_length: int
) -> bool:
    """Validate payload type and expected byte length."""

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    if type(expected_length) is not int:
        raise TypeError("Expected length must be an integer.")

    if expected_length < 0:
        raise ValueError("Expected length cannot be negative.")

    if len(payload) != expected_length:
        raise ValueError("Payload length does not match expected length.")

    return True
