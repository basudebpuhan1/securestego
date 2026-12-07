
import secrets


def generate_pls(pixel_count: int, required_count: int) -> list[int]:
    """
    Generate unique, cryptographically random pixel indices
    using sparse partial Fisher-Yates sampling.
    """

    if type(pixel_count) is not int or pixel_count <= 0:
        raise ValueError("Pixel count must be a positive integer.")

    if type(required_count) is not int:
        raise TypeError("Required count must be an integer.")

    if required_count < 0 or required_count > pixel_count:
        raise ValueError("Required count exceeds valid pixel capacity.")

    swaps = {}
    pls = []

    for i in range(required_count):
        remaining = pixel_count - i
        random_index = secrets.randbelow(remaining)

        selected_index = swaps.get(random_index, random_index)

        last_index = remaining - 1
        swaps[random_index] = swaps.get(last_index, last_index)
        swaps.pop(last_index, None)

        pls.append(selected_index)

    return pls


def validate_pls(
    pls: list[int],
    pixel_count: int,
    expected_count: int
) -> bool:
    """Validate PLS length, index types, range and uniqueness."""

    if not isinstance(pls, list):
        raise TypeError("PLS must be a list.")

    if type(pixel_count) is not int or pixel_count <= 0:
        raise ValueError("Pixel count must be a positive integer.")

    if type(expected_count) is not int:
        raise TypeError("Expected count must be an integer.")

    if expected_count < 0 or expected_count > pixel_count:
        raise ValueError("Expected count exceeds valid pixel capacity.")

    if len(pls) != expected_count:
        raise ValueError("PLS length does not match expected count.")

    seen = set()

    for index in pls:
        if type(index) is not int:
            raise TypeError("Every PLS index must be an integer.")

        if index < 0 or index >= pixel_count:
            raise ValueError("PLS index is outside image boundaries.")

        if index in seen:
            raise ValueError("Duplicate PLS index detected.")

        seen.add(index)

    return True
