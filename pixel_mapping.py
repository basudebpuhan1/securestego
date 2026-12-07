
def validate_image_dimensions(width: int, height: int) -> None:
    """Validate image dimensions used for pixel mapping."""

    if type(width) is not int or type(height) is not int:
        raise TypeError("Image dimensions must be integers.")

    if width <= 0 or height <= 0:
        raise ValueError("Image dimensions must be positive.")


def pixel_index_to_coordinates(
    pixel_index: int,
    width: int,
    height: int
) -> tuple[int, int]:
    """Convert a flattened pixel index into (row, column)."""

    validate_image_dimensions(width, height)

    if type(pixel_index) is not int:
        raise TypeError("Pixel index must be an integer.")

    if pixel_index < 0 or pixel_index >= width * height:
        raise ValueError("Pixel index is outside image boundaries.")

    row = pixel_index // width
    column = pixel_index % width

    return row, column


def coordinates_to_pixel_index(
    row: int,
    column: int,
    width: int,
    height: int
) -> int:
    """Convert (row, column) into a flattened pixel index."""

    validate_image_dimensions(width, height)

    if type(row) is not int or type(column) is not int:
        raise TypeError("Row and column must be integers.")

    if row < 0 or row >= height:
        raise ValueError("Row is outside image boundaries.")

    if column < 0 or column >= width:
        raise ValueError("Column is outside image boundaries.")

    return row * width + column
