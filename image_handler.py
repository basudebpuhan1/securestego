
from pathlib import Path
from PIL import Image, UnidentifiedImageError


MAX_IMAGE_PIXELS = 20_000_000
SUPPORTED_FORMATS = {"PNG", "BMP", "TIFF"}


def load_image(image_path: str | Path) -> Image.Image:
    """Load an image, validate it and return an RGB copy."""

    path = Path(image_path)

    if not path.exists():
        raise FileNotFoundError("Image file does not exist.")

    if not path.is_file():
        raise ValueError("Image path must point to a file.")

    try:
        with Image.open(path) as image:

            # 1. Validate actual image format.
            if image.format not in SUPPORTED_FORMATS:
                raise ValueError("Unsupported image format.")

            # 2. Validate dimensions before decoding image data.
            width, height = image.size
            validate_image_dimensions(width, height)

            # 3. Load image data only after validation.
            image.load()

            # 4. Convert to RGB and return an independent copy.
            rgb_image = image.convert("RGB")
            return rgb_image.copy()

    except UnidentifiedImageError:
        raise ValueError("File is not a valid image.") from None


def validate_image_dimensions(width: int, height: int) -> bool:
    """Validate image dimensions and application pixel limit."""

    if type(width) is not int or type(height) is not int:
        raise TypeError("Image dimensions must be integers.")

    if width <= 0 or height <= 0:
        raise ValueError("Image dimensions must be positive.")

    if width * height > MAX_IMAGE_PIXELS:
        raise ValueError("Image exceeds the application pixel limit.")

    return True


if __name__ == "__main__":
    print("Image handler module loaded successfully.")
