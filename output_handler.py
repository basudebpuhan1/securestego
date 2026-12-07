
import json
import os
import tempfile
from pathlib import Path

from PIL import Image


SUPPORTED_FORMATS = {
    ".png": "PNG",
    ".bmp": "BMP",
    ".tif": "TIFF",
    ".tiff": "TIFF",
}


def _create_temp_file(directory: Path, prefix: str) -> Path:
    """Create a temporary file in the destination directory."""
    fd, temp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=directory,
    )
    os.close(fd)
    return Path(temp_name)


def _sync_file(path: Path) -> None:
    """Flush file contents to the operating system."""
    with path.open("r+b") as file:
        file.flush()
        os.fsync(file.fileno())


def save_outputs(
    stego_image: Image.Image,
    sidecar: dict,
    output_image_path: str | Path,
) -> tuple[Path, Path]:
    """
    Save the stego image and its sidecar JSON.

    Both files are staged before replacement.
    Existing output files are never overwritten.

    Returns:
        (image_path, sidecar_path)
    """

    if not isinstance(stego_image, Image.Image):
        raise TypeError("Stego image must be a Pillow Image.")

    if stego_image.mode != "RGB":
        raise ValueError("Stego image must use RGB mode.")

    if not isinstance(sidecar, dict):
        raise TypeError("Sidecar must be a dictionary.")

    image_path = Path(output_image_path)

    extension = image_path.suffix.lower()

    if extension not in SUPPORTED_FORMATS:
        raise ValueError("Unsupported output image format.")

    output_directory = image_path.parent
    output_directory.mkdir(parents=True, exist_ok=True)

    sidecar_path = image_path.with_name(
        image_path.name + ".securestego.json"
    )

    if image_path.exists() or sidecar_path.exists():
        raise FileExistsError(
            "Output image or sidecar already exists. "
            "Choose a different output filename."
        )

    image_temp = None
    sidecar_temp = None
    image_committed = False

    try:
        # 1. Create temporary files in the destination directory.
        image_temp = _create_temp_file(
            output_directory,
            ".securestego-image-",
        )

        sidecar_temp = _create_temp_file(
            output_directory,
            ".securestego-sidecar-",
        )

        # 2. Write the image.
        stego_image.save(
            image_temp,
            format=SUPPORTED_FORMATS[extension],
        )
        _sync_file(image_temp)

        # 3. Write the sidecar JSON.
        with sidecar_temp.open(
            "w",
            encoding="utf-8",
            newline="\n",
        ) as file:
            json.dump(
                sidecar,
                file,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        # 4. Commit the image first.
        os.replace(image_temp, image_path)
        image_committed = True
        image_temp = None

        # 5. Commit the sidecar.
        os.replace(sidecar_temp, sidecar_path)
        sidecar_temp = None

        return image_path, sidecar_path

    except Exception:
        # Remove the image if the sidecar commit failed.
        if image_committed and not sidecar_path.exists():
            try:
                image_path.unlink(missing_ok=True)
            except OSError:
                pass

        raise

    finally:
        # Remove any remaining temporary files.
        for temp_path in (image_temp, sidecar_temp):
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
