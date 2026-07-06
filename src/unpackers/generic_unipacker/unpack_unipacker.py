import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO, ClassVar

from karton_unpacker_types import ExtractorModel, UnpackerExtractor, UnpackerType

# import maco => Needed by ConfigExtractor to detect this fileimport subprocess


class GenericUnipackerExtractor(UnpackerExtractor):
    """Generic PE unpacker using Unipacker."""

    author = "unipacker"
    family = "Generic Unipacker"
    last_modified = "2026-07-06"
    unpacking_type = UnpackerType.DYNAMIC
    enabled: ClassVar[bool] = True

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack a PE32 sample using Unipacker."""
        filename = stream.name
        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.check_output(
                [
                    "uv",
                    "run",
                    "unipacker",
                    filename,
                    "-d",
                    tmpdir,
                ],
                cwd=Path(__file__).parent,
            )

            dir_path = Path(tmpdir)
            if not dir_path.exists():
                return None

            result = ExtractorModel(family=self.family)

            result.binaries = [
                ExtractorModel.Binary(
                    data=f.read_bytes(),
                )
                for f in dir_path.glob("**/*")
            ]

            return result
