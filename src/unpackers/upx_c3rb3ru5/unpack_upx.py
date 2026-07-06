from typing import BinaryIO

from karton_unpacker_types import ExtractorModel, UnpackerExtractor, UnpackerType
# import maco => Needed by ConfigExtractor to detect this file
from .unpack import KartonUnpackerModule


class UpxExtractor(UnpackerExtractor):
    """Extractor for UPX malware family"""

    author = "c3rb3ru5"
    family = "Upx"
    last_modified = "2021-07-01"
    unpacking_type = UnpackerType.STATIC

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack UPX sample and extract the unpacked payload."""
        module = KartonUnpackerModule(
            stream.read(),
            {
                "timeout": 120,
                "debug": False,
            },
        )

        unpacked = module.main()
        if not unpacked:
            return None

        result = ExtractorModel(family=self.family)
        result.binaries = [
            ExtractorModel.Binary(
                data=bytes(unpacked),
            ),
        ]

        # Return the unpacked file content
        return result
