from typing import BinaryIO

from karton_unpacker_types import ExtractorModel, UnpackerExtractor, UnpackerType
# import maco => Needed by ConfigExtractor to detect this file
from .unpack import KartonUnpackerModule


class FatalRatExtractor(UnpackerExtractor):
    """Extractor for FatalRAT malware family"""

    author = "c3rb3ru5"
    family = "FatalRat"
    last_modified = "2021-05-13"
    unpacking_type = UnpackerType.DYNAMIC

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack FatalRat sample and extract the unpacked payload."""
        module = KartonUnpackerModule(
            stream.read(),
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
