from typing import BinaryIO

from karton_unpacker_types import ExtractorModel, UnpackerExtractor, UnpackerType
# import maco => Needed by ConfigExtractor to detect this file
from .unpack import KartonUnpackerModule


class IceLoaderExtractor(UnpackerExtractor):
    """Extractor for IceLoader malware family"""

    author = "4rchib4ld"
    family = "IceLoader"
    last_modified = "2021-05-14"
    unpacking_type = UnpackerType.INSTRUMENTED

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack IceLoader sample and extract the unpacked payload."""
        module = KartonUnpackerModule(
            stream.read(),
            {"rootfs": "/opt/qiling-rootfs/x8664_windows", "debug": False},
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
