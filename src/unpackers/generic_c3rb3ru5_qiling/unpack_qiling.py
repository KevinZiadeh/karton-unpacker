from typing import BinaryIO

from karton_unpacker_types import ExtractorModel, UnpackerExtractor, UnpackerType
# import maco => Needed by ConfigExtractor to detect this file
from .unpack import KartonUnpackerModule


class GenericQilingExtractor(UnpackerExtractor):
    """Generic Unpakcer using the Qiling framework"""

    author = "c3rb3ru5"
    family = "Generic Qiling"
    last_modified = "2021-05-14"
    unpacking_type = UnpackerType.DYNAMIC
    enabled: bool = True

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack generic malware using the Qiling framework."""
        module = KartonUnpackerModule(
            stream.read(),
            {
                "rootfs": "/opt/qiling-rootfs/",
                "emulator_timeout": 5000,
                "timeout": 30,
                "debug": False,
            },
        )

        memory_dumps = module.main()
        if not memory_dumps:
            return None

        result = ExtractorModel(family=self.family)
        result.binaries = [
            ExtractorModel.Binary(
                data=bytes(mem),
            )
            for mem in memory_dumps
        ]

        # Return the unpacked file content
        return result
