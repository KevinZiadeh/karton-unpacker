from typing import BinaryIO, ClassVar

from maco.extractor import Extractor
from maco.model import ExtractorModel

from .unpack import KartonUnpackerModule


class GenericQilingExtractor(Extractor):
    """
    Generic Unpakcer using the Qiling framework.

    Attributes
    ----------
        author: str
            The author of the extractor.
        family : str
            The malware family name.
        reference_samples : list[str]
            List of reference sample hashes.
        last_modified : str
            The last modification date in YYYY-MM-DD format.

    """

    author = "c3rb3ru5"
    family: ClassVar[str] = "Generic Qiling"
    last_modified: ClassVar[str] = "2021-05-14"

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
        if not module.enabled:
            return None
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
