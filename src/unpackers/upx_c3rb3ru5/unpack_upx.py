from typing import BinaryIO, ClassVar

from maco.extractor import Extractor
from maco.model import ExtractorModel

from .unpack import KartonUnpackerModule


class UpxExtractor(Extractor):
    """
    Extractor for UPX malware family.

    Attributes
    ----------
        author: str
            The author of the extractor.
        family : str
            The malware family name.
        last_modified : str
            The last modification date in YYYY-MM-DD format.

    """

    author = "c3rb3ru5"
    family: ClassVar[str] = "Upx"
    last_modified: ClassVar[str] = "2021-07-01"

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
        if not module.enabled:
            return None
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
