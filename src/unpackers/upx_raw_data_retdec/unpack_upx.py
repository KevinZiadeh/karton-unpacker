from typing import BinaryIO, ClassVar

from maco.extractor import Extractor
from maco.model import ExtractorModel

from .unpack import check_upx, main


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

    author = "_raw_data_"
    family: ClassVar[str] = "Upx"
    last_modified: ClassVar[str] = "2021-07-01"

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack UPX sample and extract the unpacked payload."""
        if not check_upx(stream.name):
            return None

        unpacked = main(stream.name)
        if not unpacked:
            return None

        result = ExtractorModel(family=self.family)
        result.binaries = [
            ExtractorModel.Binary(
                data=unpacked["bytes"],
                other={
                    "name": unpacked["name"],
                },
            ),
        ]

        # Return the unpacked file content
        return result
