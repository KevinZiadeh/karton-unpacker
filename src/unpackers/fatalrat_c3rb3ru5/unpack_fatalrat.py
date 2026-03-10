from typing import BinaryIO, ClassVar

from maco.extractor import Extractor
from maco.model import ExtractorModel

from .unpack import KartonUnpackerModule


class FatalRatExtractor(Extractor):
    """
    Extractor for FatalRAT malware family.

    This extractor unpacks FatalRAT samples and extracts the unpacked
    payload from the generated JSON file.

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

    # Author is required
    # https://github.com/CybercentreCanada/Maco/blob/2586395ee1f9c0a278bde5aa785da57f36b926e1/maco/utils.py#L136
    author = "c3rb3ru5"
    family: ClassVar[str] = "FatalRat"
    last_modified: ClassVar[str] = "2021-05-13"

    def run(
        self,
        stream: BinaryIO,
        matches: list | None = None,  # noqa: ARG002
    ) -> ExtractorModel | None:
        """Unpack FatalRat sample and extract the unpacked payload."""
        module = KartonUnpackerModule(
            stream.read(),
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
