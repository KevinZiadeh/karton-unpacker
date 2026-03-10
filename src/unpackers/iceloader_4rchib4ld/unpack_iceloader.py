from typing import BinaryIO, ClassVar

from maco.extractor import Extractor
from maco.model import ExtractorModel

from .unpack import KartonUnpackerModule


class IceLoaderExtractor(Extractor):
    """
    Extractor for IceLoader malware family.

    This extractor unpacks IceLoader samples and extracts the unpacked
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

    author = "4rchib4ld"
    family: ClassVar[str] = "IceLoader"
    last_modified: ClassVar[str] = "2021-05-14"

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
