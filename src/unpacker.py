import hashlib
import pathlib
from typing import TYPE_CHECKING, ClassVar, cast

from configextractor.frameworks import MACO
from configextractor.frameworks.base import Framework
from configextractor.main import ConfigExtractor
from karton.core import Karton, RemoteResource, Resource, Task
from pydantic import TypeAdapter

from src.__version__ import __version__
from src.custom_types import (
    MACOUnpackerResult,
    UnpackedSampleEntry,
    UnpackerError,
)

if TYPE_CHECKING:
    from configextractor.frameworks.base import Extractor


class Unpacker(Karton):
    """Unpack malware samples."""

    identity = "karton.unpacker"
    filters: ClassVar = [
        {"type": "sample", "stage": "recognized", "kind": "runnable"},
    ]

    version = __version__
    cx: ConfigExtractor

    def __init__(self, *args, **kwargs) -> None:
        """
        Initialize the Unpacker Karton component.

        This method sets up the unpacker configuration extractors for each unpacker.

        Args:
            *args: Positional arguments forwarded to the parent Karton.init.
            **kwargs: Keyword arguments forwarded to the parent Karton.init.

        Raises:
            Any exception raised by super().init or ConfigExtractor construction
            (e.g. invalid paths, virtualenv creation errors) will propagate.

        """
        super().__init__(*args, **kwargs)

        self.cx = ConfigExtractor(
            [
                str(
                    pathlib.Path(__file__).parent / "unpackers",
                ),
            ],
            logger=self.log,
            create_venv=True,
            framework_classes=[
                MACO,
            ],  # ty:ignore[invalid-argument-type]
        )

        footer = "Loaded extractors:\n"
        for parser_id in self.cx.parsers:
            extractor: Extractor = self.cx.parsers[parser_id]
            extractor_name: str = Framework.get_name(extractor)
            extractor_author: str = extractor.author
            footer += f"\t- {extractor_name} by {extractor_author}\n"
        self.log.info(footer)

    def unpack(self, file_path: str, cx: ConfigExtractor) -> UnpackedSampleEntry | None:
        """
        Process given sample with giving ConfigExtractor instance.

        Args:
            file_path (str): Path to the sample to analyse.
            cx (ConfigExtractor): Extractor instance.

        Raises:
            UnpackerError: Raised if an extractor raised an error.

        Returns:
            dict | None: None if extraction failed, else first configuration found.

        """
        result: dict | None = cx.run_parsers(file_path, timeout=180)
        if not result:
            return None

        unpacked_samples: UnpackedSampleEntry = {}

        # Since we chose MACO framework, the results will be stored in the "MACO" key
        # https://github.com/CybercentreCanada/configextractor-py/blob/main/configextractor/main.py#L295

        maco_results: list[MACOUnpackerResult] = TypeAdapter(
            list[MACOUnpackerResult],
        ).validate_python(result["MACO"])

        # Loop over all results and get the one that worked
        found = False
        exceptions: list[UnpackerError] = []

        for maco_result in maco_results:

            if exc := maco_result.get("exception"):
                exceptions.append(UnpackerError(exc))
                continue

            if (
                (config := maco_result.get("config"))
                and getattr(config, "binaries", None)
                and (binaries := config.binaries)
            ):
                for binary in binaries:
                    data = getattr(binary, "data", None)
                    if not data:
                        exceptions.append(
                            UnpackerError(
                                f"No unpacked data found for unpacker by {maco_result["author"]}",
                            ),
                        )
                        continue

                    # Deduplicate unpacked results
                    sha256: str = hashlib.sha256(data).hexdigest()
                    if sha256 in unpacked_samples:
                        continue

                    name: str = (
                        getattr(binary, "other", {}).get("name", sha256)
                        if getattr(binary, "other", None)
                        else sha256
                    )

                    unpacked_samples[sha256] = {
                        "name": name,
                        "data": data,
                        "author": maco_result["author"].lower(),
                        "family": (
                            config.family[0]
                            if isinstance(config.family, list)
                            else config.family
                        ).lower(),
                    }
                    found = True

        if not found and exceptions:
            raise ExceptionGroup("Multiple unpacker errors occurred", exceptions)

        return unpacked_samples

    def process(self, task: Task) -> None:
        """
        Entry point of this service.

        Will try all unpackers. Having to write YARA rules to discriminate which packer to run is too much of a hassle.
        Better be exhaustive and let the user filter out the noise.

        Args:
            task (Task): Karton Task

        Raises:
            UnpackerError: If an extractor failed, its error will be thrown for karton-core to catch.

        """
        sample_resource = cast("RemoteResource", task.get_resource("sample"))

        exceptions = []

        with sample_resource.download_temporary_file() as f:
            try:
                if results := self.unpack(f.name, self.cx):
                    for res in results.values():
                        self.log.info(
                            f"Successfully unpacked {sample_resource.name} as part of {res["family"]}",
                        )
                        resource = Resource(
                            name=res["name"],
                            content=res["data"],
                        )
                        # Push unpacked sample
                        self.send_task(
                            Task(
                                headers={"type": "sample", "kind": "raw"},
                                payload={
                                    "sample": resource,
                                    "parent": sample_resource,
                                },
                            ),
                        )
                        # Push tags to parent sample
                        self.send_task(
                            Task(
                                headers={"type": "sample", "stage": "analyzed"},
                                payload={
                                    "sample": sample_resource,
                                    "tags": [
                                        f"author:{res["author"]}",
                                        f"unpacker:{res["author"]}.{res["family"]}",
                                    ],
                                },
                            ),
                        )

            except* UnpackerError as excgroup:
                exceptions.extend(excgroup.exceptions)

        if exceptions:
            raise ExceptionGroup("Multiple unpacker errors occurred", exceptions)
