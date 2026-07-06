import ast
import hashlib
import pathlib
from typing import ClassVar, cast

from configextractor.frameworks import MACO
from configextractor.frameworks.base import Extractor, Framework
from configextractor.main import ConfigExtractor
from karton.core import Karton, RemoteResource, Resource, Task
from pydantic import TypeAdapter

from .__version__ import __version__
from .karton_unpacker_types.karton_unpacker_types import (
    MACOUnpackerResult,
    UnpackedSampleEntry,
    UnpackerError,
    UnpackerType,
)


class Unpacker(Karton):
    """
    Unpack malware samples.

    **SOME UNPACKERS MIGHT EXECUTE THE PROVIDED SAMPLE. NO HARDENING HAS BEEN IMPLEMENTED. USE CAUTION AND ENSURE PROPER SANDBOXING.**

    **Note:** This service uses [ConfigExtractor](https://github.com/CybercentreCanada/configextractor-py) to orchestrate and run unpackers even though that framework is primarily designed for configuration extraction. Each unpacker is a standalone [MACO](https://github.com/CybercentreCanada/Maco) Extractor project and lives under `src/unpackers`.

    The unpacker service supports the following configuration options:

    ```ini
    [unpacker]
    risk_appetite = 10
    keep_unpacking = true
    parsers_timeout = 180
    ```

    - `risk_appetite`: used to select which [type](src/karton_unpacker_types/karton_unpacker_types.py#L45) of *Unpackers** we support
    - `keep_unpacking`: whether to keep trying other unpackers if one successfully unpacks the sample
    - `parsers_timeout`: timeout for each unpacker in seconds
    """

    identity = "karton.unpacker"
    filters: ClassVar = [
        {"type": "sample", "stage": "recognized", "kind": "runnable"},
    ]

    version = __version__
    cx: ConfigExtractor

    @staticmethod
    def _get_unpacker_class_fields(  # noqa: C901, PLR0912
        extractor: Extractor,
    ) -> dict | None:
        """Parse the module at extractor.module_path with AST to extract UnpackerExtractor subclass fields."""
        try:
            source = pathlib.Path(extractor.module_path).read_text()
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            return None

        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if not any((isinstance(b, ast.Name) and b.id == "UnpackerExtractor") for b in node.bases):
                continue
            fields = {}
            for item in node.body:
                field_name = None
                value = None
                if not isinstance(item, ast.AnnAssign) and not isinstance(
                    item,
                    ast.Assign,
                ):
                    continue
                if item.value is None:
                    continue
                if isinstance(item, ast.AnnAssign):
                    if isinstance(item.target, ast.Name):
                        field_name = item.target.id
                elif isinstance(item, ast.Assign):
                    for target in item.targets:
                        if isinstance(target, ast.Name):
                            field_name = target.id
                            break
                value = item.value
                if isinstance(value, ast.Constant):
                    value = value.value
                elif isinstance(value, ast.Attribute):
                    value = value.attr
                elif isinstance(value, ast.Name):
                    value = value.id
                if field_name is None or value is None:
                    continue
                fields[field_name] = value
            return fields
        return None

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
        self.RISK_APPETITE = self.config.getint("unpacker", "risk_appetite", fallback=1)
        self.KEEP_UNPACKING = self.config.getboolean(
            "unpacker",
            "keep_unpacking",
            fallback=True,
        )
        self.PARSERS_TIMEOUT = self.config.getint(
            "unpacker",
            "parsers_timeout",
            fallback=180,
        )

        # Scan directory for unpackers using the MACO YARA rule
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

        # Disable unpackers based on `enabled` field and risk appetite
        parsers_to_remove = []
        for parser_id in self.cx.parsers:
            extractor: Extractor = self.cx.parsers[parser_id]
            fields = Unpacker._get_unpacker_class_fields(extractor)
            # Check if the extractor is a UnpackerExtractor with the required attributes
            if fields:
                enabled = fields.get("enabled", True)
                unpacking_type_name = fields.get("unpacking_type")  # e.g. "DYNAMIC"
                unpacking_type = UnpackerType[unpacking_type_name] if unpacking_type_name else None
                if not enabled:
                    self.log.warning(
                        f"Disabling extractor '{extractor.id}' by {extractor.author}: "
                        "explicitly disabled (enabled=False).",
                    )
                    parsers_to_remove.append(parser_id)
                    continue

                if unpacking_type and unpacking_type.value > self.RISK_APPETITE:
                    self.log.warning(
                        f"Disabling extractor '{extractor.id}' by {extractor.author}: "
                        f"risk appetite ({self.RISK_APPETITE}) is below the required level "
                        f"for {unpacking_type.name} unpacking "
                        f"(requires {unpacking_type.value}).",
                    )
                    parsers_to_remove.append(parser_id)
                    continue

        for parser_id in parsers_to_remove:
            del self.cx.parsers[parser_id]

        self.log.info(self)

    def __repr__(self) -> str:
        """Return a string representation of the Unpacker object."""
        config = f"""\n
Unpacker configuration:
- Risk appetite: {self.RISK_APPETITE}
- Keep unpacking: {self.KEEP_UNPACKING}
- Parsers timeout: {self.PARSERS_TIMEOUT}
        """

        config += "\nLoaded unpackers:\n"
        grouped: dict[UnpackerType, list[tuple[str, str]]] = {
            t: [] for t in sorted(UnpackerType, key=lambda t: t.value, reverse=True)
        }
        ungrouped: list[tuple[str, str]] = []
        for parser_id in self.cx.parsers:
            extractor: Extractor = self.cx.parsers[parser_id]
            extractor_name: str = Framework.get_name(extractor)
            extractor_author: str = extractor.author

            fields = Unpacker._get_unpacker_class_fields(extractor)
            # Check if the extractor is a UnpackerExtractor with the required attributes
            if fields is not None:
                unpacking_type_name = fields.get("unpacking_type")
                unpacking_type = UnpackerType[unpacking_type_name] if unpacking_type_name else None
                if unpacking_type:
                    grouped[unpacking_type].append(
                        (extractor_name, extractor_author),
                    )
                else:
                    ungrouped.append((extractor_name, extractor_author))
            else:
                ungrouped.append((extractor_name, extractor_author))

        for unpacker_type, extractors in grouped.items():
            if not extractors:
                continue
            config += f"\t[{unpacker_type.name}]\n"
            for name, author in sorted(extractors):
                config += f"\t  - {name} by {author}\n"

        if ungrouped:
            config += "\t[OTHER]\n"
            for name, author in sorted(ungrouped):
                config += f"\t  - {name} by {author}\n"

        return config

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
        result: dict | None = cx.run_parsers(file_path, timeout=self.PARSERS_TIMEOUT)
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
                                f"No unpacked data found for unpacker by {maco_result['author']}",
                            ),
                        )
                        continue

                    # Deduplicate unpacked results
                    sha256: str = hashlib.sha256(data).hexdigest()
                    if sha256 in unpacked_samples:
                        continue

                    name: str = (
                        getattr(binary, "other", {}).get("name", sha256) if getattr(binary, "other", None) else sha256
                    )

                    unpacked_samples[sha256] = {
                        "name": name,
                        "data": data,
                        "author": maco_result["author"].lower(),
                        "family": (config.family[0] if isinstance(config.family, list) else config.family).lower(),
                    }
                    found = True
                    if not self.KEEP_UNPACKING:
                        self.log.info(
                            f"Stopping unpacking at first result for {sha256}",
                        )
                        break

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
                            f"Successfully unpacked {sample_resource.name} as part of {res['family']}",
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
                                        f"author:{res['author']}",
                                        f"unpacker:{res['author']}.{res['family']}",
                                    ],
                                },
                            ),
                        )

            except* UnpackerError as excgroup:
                exceptions.extend(excgroup.exceptions)

        if exceptions:
            raise ExceptionGroup("Multiple unpacker errors occurred", exceptions)
