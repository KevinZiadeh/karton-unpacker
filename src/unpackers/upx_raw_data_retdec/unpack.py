from lief.PE import ResourcesManager
import hashlib
import logging
import os
import subprocess
import tempfile

import lief
import yara  # ty:ignore[unresolved-import]
from lief import PE

log = logging.getLogger(__name__)

yara_rule = """
rule upx_packed_binary 
{
    meta:
        author = "_raw_data_"
        tlp = "WHITE"

        version  = "1.0"
        created = "2021-07-01"
        modified = "2021-07-01"

        description = "Detects UPX packed file"
        
    strings:
        
        $upx0 = { 55 50 58 30 00 00 00 }
        $upx1 = { 55 50 58 31 00 00 00 }
        $upx2 = { 55 50 58 21 }

    condition:
        (
            (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550)
                and
            (all of ($upx*))
            
        )
}
"""

rule = yara.compile(source=yara_rule)


def check_upx(sample_path: str) -> bool:
    """
    Executes YARA with the UPX rule on the provided sample

    Args:
        sample_path (str): path to the file

    Returns:
        bool: True if UPX was detected, False otherwise

    """
    with open(sample_path, "rb") as f:
        matches: list = rule.match(data=f.read())

    if matches:
        return True

    return False


def _extract_file_properties(sample_path: str) -> dict | None:
    """
    Inspects a PE file, extracting OriginalFilename and
    InternalName file properties

    Args:
        sample_path (str): path to file

    Returns:
        dict: PE extracted properties
        e.g.
            {
                "OriginalFilename": "cmdcrypt2.exe",
                "InternalName": "cmdcrypt2.exe",
            }

    """
    try:
        binary = PE.parse(sample_path)
    except Exception as err:
        log.error(f"Cannot parse PE file: {err}")
        return
    else:
        if binary is None:
            return None
        if not binary.has_resources:
            return None
        resources_manager = binary.resources_manager
        if not isinstance(resources_manager, ResourcesManager):
            return None
        if not resources_manager.has_version:
            return None
        versions = resources_manager.version
        if not versions:
            return None
        version = versions[0]
        string_file_info = version.string_file_info
        if string_file_info is None:
            return None

        tables = list(string_file_info.children)
        if not tables:
            return None

        entries = tables[0].entries
        fileinfo = {entry.key: entry.value for entry in entries}

        fields_to_check: dict[str, str | None] = {
            "OriginalFilename": None,
            "InternalName": None,
        }

        for field in fields_to_check:
            value = fileinfo.get(field)

            if isinstance(value, bytes):
                fields_to_check[field] = value.decode("utf-8", errors="ignore")
            elif isinstance(value, str):
                fields_to_check[field] = value

        return fields_to_check


def _unpack(sample_path: str) -> str:
    unpacked_sample_path: str = tempfile.NamedTemporaryFile(delete=False).name

    retdec_unpack = subprocess.check_output(
        ["retdec-unpacker", sample_path, "-o", unpacked_sample_path],
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )

    if "successfully unpacked" in retdec_unpack.lower():
        return unpacked_sample_path

    return ""


def main(sample_path: str) -> dict | None:
    unpacked_sample_path: str = _unpack(
        sample_path,
    )

    if not unpacked_sample_path:
        return None

    child_name = None
    if file_properties := _extract_file_properties(
        unpacked_sample_path,
    ):
        for (
            file_property,
            value,
        ) in file_properties.items():
            if value is not None:
                log.debug(
                    f"Using file property '{file_properties}' = {value}",
                )
                child_name = value
                break

    with open(unpacked_sample_path, "rb") as f:
        content = f.read()

        if not child_name:
            child_name = hashlib.sha256(
                content,
            ).hexdigest()

        os.remove(unpacked_sample_path)

        return {
            "bytes": content,
            "name": child_name,
        }
