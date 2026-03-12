#!/usr/bin/env python

import os
import sys
import yara  # ty:ignore[unresolved-import]
import json
import time
import signal
import argparse
import tempfile
import subprocess
from contextlib import contextmanager

__author__ = "c3rb3ru5"
__version__ = "3.96"


def raise_timeout(signum, frame):
    raise TimeoutError


@contextmanager
def timeout(time):
    signal.signal(signal.SIGALRM, raise_timeout)
    signal.alarm(time)
    try:
        yield
    except TimeoutError:
        pass
    finally:
        signal.signal(signal.SIGALRM, signal.SIG_IGN)


# YARA Signature to Detect UPX Packed Executables
yara_rule = """
rule upx{
    strings:
        $mz      = "MZ"
        $elf0    = {7f}
        $elf1    = "ELF"
        $upx1    = {55505830000000}
        $upx2    = {55505831000000}
        $upx_sig = "UPX!"
    condition:
        ((($elf0 at 0) and ($elf1 at 1)) or ($mz at 0)) and
        (($upx1 in (0..1024)) or
        ($upx2 in (0..1024)) or
        ($upx_sig in (0..1024)))
}
"""


class KartonUnpackerModule:
    """
    Unpacks UPX Executables for the Karton Unpacker Service
    """

    def __init__(self, data, config) -> None:
        self.data = data
        self.enabled = self.yara_check()
        self.config = config

    def yara_check(self) -> bool:
        self.yarac = yara.compile(source=yara_rule)
        self.matches = self.yarac.match(data=self.data)
        return len(self.matches) > 0

    def main(self) -> bytes | None:
        upx = os.path.join(os.path.dirname(os.path.realpath(__file__)), "upx")
        sample_unpacked = tempfile.NamedTemporaryFile(delete=False).name
        os.remove(sample_unpacked)
        sample_packed = tempfile.NamedTemporaryFile(delete=False).name
        f = open(sample_packed, "wb")
        f.write(self.data)
        f.close()
        command = [upx, "-d", sample_packed, "-o", sample_unpacked]
        command = subprocess.list2cmdline(command)
        out = ""
        with timeout(self.config["timeout"]):
            try:
                out = subprocess.getoutput(command)
            except Exception as error:
                pass
        if os.path.exists(sample_packed):
            os.remove(sample_packed)
        content = None
        if "Unpacked 1 file".lower() in out.lower():
            f = open(sample_unpacked, "rb")
            content = f.read()
            f.close()
        if os.path.exists(sample_unpacked):
            os.remove(sample_unpacked)
        return content
