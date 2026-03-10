#!/usr/bin/env python
import json
import logging
import os
import signal
import tempfile
from contextlib import contextmanager

import capstone
import pefile
import yara  # ty:ignore[unresolved-import]
from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS
from qiling.os.const import DWORD, HANDLE, POINTER, SIZE_T
from qiling.os.windows.api import LPCVOID, LPVOID, PDWORD, PVOID
from qiling.os.windows.fncc import CDECL, STDCALL, winsdkapi

log = logging.getLogger(__name__)

__author__ = "c3rb3ru5"
__version__ = "1.0.0"

memory = []
memory_dumps = []
kernel32 = "kernel32_dll"
ntdll = "ntdll_dll"
user32 = "user32_dll"
md32 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md64 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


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


def dump_executable_memory(ql) -> bool:
    """
    Dumps Executable Memory
    """
    for block in memory:
        if block["flProtect"] in [
            PAGE_EXECUTE,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ]:
            memory_dumps.append(ql.mem.read(block["address"], block["size"]))
    return True


# Preprocessor Definitions

PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_TARGETS_INVALID = 0x40000000
PAGE_TARGETS_NO_UPDATE = 0x40000000


def hook_apis(ql):
    """
    Create Windows API Hooks
    """
    ql.os.set_api("VirtualAlloc", hook_VirtualAlloc)
    ql.os.set_api("VirtualAllocEx", hook_VirtualAllocEx)
    ql.os.set_api("VirtualProtect", hook_VirtualProtect)
    ql.os.set_api("VirtualFree", hook_VirtualFree)
    ql.os.set_api("memcpy", hook_memcpy)
    ql.os.set_api("WriteProcessMemory", hook_WriteProcessMemory)
    ql.os.set_api("EnumWindows", hook_EnumWindows)
    ql.os.set_api("CopyMemory", hook_CopyMemory)
    # Anti-Anti Debug
    ql.os.set_api("Sleep", hook_Sleep)
    ql.os.set_api("IsDebuggerPresent", hook_IsDebuggerPresent)
    # Supporting Functions
    ql.os.set_api("RtlUnwindEx", hook_RtlUnwindEx)
    ql.os.set_api("RtlVirtualUnwind", hook_RtlVirtualUnwind)
    ql.os.set_api("RtlLookupFunctionEntry", hook_RtlLookupFunctionEntry)


# Anti-Anti Debug Function Hooks
@winsdkapi(cc=STDCALL)
def hook_Sleep(ql, address, params):
    ql.log.info("kernel32.Sleep detected, continuing...")
    return 0


@winsdkapi(cc=STDCALL)
def hook_IsDebuggerPresent(ql, address, params):
    ql.log.info("process called kernel32.IsDebuggerPresent, returning 0")
    return 0


# Supporting Functions


@winsdkapi(cc=STDCALL)
def hook_RtlUnwindEx(ql, address, params):
    return 0


@winsdkapi(cc=STDCALL)
def hook_RtlVirtualUnwind(ql, address, params):
    return 0


@winsdkapi(cc=STDCALL)
def hook_RtlLookupFunctionEntry(ql, address, params):
    return 0


# Suspicious Memory Functions


# LPVOID VirtualAlloc(
#   [in, optional] LPVOID lpAddress,
#   [in]           SIZE_T dwSize,
#   [in]           DWORD  flAllocationType,
#   [in]           DWORD  flProtect
# );
@winsdkapi(
    cc=STDCALL,
    params={
        "lpAddress": LPVOID,
        "dwSize": SIZE_T,
        "flAllocationType": DWORD,
        "flProtect": DWORD,
    },
)
def hook_VirtualAlloc(ql, address, params):
    addr = ql.os.heap.alloc(params["dwSize"])
    memory.append(
        {"address": addr, "size": params["dwSize"], "flProtect": params["flProtect"]},
    )
    ql.log.debug(
        json.dumps(
            {"library": "kernel32", "function": "VirtualAlloc", "params": params},
        ),
    )
    return addr


# LPVOID VirtualAllocEx(
#  HANDLE hProcess,
#  LPVOID lpAddress,
#  SIZE_T dwSize,
#  DWORD  flAllocationType,
#  DWORD  flProtect
# );
@winsdkapi(
    cc=STDCALL,
    params={
        "hProcess": HANDLE,
        "lpAddress": LPVOID,
        "dwSize": SIZE_T,
        "flAllocationType": DWORD,
        "flProtect": DWORD,
    },
)
def hook_VirtualAllocEx(ql, address, params):
    addr = ql.os.heap.alloc(params["dwSize"])
    memory.append(
        {"address": addr, "size": params["dwSize"], "flProtect": params["flProtect"]},
    )
    ql.log.debug(
        json.dumps(
            {"library": "kernel32", "function": "VirtualAllocEx", "params": params},
        ),
    )
    return addr


# BOOL WriteProcessMemory(
#  HANDLE  hProcess,
#  LPVOID  lpBaseAddress,
#  LPCVOID lpBuffer,
#  SIZE_T  nSize,
#  SIZE_T  *lpNumberOfBytesWritten
# );
@winsdkapi(
    cc=STDCALL,
    params={
        "hProcess": HANDLE,
        "lpBaseAddress": LPVOID,
        "lpBuffer": LPCVOID,
        "nSize": SIZE_T,
        "lpNumberOfBytesWritten": POINTER,
    },
)
def hook_WriteProcessMemory(ql, address, params):
    try:
        ql.log.debug(
            json.dumps(
                {
                    "library": "kernel32",
                    "function": "WriteProcessMemory",
                    "params": params,
                },
            ),
        )
        data = bytes(ql.mem.read(params["lpBuffer"], params["nSize"]))
        ql.mem.write(params["lpBaseAddress"], data)
        params["lpNumberOfBytesWritten"] = params["nSize"]
        return 1
    except Exception as error:
        ql.log.exception(error)
        return 0


# BOOL VirtualProtect(
#  LPVOID lpAddress,
#  SIZE_T dwSize,
#  DWORD  flNewProtect,
#  PDWORD lpflOldProtect
# );
@winsdkapi(
    cc=STDCALL,
    params={
        "lpAddress": LPVOID,
        "dwSize": SIZE_T,
        "flNewProtect": DWORD,
        "lpflOldProtect": PDWORD,
    },
)
def hook_VirtualProtect(ql, address, params):
    memory.append(
        {
            "address": params["lpAddress"],
            "size": params["dwSize"],
            "flNewProtect": params["flNewProtect"],
        },
    )
    ql.log.debug(
        json.dumps(
            {"library": "kernel32", "function": "VirtualProtect", "params": params},
        ),
    )
    return 1


# Memory Extraction Trigger Functions


def hook_asm_x86(ql, address, size):
    """
    Hooks Suspicious x86 Assembly Instructions to Trigger Memory Extraction
    """
    buf = ql.mem.read(address, size)
    for i in md32.disasm(buf, address):  # ty:ignore[missing-argument]
        # Dump Memory on Suspicious Direct Call to EAX
        if i.mnemonic == "call" and i.op_str == "eax":
            dump_executable_memory(ql)
            ql.log.debug(f"MEMORY_DUMP_COUNT: {len(memory_dumps)}")


def hook_asm_x64(ql, address, size):
    """
    Hooks Suspicious x64 Assembly Instructions to Trigger Memory Extraction
    """
    buf = ql.mem.read(address, size)
    for i in md64.disasm(buf, address):  # ty:ignore[missing-argument]
        # Dump Memory on Suspicious Direct Call to RAX
        if i.mnemonic == "call" and i.op_str == "rax":
            dump_executable_memory(ql)
            ql.log.debug(f"MEMORY_DUMP_COUNT: {len(memory_dumps)}")


@winsdkapi(
    cc=CDECL,
    params={"dest": POINTER, "src": POINTER, "count": SIZE_T},
)
def hook_memcpy(ql, address, params):
    try:
        data = bytes(ql.mem.read(params["src"], params["count"]))
        ql.mem.write(params["dest"], data)
    except Exception:
        ql.log.exception("")
    dump_executable_memory(ql)
    return params["dest"]


# void CopyMemory(
#  PVOID  Destination,
#  VOID  *Source,
#  SIZE_T Length
# );
@winsdkapi(
    cc=STDCALL,
    params={" Destination": PVOID, "Source": POINTER, "Length": SIZE_T},
)
def hook_CopyMemory(ql, address, params):
    try:
        data = bytes(ql.mem.read(params["Source"], params["Length"]))
        ql.mem.write(params["Destination"], data)
    except Exception:
        ql.log.exception("")
    dump_executable_memory(ql)
    return params["Destination"]


# BOOL VirtualFree(
#   [in] LPVOID lpAddress,
#   [in] SIZE_T dwSize,
#   [in] DWORD  dwFreeType
# );
@winsdkapi(cc=STDCALL)
def hook_VirtualFree(ql, address, params):
    dump_executable_memory(ql)
    ql.os.heap.free(params["lpAddress"])
    return 1


# HANDLE CreateRemoteThread(
#   [in]  HANDLE                 hProcess,
#   [in]  LPSECURITY_ATTRIBUTES  lpThreadAttributes,
#   [in]  SIZE_T                 dwStackSize,
#   [in]  LPTHREAD_START_ROUTINE lpStartAddress,
#   [in]  LPVOID                 lpParameter,
#   [in]  DWORD                  dwCreationFlags,
#   [out] LPDWORD                lpThreadId
# );
@winsdkapi(cc=STDCALL)
def hook_CreateRemoteThread(ql, address, params):
    dump_executable_memory(ql)
    return 1


# BOOL EnumWindows(
#   [in] WNDENUMPROC lpEnumFunc,
#   [in] LPARAM      lParam
# );
@winsdkapi(cc=STDCALL)
def hook_EnumWindows(ql, address, params):
    dump_executable_memory(ql)
    return 1


yara_rule_upx = """
rule upx{
    strings:
        $mz      = "MZ"
        $upx1    = {55505830000000}
        $upx2    = {55505831000000}
        $upx_sig = "UPX!"
    condition:
        $mz at 0 and
        $upx1 in (0..1024) and
        $upx2 in (0..1024) and
        $upx_sig in (0..1024)
}
"""

yara_rule_is_pe = """
rule pe{
    condition:
    uint16(0) == 0x5a4d and
    uint32(uint32(0x3c)) == 0x00004550
}
"""


class KartonUnpackerModule:
    """
    Unpacks Executables that Create Executable Memory using the Qiling Framework
    """

    def __init__(self, data, config) -> None:
        self.data = data
        self.config = config
        self.enabled = self.yara_check()
        if self.config["rootfs"] is None:
            log.warning("rootfs is disabled, qiling_win unpacker disabled")
            self.enabled = False
        if self.config["debug"] is True:
            logging.basicConfig(level=logging.DEBUG)
            self.verbose = 4
        else:
            logging.basicConfig(level=logging.INFO)
            self.verbose = 0

    def yara_check(self) -> bool:
        yarac = yara.compile(source=yara_rule_upx)
        matches = yarac.match(data=self.data)
        if matches:
            return False
        yarac = yara.compile(source=yara_rule_is_pe)
        matches = yarac.match(data=self.data)
        return len(matches) > 0

    def write_sample_tempfile(self, rootfs):
        internal_temp_dir = os.path.join(rootfs, "temp")
        if not os.path.exists(internal_temp_dir):
            os.makedirs(internal_temp_dir)
        sample_packed = tempfile.NamedTemporaryFile(dir=internal_temp_dir, delete=False)
        with open(sample_packed.name, "wb") as f:
            f.write(self.data)
        return sample_packed.name

    def delete_sample_tempfile(self, file_path):
        if os.path.isfile(file_path):
            os.remove(file_path)

    def memory_dump_cleanup(self):
        """
        Converts Bytearrays to Bytes and Dedups Array
        """
        global memory_dumps
        for i in range(len(memory_dumps)):
            memory_dumps[i] = bytes(memory_dumps[i])
        memory_dumps = list(set(memory_dumps))

    def main(self) -> list:
        pe = pefile.PE(data=self.data)
        if hex(pe.FILE_HEADER.Machine) == "0x14c":
            rootfs = self.config["rootfs"] + "x86_windows"
            sample_packed = self.write_sample_tempfile(rootfs)
            # 32-bit Binay
            with timeout(self.config["timeout"]):
                try:
                    ql = Qiling(
                        argv=[sample_packed],
                        rootfs=rootfs,
                        ostype=QL_OS.WINDOWS,
                        archtype=QL_ARCH.X86,
                        multithread=False,
                        console=False,
                        log_override=log,
                    )
                    hook_apis(ql)
                    ql.hook_code(hook_asm_x86)  # ty:ignore[invalid-argument-type]
                    ql.run(timeout=self.config["emulator_timeout"])
                except Exception as error:
                    log.error(error)
        if hex(pe.FILE_HEADER.Machine) == "0x8664":
            rootfs = self.config["rootfs"] + "x8664_windows"
            sample_packed = self.write_sample_tempfile(rootfs)
            # 64-bit Binary
            with timeout(self.config["timeout"]):
                try:
                    ql = Qiling(
                        argv=[sample_packed],
                        rootfs=rootfs,
                        ostype=QL_OS.WINDOWS,
                        archtype=QL_ARCH.X8664,
                        multithread=False,
                        console=False,
                        log_override=log,
                    )
                    hook_apis(ql)
                    ql.hook_code(hook_asm_x64)  # ty:ignore[invalid-argument-type]
                    ql.run(timeout=self.config["emulator_timeout"])
                except Exception as error:
                    log.error(error)
        self.delete_sample_tempfile(sample_packed)
        self.memory_dump_cleanup()
        if len(memory_dumps) <= 0:
            return []
        return memory_dumps
