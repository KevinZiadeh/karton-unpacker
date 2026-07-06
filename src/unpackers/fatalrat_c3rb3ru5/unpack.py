#!/usr/bin/env python
import io
import logging
import re
import struct
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
from unicorn.x86_const import UC_X86_REG_ESP

import yara  # ty:ignore[unresolved-import]

log = logging.getLogger(__name__)

__author__ = "c3rb3ru5"
__version__ = "1.0.0"


class KartonUnpackerModule:

    def __init__(self, data):
        self.data = data
        self.regSS = re.compile(rb"\xc6\x45.*")
        if not self.check_valid():
            raise ValueError(
                "The sample doesn't match the yara rule, it may not be an FatalRat packed sample",
            )

    def check_valid(self):
        yarac = yara.compile(
            filepath=str(Path(__file__).parent / "yara" / "fatalrat_loader_0.yar"),
        )
        self.matches = yarac.match(data=self.data)
        return len(self.matches) > 0

    def get_matches(self, matches, string):
        if len(matches) > 0:
            results = []
            for sm in matches[0].strings:
                if sm.identifier == "$" + string:
                    for inst in sm.instances:
                        results.append(
                            (inst.offset, sm.identifier, inst.matched_data),
                        )
            return results

        return None

    def extract_password(self, matches, data, buffer_size):
        log.debug("extracting zip encryption password")
        zip_pass_matches = self.get_matches(matches, "get_password_0")
        zip_pass_offset = zip_pass_matches[0][0] + len(zip_pass_matches[0][2])
        zip_pass_data = data[zip_pass_offset : zip_pass_offset + buffer_size]
        password = []
        for i in self.md.disasm(
            zip_pass_data,
            offset=0x400000,
        ):  # ty:ignore[missing-argument]
            match = re.findall(self.regSS, i.bytes)
            if len(match) > 0:
                password.append(match[0][3])
        password = bytes(password).decode("ascii")
        password = password.strip("\x00")
        log.debug(f"extracted packed binary password {password}")
        return password

    def extract_packed_code(self, data, matches):
        log.debug("extracting packed code")
        zip_matches = self.get_matches(matches, "zip_magic_0")
        zip_match = zip_matches[len(zip_matches) - 1]
        zip_data = data[zip_match[0] :]
        password = self.extract_password(matches, data, 64)
        packed_data = None
        z = zipfile.ZipFile(io.BytesIO(zip_data))
        z.setpassword(password.encode())
        for zf in z.namelist():
            if not zf.endswith("/"):
                packed_data = z.read(zf)
                break
        z.close()
        return packed_data

    def setup_memory(self):
        log.debug("emulating memory")
        self.BASE_ADDRESS = 0x400000
        self.STACK_ADDRESS = 0x410000
        self.DATA_ADDRESS = 0x420000
        self.mu.mem_map(self.BASE_ADDRESS, 32 * 1024 * 1024)  # Map 32MB of Memory
        self.mu.mem_write(self.BASE_ADDRESS, self.CODE)  # Write Decryption Routine Code
        self.mu.mem_write(self.DATA_ADDRESS, self.PACKED_CODE)  # Write Encrypted Data
        self.mu.reg_write(UC_X86_REG_ESP, self.STACK_ADDRESS)  # Write Stack Address

    def setup_stack(self):
        log.debug("emulating stack")
        self.mu.mem_write(
            self.STACK_ADDRESS + 4,
            struct.pack("<I", self.DATA_ADDRESS),
        )  # Set Address of Packed Code
        self.mu.mem_write(
            self.STACK_ADDRESS + 8,
            struct.pack("<I", len(self.PACKED_CODE)),
        )  # Set Size of Packed Code
        self.mu.mem_write(
            self.STACK_ADDRESS + 0xC,
            struct.pack("<I", 0x400),
        )  # Set the Key

    def hook_code(self, uc, address, size, user_data):
        for i in self.md.disasm(
            uc.mem_read(address, size),
            address,
        ):  # ty:ignore[missing-argument]
            if i.mnemonic == "ret":
                uc.emu_stop()

    def setup_hooks(self):
        log.debug("setting up emulator hooks")
        self.mu.hook_add(UC_HOOK_CODE, self.hook_code)

    def setup_emulator(self):
        log.debug("setting up emulator")
        self.mu = Uc(UC_ARCH_X86, UC_MODE_32)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.CODE = self.get_matches(self.matches, "decrypt_routine_0")[0][2]
        self.PACKED_CODE = self.extract_packed_code(self.data, self.matches)
        self.setup_memory()
        self.setup_stack()
        self.setup_hooks()

    def extract_encrypted_config(self):
        log.debug("extracting encrytped config")
        config_addr_data = self.get_matches(self.matches, "config_0")[0][2]
        config_va = struct.unpack("<I", config_addr_data[14:18])[0]
        pe = pefile.PE(data=self.data)
        config_rva = config_va - pe.OPTIONAL_HEADER.ImageBase
        config_data = self.data[config_rva : config_rva + 681]
        log.debug("extracted encrypted config")
        return config_data

    def setup_config_decryptor(self, config_data, code, key):
        log.debug("emulating memory")
        self.BASE_ADDRESS = 0x400000
        self.STACK_ADDRESS = 0x410000
        self.DATA_ADDRESS = 0x420000
        self.mu.mem_write(self.BASE_ADDRESS, code)  # Write Decryption Routine Code
        self.mu.mem_write(self.DATA_ADDRESS, config_data)  # Write Encrypted Data
        self.mu.reg_write(UC_X86_REG_ESP, self.STACK_ADDRESS)  # Write Stack Address
        log.debug("emulating stack")
        self.mu.mem_write(
            self.STACK_ADDRESS + 4,
            struct.pack("<I", self.DATA_ADDRESS),
        )  # Set Address of Packed Code
        self.mu.mem_write(
            self.STACK_ADDRESS + 8,
            struct.pack("<I", len(config_data)),
        )  # Set Size of Packed Code
        self.mu.mem_write(
            self.STACK_ADDRESS + 0xC,
            struct.pack("<I", key),
        )  # Set the Key
        log.debug("emulating hooks")
        self.mu.hook_add(UC_HOOK_CODE, self.hook_code)

    def main(self) -> bytearray | None:
        config_encrypted = self.extract_encrypted_config()
        config_encrypted = re.sub(rb"\x00+", b"\x00", config_encrypted)
        config_encrypted = config_encrypted.split(b"\x00")
        self.setup_emulator()
        log.debug("emulation started")
        self.mu.emu_start(self.BASE_ADDRESS, self.BASE_ADDRESS + len(self.CODE))
        log.debug("emulation completed")
        unpacked = self.mu.mem_read(self.DATA_ADDRESS, len(self.PACKED_CODE))
        if unpacked is not None:
            log.debug("succesfully unpacked binary")
            return unpacked
        return None
