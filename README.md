

For an Extractor to be detected, the file .py that it is contained it must
validate this YARA rule:

https://github.com/CybercentreCanada/configextractor-py/blob/314fa651f9a7c81172d895f12b5c22aa448afaef/configextractor/frameworks/maco.py#L10

rule MACO {
    meta:
        desc = "Used to match on Python files that contain MACO extractors"
    strings:
        $from = "from maco"
        $import = "import maco"
        $extractor = "Extractor"
        $class = /class \w+\(([a-zA-Z.]+)?Extractor\)\:/
    condition:
        ($from or $import) and $extractor and $class
}
"""


MACO framework ends up doing

extractor.run(open(sample_path, "rb"), matches=matches)


return 
result = ExtractorModel(family=self.family)
        result.binaries = [
            ExtractorModel.Binary(
                data=unpacked,
                other={
                    "name": unpacked_hash,
                },
            ),
        ]

        # Return the unpacked file content
        return result



https://github.com/c3rb3ru5d3d53c/karton-unpacker-modules/tree/master

fatalrat
iceloader
qiling_win
upx

https://github.com/raw-data/karton-retdec-unpacker
retdec

# Author is required
# https://github.com/CybercentreCanada/Maco/blob/2586395ee1f9c0a278bde5aa785da57f36b926e1/maco/utils.py#L136
    



Extra Steps tp perform before we can use Qiling

https://docs.qiling.io/en/latest/install/#important-note-on-windows-dlls-and-registry

on a 64-bit windows machine and execute the following:

git clone https://github.com/qilingframework/qiling
cd qiling
examples\scripts\dllscollector.bat
copy
qiling/examples/rootfs/x8664_windows/Windows to extra_qiling/x8664_windows and qiling/examples/rootfs/x86_windows/Windows/ to extra_qiling/x86_windows
