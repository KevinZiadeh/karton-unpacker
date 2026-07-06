# Karton Unpacker
> [Karton](https://github.com/CERT-Polska/karton) service to unpack malware samples using [ConfigExtractor](https://github.com/CybercentreCanada/configextractor-py)

**SOME UNPACKERS MIGHT EXECUTE THE PROVIDED SAMPLE. NO HARDENING HAS BEEN IMPLEMENTED. USE CAUTION AND ENSURE PROPER SANDBOXING.**

**Note:** This service uses [ConfigExtractor](https://github.com/CybercentreCanada/configextractor-py) to orchestrate and run unpackers even though that framework is primarily designed for configuration extraction. Each unpacker is a standalone [MACO](https://github.com/CybercentreCanada/Maco) Extractor project and lives under `src/unpackers`.

## Prerequisites

This service is meant to run as part of a [Karton](https://github.com/CERT-Polska/karton) pipeline and is provided as a [Docker](https://www.docker.com/) container.

Recommended docker compose setup:

```yml
karton-unpacker:
  build:
    context: karton/unpacker
  tty: true
  develop:
    watch:
      - action: sync+restart
        path: karton/unpacker
        target: /app
        ignore:
          - karton/unpacker/.venv/
      - action: rebuild
        path: karton/unpacker/uv.lock
      - action: rebuild
        path: karton/unpacker/Dockerfile
  depends_on:
    - karton-system
    - mwdb-web
  volumes:
    - ./karton.docker.ini:/etc/karton/karton.ini
```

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

### Qiling Setup

[Qiling](https://github.com/qilingframework/qiling) requires Windows DLLs and registry hives. On a 64-bit Windows machine:

1) Clone Qiling and run the DLL collector
    ```sh
    $ git clone https://github.com/qilingframework/qiling
    $ cd qiling
    $ examples\scripts\dllscollector.bat
    ```

2) Copy collected Windows directories into this project
- Copy `qiling/examples/rootfs/x8664_windows/Windows` to `extra_qiling/x8664_windows`
- Copy `qiling/examples/rootfs/x86_windows/Windows` to `extra_qiling/x86_windows`

More details: https://docs.qiling.io/en/latest/install/#important-note-on-windows-dlls-and-registry


## Behavior

For a given sample, **try all available unpackers**, deduplicate outputs, and:
- emit each unpacked binary as a new raw sample
- tag the parent sample with the unpacker author and family

**Consumes:**
```json
{"type": "sample", "stage": "recognized", "kind": "runnable"}
```

**Produces:**
```json
{
    "headers": {"type": "sample", "kind": "raw"},
    "payload": {
        "sample": new_sample,
        "parent": original_sample
    }
}
{
    "headers": {"type": "sample", "stage": "analyzed"},
    "payload": {
        "sample": original_sample,
        "tags": [
            "author:<author>",
            "unpacker:<author>.<family>"
        ]
    }
}
```

**Notes:**
- Each unpacker runs with a **180s timeout**.
- Results are **deduplicated by SHA-256** of the unpacked data.

## Included unpackers

Examples bundled or referenced:
- [fatalrat](https://github.com/c3rb3ru5d3d53c/karton-unpacker-modules/tree/master) (c3rb3ru5)
- [iceloader](https://github.com/c3rb3ru5d3d53c/karton-unpacker-modules/tree/master) (4rchib4ld)
- [generic_unipacker](https://github.com/unipacker/unipacker/tree/master/unipacker) for Windows (unipacker)
- [generic_qiling](https://github.com/c3rb3ru5d3d53c/karton-unpacker-modules/tree/master) for Windows (c3rb3ru5)
- [upx](https://github.com/c3rb3ru5d3d53c/karton-unpacker-modules/tree/master) (c3rb3ru5)
- [upx unpacker via retdec](https://github.com/raw-data/karton-retdec-unpacker) (via https://github.com/raw-data/karton-retdec-unpacker)

## Developing new unpackers

Each unpacker is its own **MACO** extractor project placed in `src/unpackers/<name>`. 

**ConfigExtractor** [uses](https://github.com/CybercentreCanada/configextractor-py/blob/314fa651f9a7c81172d895f12b5c22aa448afaef/configextractor/frameworks/maco.py#L10) a **MACO YARA rule** to find extractors defined in the codebase. Therefore, each unpacker `.py` file must **import maco** and declare a class that **extends Extractor**.

It is recommended to inherit from the [UnpackerExtractor](src/karton_unpacker_types/karton_unpacker_types.py#L59) which provides some helper methods and a template for the `run` method.

**Key requirements:**
- A class that satisfies the [YARA rule](https://github.com/CybercentreCanada/Maco/blob/598f5d8a36f61c85a3a685d658dd951c8f64fa64/maco/utils.py#L122). In addition, `author` field is required by **MACO** (see https://github.com/CybercentreCanada/Maco/blob/2586395ee1f9c0a278bde5aa785da57f36b926e1/maco/utils.py#L136).
- Implement the `run` method that takes a `stream: BinaryIO, matches: list | None`. The method should return `None` if the sample is not recognized or cannot be unpacked.
- Return an [ExtractorModel](https://github.com/CybercentreCanada/Maco/blob/598f5d8a36f61c85a3a685d658dd951c8f64fa64/maco/model/model.py#L201) with:
  - `family`: str
  - `binaries`: list[[Binary](https://github.com/CybercentreCanada/Maco/blob/598f5d8a36f61c85a3a685d658dd951c8f64fa64/maco/model/model.py#L281)]
    ```python
    result = ExtractorModel(family=self.family)
    result.binaries = [
        ExtractorModel.Binary(
            data=unpacked,
            other={
                "name": optional_name,
            },
        ),
    ]
    return result
    ```

