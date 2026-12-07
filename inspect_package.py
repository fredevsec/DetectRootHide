"""Inspect an iOS application archive without installing or extracting it."""

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import sys
import zipfile
from xml.parsers.expat import ExpatError
import zlib


SAMPLE_HASH = "98bc39c88161da1671eda56bd4139c85507b9089a8fdae80b333e975b88438f9"
ROOT_HIDE_IDS = {"com.opa334.dopamine-roothide", "com.opa334.dopamine.roothide"}
ROOT_HIDE_FILES = {"Dopamine.roothide", "libroothider.dylib", "roothideapp.deb"}
THIN_MACHO = {
    b"\xce\xfa\xed\xfe": ("<", 28),
    b"\xcf\xfa\xed\xfe": ("<", 32),
    b"\xfe\xed\xfa\xce": (">", 28),
    b"\xfe\xed\xfa\xcf": (">", 32),
}
FAT_MACHO = {
    b"\xca\xfe\xba\xbe": (">", "IIIII"),
    b"\xca\xfe\xba\xbf": (">", "IIQQII"),
    b"\xbe\xba\xfe\xca": ("<", "IIIII"),
    b"\xbf\xba\xfe\xca": ("<", "IIQQII"),
}


def version(value):
    return f"{value >> 16}.{(value >> 8) & 255}.{value & 255}"


def inspect_slice(binary, offset, length):
    layout = THIN_MACHO.get(binary[offset:offset + 4])
    if layout is None:
        raise ValueError("formato Mach-O desconhecido")
    endian, header_size = layout
    if length < header_size:
        raise ValueError("cabeçalho Mach-O truncado")
    cpu, subtype, _, count, commands_size = struct.unpack_from(
        endian + "5I", binary, offset + 4
    )
    architecture = {
        7: "x86",
        12: "arm",
        0x01000007: "x86_64",
        0x0100000C: "arm64e" if (subtype & 0xFFFFFF) == 2 else "arm64",
    }.get(cpu, f"0x{cpu:x}")
    position = offset + header_size
    end = position + commands_size
    if end > offset + length or count > commands_size // 8:
        raise ValueError("comandos Mach-O fora dos limites")
    result = {"architecture": architecture, "code_signature_blob": False}
    for _ in range(count):
        if position + 8 > end:
            raise ValueError("cabeçalho de comando Mach-O truncado")
        command, size = struct.unpack_from(endian + "II", binary, position)
        if size < 8 or position + size > end:
            raise ValueError("tamanho inválido de comando Mach-O")
        if command == 0x1D and size >= 16:  # LC_CODE_SIGNATURE
            start, signature_size = struct.unpack_from(endian + "II", binary, position + 8)
            result["code_signature_blob"] = (
                start >= header_size + commands_size
                and signature_size >= 12
                and start + signature_size <= length
                and binary[offset + start:offset + start + 4] == b"\xfa\xde\x0c\xc0"
            )
        elif command == 0x32 and size >= 24:  # LC_BUILD_VERSION
            platform, minimum, sdk = struct.unpack_from(endian + "III", binary, position + 8)
            result.update(platform=platform, min_os=version(minimum), sdk=version(sdk))
        elif command == 0x25 and size >= 16:  # LC_VERSION_MIN_IPHONEOS
            minimum, sdk = struct.unpack_from(endian + "II", binary, position + 8)
            result.update(platform=2, min_os=version(minimum), sdk=version(sdk))
        position += size
    if position != end:
        raise ValueError("tamanho da tabela de comandos Mach-O inconsistente")
    return result


def inspect_executable(binary):
    layout = FAT_MACHO.get(binary[:4])
    if layout is None:
        return [inspect_slice(binary, 0, len(binary))]
    endian, entry_format = layout
    entry = struct.Struct(endian + entry_format)
    if len(binary) < 8:
        raise ValueError("cabeçalho universal truncado")
    count = struct.unpack_from(endian + "I", binary, 4)[0]
    table_end = 8 + count * entry.size
    if not 1 <= count <= 32 or table_end > len(binary):
        raise ValueError("tabela de arquiteturas inválida")
    slices = []
    for index in range(count):
        _, _, offset, length, *_ = entry.unpack_from(binary, 8 + index * entry.size)
        if offset < table_end or offset + length > len(binary):
            raise ValueError("arquitetura Mach-O fora dos limites")
        slices.append(inspect_slice(binary, offset, length))
    return slices


def read_limited(archive, name, limit):
    if archive.getinfo(name).file_size > limit:
        raise ValueError(f"entrada excede o limite de inspeção: {name}")
    return archive.read(name)


def inspect_package(path, verify_crc=False):
    with path.open("rb") as source:
        sha256 = hashlib.file_digest(source, "sha256").hexdigest()
        source.seek(0)
        with zipfile.ZipFile(source) as archive:
            members = archive.infolist()
            files = [member for member in members if not member.is_dir()]
            names = {member.filename for member in files}
            if len(names) != len(files):
                raise ValueError("o ZIP contém entradas duplicadas")
            manifest_paths = sorted(
                name for name in names
                if name.startswith("Payload/")
                and name.endswith(".app/Info.plist")
                and name.count("/") == 2
            )
            if len(manifest_paths) != 1:
                raise ValueError("esperado um único app principal em Payload/")
            manifest_path = manifest_paths[0]
            prefix = manifest_path.removesuffix("Info.plist")
            manifest = plistlib.loads(read_limited(archive, manifest_path, 1024 * 1024))
            if not isinstance(manifest, dict):
                raise ValueError("Info.plist do app deve ser um dicionário")
            metadata = {
                output_key: manifest.get(plist_key)
                for output_key, plist_key in {
                    "bundle_version": "CFBundleVersion",
                    "app_version": "CFBundleShortVersionString",
                    "minimum_os": "MinimumOSVersion",
                    "sdk": "DTSDKName",
                }.items()
            }
            if any(value is not None and not isinstance(value, str) for value in metadata.values()):
                raise ValueError("metadados textuais inválidos no Info.plist")
            bundle_id = manifest.get("CFBundleIdentifier")
            executable = manifest.get("CFBundleExecutable")
            if not isinstance(bundle_id, str) or not bundle_id:
                raise ValueError("CFBundleIdentifier ausente ou inválido")
            if (
                not isinstance(executable, str) or not executable
                or executable in {".", ".."} or any(c in executable for c in "/\\\x00")
                or prefix + executable not in names
            ):
                raise ValueError("CFBundleExecutable ausente ou inválido")
            macho = inspect_executable(
                read_limited(archive, prefix + executable, 96 * 1024 * 1024)
            )

            resource_names = {name.removeprefix(prefix) for name in names if name.startswith(prefix)}
            root_hide_files = sorted(resource_names & ROOT_HIDE_FILES)
            exact_sample = sha256 == SAMPLE_HASH
            known_bundle = bundle_id.casefold() in ROOT_HIDE_IDS
            if exact_sample:
                verdict = "exact_sample"
            elif known_bundle or root_hide_files:
                verdict = "roothide_package_indicators"
            else:
                verdict = "no_package_indicators"

            uncompressed_bytes = sum(member.file_size for member in files)
            if verify_crc:
                if uncompressed_bytes > 1024 * 1024 * 1024:
                    raise ValueError("o ZIP excede o limite de 1 GiB para verificação de CRC")
                corrupt_entry = archive.testzip()
                if corrupt_entry is not None:
                    raise ValueError(f"CRC inválido: {corrupt_entry}")

            return {
                "file": str(path),
                "sha256": sha256,
                "files": len(files),
                "uncompressed_bytes": uncompressed_bytes,
                "all_entry_crc_verified": verify_crc,
                "verdict": verdict,
                "bundle_id": bundle_id,
                **metadata,
                "executable": executable,
                "mach_o_slices": macho,
                "code_resources_present": "_CodeSignature/CodeResources" in resource_names,
                "mobileprovision_present": "embedded.mobileprovision" in resource_names,
                "root_hide_bundle_id_match": known_bundle,
                "root_hide_files": root_hide_files,
                "bootstrap_resources": sorted(
                    name for name in resource_names if "/" not in name
                    and name.endswith((".deb", ".tar", ".tar.zst", ".tc"))
                ),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="+", type=Path, metavar="IPA_OR_TIPA")
    parser.add_argument("--verify-crc", action="store_true", help="verifica todas as entradas do ZIP")
    args = parser.parse_args()
    reports = []
    failed = False
    for path in args.packages:
        try:
            reports.append(inspect_package(path, args.verify_crc))
        except (
            OSError, ValueError, RuntimeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, ExpatError, struct.error, zlib.error,
        ) as error:
            reports.append({"file": str(path), "error": str(error)})
            failed = True
    print(json.dumps(reports, indent=2, ensure_ascii=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
