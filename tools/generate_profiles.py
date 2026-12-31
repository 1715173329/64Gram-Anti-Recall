#!/usr/bin/env python3
"""Generate a Rust profile table from official 64Gram x64 PE files."""

import argparse
import hashlib
import re
import struct
import subprocess
from bisect import bisect_right
from collections import Counter
from pathlib import Path

# Reference columns are v1.2.15 through v1.2.18, in this order.
REFERENCE_SHAS = (
    "4b89e7aa26646192291564c563a644ff8556d1a50916056f455f0bea0b6f555d",
    "8ad17940c0947db5ec2dbdcde563dbe86c71b5965d01351a3e56fbe5df16e59c",
    "012c2aed26a69c2a856fd1a0e1022c4cc0f8888c3f5559bf2bd4ec0aa3f81a9d",
    "ce13a1b9e81935474590eadfb16939409bee314c8fbe962024346ac8052e2008",
)

# Each RVA identifies a previously reviewed function in that reference.
FUNCTIONS = {
    "fire_deleted": (0x738460, 0x730480, 0x7621F0, 0x768BB0),
    "notify_item": (0x1AD3660, 0x1B521A0, 0x1B956C0, 0x1C5EBA0),
    "bottom_info": (0x218F2D0, 0x2256840, 0x22B0F70, 0x23C3770),
    "drop_item": (0x2484F90, 0x255CED0, 0x25BFC90, 0x26F6BB0),
    "original_text": (0x24CE6F0, 0x25A6C50, 0x26099C0, 0x2740B80),
    "append_string": (0x6EAA540, 0x7002B60, 0x70851E0, 0x7287930),
    "drop_string": (0x726A80, 0x728A10, 0x75A720, 0x75DA30),
    "join_strings": (0xD38480, 0xD5DE20, 0xD95FD0, 0xDC09D0),
    "string_from_utf16": (0x6EA8F30, 0x7000FA0, 0x7083620, 0x7285D70),
    "channel_delete": (0x1AD7140, 0x1B55AB0, 0x1B99010, 0x1C624F0),
    "ordinary_delete": (0x1AD75E0, 0x1B55F80, 0x1B994E0, 0x1C629C0),
    "message_constructor": (0x2306DB0, 0x23DD8C0, 0x243E050, 0x2561C60),
    "message_changed": (0x231D400, 0x23F4180, 0x24549C0, 0x2589EE0),
    "message_resize": (0x23275B0, 0x23FEB10, 0x245F610, 0x2582D70),
    "layout_date": (0x2190B80, 0x22580F0, 0x22B27F0, 0x23C5EA0),
    "apply_ttl": (0x24C3AF0, 0x259C1B0, 0x25FEF10, 0x2736040),
    "check_ttls": (0x1AC8A00, 0x1B474C0, 0x1B8A9A0, 0x1C53B80),
    "clear_media": (0x24C58B0, 0x259DF70, 0x2600CE0, 0x2737E60),
    "destroy_with_cache_cleanup": (0x1ACA4A0, 0x1B48F60, 0x1B8C440, 0x1C557F0),
    "expire_callback": (0x24BC3F0, 0x2594A90, 0x25F77C0, 0x272E6B0),
    "refresh_bottom_info": (0x21932C0, 0x225AB10, 0x22B5210, 0x23C81C0),
    "unarm_media_destroy": (0x24DC6A0, 0x25B4F00, 0x2617C50, 0x274F790),
    "apply_content": (0x24BFCB0, 0x2598380, 0x25FB0B0, 0x2732020),
    "delete_ephemeral": (0x183C4A0, 0x18B34E0, 0x18F3FE0, 0x19AE040),
    "destroy_batch_with_cache_cleanup": (0x1ACAA90, 0x1B49550, 0x1B8CA30, 0x1C55DE0),
    "prune_ephemeral": (0x183E920, 0x18B5970, 0x18F6430, 0x19B0830),
    "revert_anchored": (0x183FAE0, 0x18B6B30, 0x18F7640, 0x19B1A40),
    "unregister_ephemeral": (0x1842C90, 0x18B9CB0, 0x18FAA30, 0x19B4DF0),
}

SELF_DESTRUCT_INDEX = (0x24BBA10, 0x25940B0, 0x25F6DE0, 0x272DCD0)
CLEAR_MEDIA_UNARM_OFFSET = (0x5D, 0x49, 0x49, 0x49)
BOTTOM_INFO_ACCESSOR_OFFSET = (0x34, 0x34, 0x34, 0x2D)
BOTTOM_INFO_MEMBER_OFFSET = (None, None, None, 0x1E8)
REVERT_CALL_OFFSETS = ((0x19A, 0x1AA), (0x19A, 0x1AA), (0x19A, 0x1AA), (0x157, 0x164))

# Reference call sites, their enclosing functions, and their callees.
HOOKS = (
    ((0x1AD74E9, 0x1B55E8F, 0x1B993EF, 0x1C628CF), "channel_delete", "fire_deleted", 0),
    ((0x1AD7754, 0x1B560F7, 0x1B99657, 0x1C62B37), "ordinary_delete", "fire_deleted", 0),
    ((0x2306F19, 0x23DDA29, 0x243E1C0, 0x2561DD5), "message_constructor", "bottom_info", 1),
    ((0x231D430, 0x23F41B0, 0x24549F0, 0x2589F25), "message_changed", "bottom_info", 1),
    ((0x23276A5, 0x23FEC05, 0x245F705, 0x2582E62), "message_resize", "bottom_info", 1),
    ((0x21915D9, 0x2258B4F, 0x22B321F, 0x23C6057), "layout_date", "join_strings", 2),
    ((0x1AC8C43, 0x1B47703, 0x1B8ABE3, 0x1C53DC3), "check_ttls", "fire_deleted", 0),
    ((0x24BC441, 0x2594AE1, 0x25F7811, 0x272E701), "expire_callback", "destroy_with_cache_cleanup", 4),
    ((0x183C603, 0x18B3636, 0x18F4136, 0x19AE196), "delete_ephemeral", "revert_anchored", 6),
    ((0x183C65B, 0x18B3698, 0x18F4198, 0x19AE1F8), "delete_ephemeral", "destroy_batch_with_cache_cleanup", 8),
    ((0x183EA35, 0x18B5A85, 0x18F6545, 0x19B0945), "prune_ephemeral", "destroy_batch_with_cache_cleanup", 8),
)

ENTRY_HOOKS = (
    ("drop_item", bytes.fromhex("48895c2408"), 3),
    ("clear_media", bytes.fromhex("48895c2410"), 5),
    ("apply_content", bytes.fromhex("48895c2410"), 7),
)

NATIVE_FUNCTIONS = (
    "fire_deleted",
    "notify_item",
    "bottom_info",
    "original_text",
    "append_string",
    "drop_string",
    "join_strings",
    "string_from_utf16",
    "apply_ttl",
    "destroy_batch_with_cache_cleanup",
    "destroy_with_cache_cleanup",
    "unarm_media_destroy",
    "unregister_ephemeral",
)

BRANCH = re.compile(r"^(?:call|j[a-z]+)\s+(0x[0-9a-f]+)(?:\s|$)")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)[ \t]*(.*)$")


class Image:
    def __init__(self, path):
        self.path = path
        self.data = path.read_bytes()
        self.sha = hashlib.sha256(self.data).hexdigest()

        pe, = self.read("<I", 0x3C)
        if self.data[:2] != b"MZ" or self.data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("expected a PE image")

        machine, sections, self.timestamp = self.read("<HHI", pe + 4)
        optional = pe + 24
        optional_size, = self.read("<H", pe + 20)
        if machine != 0x8664 or self.read("<H", optional)[0] != 0x20B:
            raise ValueError("expected a Windows x64 PE32+ image")

        self.entry, = self.read("<I", optional + 16)
        self.image_base, = self.read("<Q", optional + 24)
        self.image_size, = self.read("<I", optional + 56)

        self.sections = {}
        for index in range(sections):
            header = optional + optional_size + 40 * index
            name = self.data[header:header + 8].rstrip(b"\0")
            virtual_size, rva, raw_size, offset = self.read("<IIII", header + 8)
            size = min(virtual_size, raw_size)
            if size and offset + size > len(self.data):
                raise ValueError("truncated PE section")
            self.sections[name] = (rva, offset, size)

        self.text_rva, text_offset, text_size = self.sections[b".text"]
        self.text = self.data[text_offset:text_offset + text_size]
        if not self.text_rva <= self.entry < self.text_rva + len(self.text):
            raise ValueError("PE entry point is outside .text")

        exception_rva, exception_size = self.read("<II", optional + 112 + 3 * 8)
        table = self.at(exception_rva, exception_size)
        self.functions = {start: end for start, end, _ in struct.iter_unpack("<III", table)}

    def read(self, format_string, offset):
        return struct.unpack_from(format_string, self.data, offset)

    def at(self, address, size):
        for rva, offset, length in self.sections.values():
            if rva <= address and address + size <= rva + length:
                return self.data[offset + address - rva:offset + address - rva + size]
        raise ValueError(f"RVA {address:#x} has no file data")

    def function_bytes(self, address):
        return self.at(address, self.functions[address] - address)


def reference_pattern(image, address, objdump):
    # Mask only address displacements. Registers, member offsets, immediates and
    # internal branch distances stay pinned, including the date hook's registers.
    code = image.function_bytes(address)
    start = image.image_base + address
    stop = start + len(code)
    disassembly = subprocess.check_output(
        [
            objdump,
            "-d",
            "-Mintel",
            "--insn-width=16",
            f"--start-address={start:#x}",
            f"--stop-address={stop:#x}",
            str(image.path),
        ],
        text=True,
    )

    masked = []
    checked_size = 0
    for line in disassembly.splitlines():
        instruction = INSTRUCTION.match(line)
        if instruction is None:
            continue

        pc = int(instruction[1], 16)
        offset = pc - start
        raw = bytes.fromhex(instruction[2])
        if offset != checked_size or code[offset:offset + len(raw)] != raw:
            raise ValueError(f"could not decode the full function at {address:#x}")
        checked_size += len(raw)

        asm = instruction[3].strip()
        branch = BRANCH.match(asm)
        if branch and not start <= int(branch[1], 16) < stop and (
            raw[:1] in (b"\xe8", b"\xe9") or raw[:1] == b"\x0f" and len(raw) == 6
        ):
            masked.append(offset + len(raw) - 4)
        elif "[rip" in asm and "#" in asm:
            target = int(asm.split("#", 1)[1].split()[0], 16)
            displacement = struct.pack("<i", target - (pc + len(raw)))
            locations = [i for i in range(len(raw) - 3) if raw[i:i + 4] == displacement]
            if len(locations) != 1:
                raise ValueError(f"ambiguous RIP displacement at {pc:#x}")
            masked.append(offset + locations[0])

    if checked_size != len(code):
        raise ValueError(f"could not decode the full function at {address:#x}")

    fixed = []
    cursor = 0
    for offset in masked:
        if cursor < offset:
            fixed.append((cursor, code[cursor:offset]))
        cursor = offset + 4
    if cursor < len(code):
        fixed.append((cursor, code[cursor:]))

    return len(code), fixed


def resolve(image, name, pattern):
    size, fixed = pattern
    anchor_offset, anchor = max(fixed, key=lambda part: len(part[1]))
    hits = []
    position = image.text.find(anchor)

    while position >= 0:
        start = position - anchor_offset
        address = start + image.text_rva
        end = image.functions.get(address)
        if start >= 0 and end == address + size and all(
            image.text[start + offset:start + offset + len(chunk)] == chunk
            for offset, chunk in fixed
        ):
            hits.append(address)
        position = image.text.find(anchor, position + 1)

    if name == "fire_deleted":
        return hits
    if len(hits) != 1:
        raise ValueError(f"{name}: expected one function match, found {len(hits)}")
    return hits[0]


def call_target(image, site):
    original = image.at(site, 5)
    if original[0] != 0xE8:
        raise ValueError(f"expected a direct call at {site:#x}")
    return site + 5 + struct.unpack_from("<i", original, 1)[0]


def suggest(image, patterns):
    """Report possible function locations for disassembly and review."""
    resolved = {}
    for name, pattern in patterns.items():
        try:
            match = resolve(image, name, pattern)
        except ValueError:
            continue
        if match:
            resolved[name] = match if isinstance(match, list) else [match]

    starts = sorted(image.functions)
    call_hints = {name: set() for name in patterns if name not in resolved}
    relationships = {(caller, callee) for _, caller, callee, _ in HOOKS}
    relationships.update({
        ("clear_media", "unarm_media_destroy"),
        ("revert_anchored", "unregister_ephemeral"),
        ("revert_anchored", "apply_content"),
        ("message_changed", "refresh_bottom_info"),
        ("message_resize", "refresh_bottom_info"),
    })
    callers = {}
    callees = {}
    for caller, callee in sorted(relationships):
        if caller in call_hints:
            for target in resolved.get(callee, ()):
                callees.setdefault(target, set()).add(caller)
        if callee in call_hints:
            for start in resolved.get(caller, ()):
                callers.setdefault(start, set()).add(callee)

    if callers or callees:
        direct_call = re.compile(b"\xe8")
        for match in direct_call.finditer(image.text, 0, len(image.text) - 4):
            position = match.start()
            site = image.text_rva + position
            target = site + 5 + struct.unpack_from("<i", image.text, position + 1)[0]
            if not callers and target not in callees:
                continue
            index = bisect_right(starts, site) - 1
            if index < 0 or site + 5 > image.functions[starts[index]]:
                continue
            start = starts[index]
            for name in callees.get(target, ()):
                call_hints[name].add(start)
            if target in image.functions:
                for name in callers.get(start, ()):
                    call_hints[name].add(target)

    print(f"{image.path} ({image.sha})")
    for name, (_, fixed) in patterns.items():
        if name in resolved:
            addresses = ", ".join(f"{address:#x}" for address in resolved[name])
            print(f"  {name}: exact {addresses}")
            continue

        # Count distinct unchanged byte fragments within PE function boundaries.
        fragments = {chunk[:16] for _, chunk in fixed if len(chunk) >= 16}
        scores = Counter()
        for fragment in sorted(fragments):
            matched = set()
            position = image.text.find(fragment)
            while position >= 0:
                site = image.text_rva + position
                index = bisect_right(starts, site) - 1
                if index >= 0 and site + len(fragment) <= image.functions[starts[index]]:
                    matched.add(starts[index])
                position = image.text.find(fragment, position + 1)
            scores.update(matched)

        hints = call_hints[name]
        ranked = sorted(
            scores.keys() | hints,
            key=lambda rva: (rva not in hints, -scores[rva], rva),
        )
        candidates = ", ".join(
            f"{rva:#x} ({scores[rva]} fragments{', possible call' if rva in hints else ''})"
            for rva in ranked[:5]
        )
        print(f"  {name}: {candidates or 'no candidates'}")


def rust_bytes(data):
    return "[" + ", ".join(f"{byte:#04x}" for byte in data) + "]"


def media_vtable(image, name):
    # MSVC x64 RTTI connects the type descriptor to the primary vtable.
    data_rva, data_offset, data_size = image.sections[b".data"]
    type_name = f".?AV{name}@Data@@\0".encode("ascii")
    name_offset = image.data.find(type_name, data_offset + 16, data_offset + data_size)
    if name_offset < 0:
        raise ValueError(f"{name}: missing RTTI type descriptor")
    descriptor = data_rva + name_offset - data_offset - 16

    rva, offset, size = image.sections[b".rdata"]
    section = image.data[offset:offset + size]
    tables = []
    locator_prefix = struct.pack("<4I", 1, 0, 0, descriptor)
    for match in re.finditer(re.escape(locator_prefix), section):
        locator = rva + match.start()
        if image.at(locator + 20, 4) != struct.pack("<I", locator):
            continue
        locator_va = struct.pack("<Q", image.image_base + locator)
        for reference in re.finditer(re.escape(locator_va), section):
            table = rva + reference.end()
            getter, = struct.unpack("<Q", image.at(table + 0x168, 8))
            target = getter - image.image_base
            if image.text_rva <= target <= image.text_rva + len(image.text) - 5:
                # Media::ttlSeconds() must return the i64 member at offset 0x20.
                if image.at(target, 5) == bytes.fromhex("488b4120c3"):
                    tables.append(table)

    if len(tables) != 1:
        raise ValueError(f"{name}: expected one vtable with the known TTL getter")
    return tables[0]


def reference_patterns(image, column, objdump):
    patterns = {
        name: reference_pattern(image, addresses[column], objdump)
        for name, addresses in FUNCTIONS.items()
    }
    component_pattern = reference_pattern(image, SELF_DESTRUCT_INDEX[column], objdump)
    return patterns, component_pattern


def profile(image, column, patterns, component_pattern):
    resolved = {}
    errors = []
    for name, pattern in patterns.items():
        try:
            resolved[name] = resolve(image, name, pattern)
        except ValueError as error:
            errors.append(str(error))
    if errors:
        raise ValueError("\n  ".join(errors))

    hooks = [
        (resolved[caller] + sites[column] - FUNCTIONS[caller][column], caller, callee, slot)
        for sites, caller, callee, slot in HOOKS
    ]
    fire_targets = {
        call_target(image, site)
        for site, _, callee, _ in hooks
        if callee == "fire_deleted"
    }
    if len(fire_targets) != 1 or not fire_targets.issubset(resolved["fire_deleted"]):
        raise ValueError("deletion calls must target the same matching notification function")
    resolved["fire_deleted"], = fire_targets

    unarm = resolved["unarm_media_destroy"]
    if call_target(image, resolved["clear_media"] + CLEAR_MEDIA_UNARM_OFFSET[column]) != unarm:
        raise ValueError("clear_media: unexpected timer cleanup call")
    # unarmMediaDestroy passes HistoryItem::_history to History::owner().
    history_owner = call_target(image, unarm + 0x43)
    if (
        image.at(unarm + 0x3F, 4) != bytes.fromhex("488b4f10")
        or image.at(history_owner, 5) != bytes.fromhex("488b4110c3")
    ):
        raise ValueError("unarm_media_destroy: unsupported History or owner accessor")
    component_index = call_target(image, unarm + 0x13)
    size, fixed = component_pattern
    if image.functions.get(component_index) != component_index + size or any(
        image.at(component_index + offset, len(chunk)) != chunk for offset, chunk in fixed
    ):
        raise ValueError("unarm_media_destroy: unsupported self-destruct component index")

    data_accessor = call_target(image, resolved["bottom_info"] + BOTTOM_INFO_ACCESSOR_OFFSET[column])
    if image.at(data_accessor, 11) != bytes.fromhex("488b4140488902488bc2c3"):
        raise ValueError("bottom_info: unsupported HistoryItem accessor")

    revert = resolved["revert_anchored"]
    unregister_offset, apply_offset = REVERT_CALL_OFFSETS[column]
    if (
        call_target(image, revert + unregister_offset) != resolved["unregister_ephemeral"]
        or call_target(image, revert + apply_offset) != resolved["apply_content"]
    ):
        raise ValueError("revert_anchored: unexpected unregister or restore call")

    member_offset = BOTTOM_INFO_MEMBER_OFFSET[column]
    patches = []
    for site, caller, callee, slot in hooks:
        original = image.at(site, 5)
        if call_target(image, site) != resolved[callee]:
            raise ValueError(f"{caller}: patch call does not target {callee}")
        if member_offset is not None and callee == "bottom_info":
            # Confirm the Message member addressed by the constructor and both updates.
            lea_site, opcode = (
                (site + 0x24, b"\x49\x8d\x8f")
                if caller == "message_constructor"
                else (site + 0xC, b"\x48\x8d\x8e")
            )
            if image.at(lea_site, 7) != opcode + struct.pack("<I", member_offset):
                raise ValueError(f"{caller}: unsupported BottomInfo member")
            continue
        patches.append((site, original, slot))

    for name, prologue, slot in ENTRY_HOOKS:
        address = resolved[name]
        if image.at(address, len(prologue)) != prologue:
            raise ValueError(f"{name}: unsupported prologue")
        patches.append((address, prologue, slot))

    rust_member = "None" if member_offset is None else f"Some({member_offset:#x})"
    return "\n".join([
        "    Profile {",
        f'        sha256: "{image.sha}",',
        f"        timestamp: {image.timestamp:#x},",
        f"        image_size: {image.image_size:#x},",
        f"        entry_byte: {image.at(image.entry, 1)[0]:#04x},",
        *(f"        {name}: {resolved[name]:#x}," for name in NATIVE_FUNCTIONS),
        f"        media_file_vtable: {media_vtable(image, 'MediaFile'):#x},",
        f"        media_photo_vtable: {media_vtable(image, 'MediaPhoto'):#x},",
        f"        self_destruct_index: {component_index:#x},",
        f"        bottom_info_member: {rust_member},",
        "        hooks: &[",
        *(f"            ({site:#x}, {rust_bytes(code)}, {slot})," for site, code, slot in patches),
        "        ],",
        "    },",
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objdump", default="x86_64-w64-mingw32-objdump")
    parser.add_argument("--suggest", action="store_true", help="report candidate RVAs for manual review")
    parser.add_argument("reference", type=Path, help="supported 64Gram Windows x64 portable EXE")
    parser.add_argument("candidates", nargs="*", type=Path, help="additional official Windows x64 EXEs")
    args = parser.parse_args()
    if args.suggest and not args.candidates:
        parser.error("--suggest requires a candidate executable")

    try:
        reference = Image(args.reference)
        if reference.sha not in REFERENCE_SHAS:
            raise ValueError("reference EXE does not match a supported SHA-256")

        column = REFERENCE_SHAS.index(reference.sha)
        patterns = reference_patterns(reference, column, args.objdump)
        if args.suggest:
            for path in args.candidates:
                suggest(Image(path), patterns[0])
            return
        entries = [profile(reference, column, *patterns)]
        hashes = {reference.sha}

        for path in args.candidates:
            try:
                image = Image(path)
                if image.sha in hashes:
                    continue
                if image.sha in REFERENCE_SHAS:
                    candidate_column = REFERENCE_SHAS.index(image.sha)
                    candidate_patterns = reference_patterns(image, candidate_column, args.objdump)
                    entries.append(profile(image, candidate_column, *candidate_patterns))
                else:
                    entries.append(profile(image, column, *patterns))
                hashes.add(image.sha)
            except (KeyError, ValueError, struct.error) as error:
                raise ValueError(f"{path}: {error}") from error
    except (OSError, KeyError, ValueError, struct.error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")

    print("// Generated by tools/generate_profiles.py.\n&[")
    print("\n".join(entries))
    print("]")


if __name__ == "__main__":
    main()
