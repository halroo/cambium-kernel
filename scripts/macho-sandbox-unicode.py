#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate the Seatbelt pathname tables from the Unicode 17.0.0 UCD."""

from argparse import ArgumentParser
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

parser = ArgumentParser(description=__doc__)
parser.add_argument("ucd_directory", type=Path,
                    help="directory containing UnicodeData.txt and CaseFolding.txt")
args = parser.parse_args()


def load(name, digest):
    data = (args.ucd_directory / name).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected {name} hash")
    return data.decode().splitlines()

assigned, classes, canon, fold = {}, {}, {}, {}
first = None
for line in load("UnicodeData.txt",
                 "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c"):
    code, name, category, ccc, _, decomp, *_ = line.split(";")
    cp = int(code, 16)
    if name.endswith(", First>"):
        first = cp
        continue
    if category != "Cs":
        for x in range(cp if first is None else first, cp + 1):
            assigned[x] = 1
    first = None
    if int(ccc):
        classes[cp] = int(ccc)
    if decomp and not decomp.startswith("<"):
        canon[cp] = [int(x, 16) for x in decomp.split()]
for line in load("CaseFolding.txt",
                 "ff8d8fefbf123574205085d6714c36149eb946d717a0c585c27f0f4ef58c4183"):
    line = line.split("#")[0].strip()
    if line:
        code, status, values, _ = map(str.strip, line.split(";"))
        if status in ("C", "F"):
            fold[int(code, 16)] = [int(x, 16) for x in values.split()]

@lru_cache(None)
def nfd(cp):
    if cp not in canon:
        return (cp,)
    return tuple(x for v in canon[cp] for x in nfd(v))

def runs(tab):
    prev = None
    for cp, value in sorted(tab.items()):
        if prev is not None and prev[1] + 1 == cp and prev[2] == value:
            prev[1] = cp
        else:
            if prev is not None:
                yield prev
            prev = [cp, cp, value]
    if prev is not None:
        yield prev

print(f"""/* SPDX-License-Identifier: Unicode-3.0 */
/*
 * Unicode Character Database 17.0.0, Copyright (c) 2025 Unicode, Inc.
 * https://www.unicode.org/Public/17.0.0/ucd/
 *
 * Regenerate with:
 *   python3 scripts/{Path(__file__).name} UCD_DIRECTORY
 *
 * This header contains only generated data. See LICENSES/dual/Unicode-3.0.
 */""")
print("static const u32 assigned_scalar[][2] = {")
for start, end, _ in runs(assigned):
    print(f"\t{{ 0x{start:x}, 0x{end:x} }},")
print("};\nstatic const u32 combining_class[][2] = {")
for start, end, value in runs(classes):
    print(f"\t{{ 0x{start:x}, 0x{end:x} | ({value}U << 21) }},")
print("};\nstatic const u32 expansions[][2] = {")
pool, offsets = [], {}
for cp in sorted(canon.keys() | fold.keys()):
    if cp < 0x80:
        continue
    # Keep the combining class of U+0345 through case folding so sorting
    # can place it relative to adjacent marks before it becomes an iota.
    parts = []
    for original in nfd(cp):
        for folded in fold.get(original, (original,)):
            for ch in nfd(folded):
                ccc = classes.get(original if original == 0x345 else ch, 0)
                parts.append(ch | (ccc << 21))
    key = tuple(parts)
    if key == (cp | (classes.get(cp, 0) << 21),):
        continue
    assert len(key) <= 4
    if key not in offsets:
        offsets[key] = len(pool)
        pool.extend(key)
    if len(key) == 1:
        print(f"\t{{ 0x{cp:x}, 0x{key[0]:x} }},")
    else:
        print(f"\t{{ 0x{cp:x}, 0x{offsets[key]:x} | ({len(key)}U << 29) }},")
print("};\nstatic const u32 expansion_data[] = {")
for i in range(0, len(pool), 8):
    print("\t" + ", ".join(f"0x{x:x}" for x in pool[i:i+8]) + ",")
print("};")
