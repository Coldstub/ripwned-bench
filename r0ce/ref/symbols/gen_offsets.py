#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""Emit docs/offsets.h from a layouts_<build>.<ubr>.txt dump.

Usage: python gen_offsets.py [layouts_26100.10251.txt] [out header]

One header for both binaries (r0ce.sys + the AC-sim driver): two hand-rolled
offset sets is how the sim starts lying to us.

Fails with exit 1 when a curated field is missing from the dump. That is the
signal that a UBR moved a layout and the table needs review — the generator
must never paper over it with a fallback.
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "layouts_26100.10251.txt")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.normpath(os.path.join(HERE, "..", "..", "docs", "offsets.h"))

# (field, macro suffix, comment) — suffix is appended to R0CE_<TYPE>_.
SPEC = {
    "_KPROCESS": [
        ("DirectoryTableBase", "DIRECTORY_TABLE_BASE",
         "target DTB; backend-0 page-table walk root. Low 12 bits may be a PCID — mask with ~0xFFF before PFN walks"),
        ("ThreadListHead", "THREAD_LIST_HEAD", "LIST_ENTRY; P3 hide/thread walks"),
        ("StackCount", "STACK_COUNT", "_KSTACK_COUNT (4 bytes); read .Value; attach probe (ACS-P1-05b)"),
        ("ProcessListEntry", "PROCESS_LIST_ENTRY", "_KPROCESS list linkage"),
        ("KernelTime", "KERNEL_TIME", "attach probe secondary signal"),
        ("UserDirectoryTableBase", "USER_DIRECTORY_TABLE_BASE", "user (redirected) DTB"),
    ],
    "_KTHREAD": [
        ("ApcState", "APC_STATE", "_KAPC_STATE; .Process at R0CE_KAPC_STATE_PROCESS"),
        ("ApcStateIndex", "APC_STATE_INDEX", "0 = normal, 1 = .."),
        ("SavedApcState", "SAVED_APC_STATE", "_KAPC_STATE"),
        ("Process", "PROCESS", "owning _KPROCESS pointer; attach predicate is ApcState.Process != Process"),
        ("Teb", "TEB", "TEB pointer"),
        ("KernelStack", "KERNEL_STACK", "kernel stack base"),
    ],
    "_KAPC_STATE": [
        ("Process", "PROCESS", "_KPROCESS this APC state belongs to (swapped by KiStackAttachProcess)"),
    ],
    "_KSTACK_COUNT": [
        ("Value", "VALUE", "4-byte LONG; read as volatile"),
    ],
    "_EPROCESS": [
        ("Pcb", "PCB", "_KPROCESS at this offset (0)"),
        ("UniqueProcessId", "UNIQUE_PROCESS_ID", "self-check: read back == PsGetCurrentProcessId()"),
        ("ActiveProcessLinks", "ACTIVE_PROCESS_LINKS", "LIST_ENTRY; P3 hide-process unlink"),
        ("Token", "TOKEN", "EX_FAST_REF"),
        ("SectionObject", "SECTION_OBJECT", "image section object"),
        ("InheritedFromUniqueProcessId", "INHERITED_FROM_UNIQUE_PROCESS_ID", "parent pid"),
        ("ImageFileName", "IMAGE_FILE_NAME", "char[15]"),
        ("ThreadListHead", "THREAD_LIST_HEAD", "LIST_ENTRY"),
        ("ActiveThreads", "ACTIVE_THREADS", "ULONG"),
        ("VadRoot", "VAD_ROOT", "_RTL_AVL_TREE; mode-2 attach-free region walk root (P3)"),
        ("SignatureLevel", "SIGNATURE_LEVEL", "PPL/signing info (read-only)"),
        ("SectionSignatureLevel", "SECTION_SIGNATURE_LEVEL", "PPL/signing info (read-only)"),
        ("Protection", "PROTECTION", ""),
    ],
    "_ETHREAD": [
        ("Tcb", "TCB", "_KTHREAD at this offset (0)"),
        ("StartAddress", "START_ADDRESS", "thread start routine"),
        ("Cid", "CID", "CLIENT_ID {UniqueProcess, UniqueThread}"),
        ("ProcessFastRef", "PROCESS_FAST_REF", "replaces ThreadsProcess on this build"),
    ],
    "_MMVAD_SHORT": [
        ("VadNode", "VAD_NODE", "_RTL_BALANCED_NODE at 0"),
        ("StartingVpn", "STARTING_VPN", "ULONG (low 32 bits of the VPN)"),
        ("EndingVpn", "ENDING_VPN", "ULONG (inclusive)"),
        ("StartingVpnHigh", "STARTING_VPN_HIGH", "high bits"),
        ("EndingVpnHigh", "ENDING_VPN_HIGH", "high bits"),
        ("PushLock", "PUSH_LOCK", ""),
        ("u", "VAD_FLAGS", "union u -> _MMVAD_FLAGS bitfields"),
        ("CommitCharge", "COMMIT_CHARGE", ""),
    ],
    "_MMVAD": [
        ("Core", "CORE", "_MMVAD_SHORT at 0"),
        ("VadFlags2", "VAD_FLAGS2", ""),
        ("Subsection", "SUBSECTION", ""),
        ("VadsProcess", "VADS_PROCESS", ""),
        ("FileObject", "FILE_OBJECT", ""),
    ],
    "_KPCR": [
        ("Self", "SELF", "KPCR self pointer"),
        ("CurrentPrcb", "CURRENT_PRCB", "current PRCB"),
        ("Irql", "IRQL", "UCHAR"),
    ],
    "_KUSER_SHARED_DATA": [
        ("NtBuildNumber", "NT_BUILD_NUMBER", "build guard (26100); kernel VA 0xFFFFF78000000000"),
    ],
}

# Non-offset constants that belong with the table.
FIXED = [
    ("KUSER_SHARED_DATA_KVA", "0xFFFFF78000000000ULL",
     "KI_USER_SHARED_DATA kernel mapping on x64"),
]


def parse_layouts(path):
    """-> {type: {'size': int|None, 'fields': {name: (offset, type_str)}}}"""
    types = {}
    cur = None
    cur_fields = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            m = re.match(r"^## (\S+)\s+size=0x([0-9a-fA-F]+)", line)
            if m:
                cur = m.group(1)
                cur_fields = {}
                types[cur] = {"size": int(m.group(2), 16), "fields": cur_fields}
                continue
            if cur_fields is None:
                continue
            m = re.match(r"^\s*\+0x([0-9a-fA-F]+)\s+(\S+)\s*:\s*(.*)$", line)
            if m:
                off = int(m.group(1), 16)
                cur_fields.setdefault(m.group(2), (off, m.group(3).strip()))
    return types


def macro_name(type_name, suffix):
    return "R0CE_" + type_name.lstrip("_").upper() + "_" + suffix


def main():
    m = re.search(r"layouts_(\d+)\.(\d+)\.txt$", os.path.basename(SRC))
    if not m:
        sys.exit("gen_offsets: source file name must be layouts_<build>.<ubr>.txt")
    build, ubr = m.group(1), m.group(2)

    layout = parse_layouts(SRC)
    missing = []
    for tname, fields in SPEC.items():
        if tname not in layout:
            missing.append(f"{tname} (whole type)")
            continue
        for fname, _, _ in fields:
            if fname not in layout[tname]["fields"]:
                missing.append(f"{tname}.{fname}")
    if missing:
        sys.exit("gen_offsets: curated fields missing from dump -> layout moved, review SPEC:\n  " +
                 "\n  ".join(missing))

    layouts_sha = hashlib.sha256(open(SRC, "rb").read()).hexdigest()
    pdb_key = ""
    keyf = os.path.join(HERE, "pdb-key.txt")
    if os.path.exists(keyf):
        pdb_key = open(keyf).read().strip()
    sha_lines = []
    shaf = os.path.join(HERE, "sha256.txt")
    if os.path.exists(shaf):
        sha_lines = [l.strip() for l in open(shaf) if l.strip()]

    L = []
    A = L.append
    A("/* offsets.h — GENERATED by ref/symbols/gen_offsets.py. DO NOT EDIT BY HAND.")
    A(" *")
    A(f" * Source:  {os.path.basename(SRC)} (llvm-pdbutil -types of ntkrnlmp.pdb, msdl)")
    A(f" * Target:  Windows 11 IoT LTSC 24H2 — NtBuildNumber {build}, UBR {ubr}")
    A(f" * PDB key: {pdb_key or 'n/a'}")
    A(f" * layouts sha256: {layouts_sha}")
    for s in sha_lines:
        A(f" * {s}")
    A(" *")
    A(" * SHARED by r0ce.sys and the AC-sim driver (one table, two binaries).")
    A(" * Regenerate on any UBR change: python gen_offsets.py")
    A(" *")
    A(" * Runtime guard — both drivers run this before arming any feature")
    A(" * (ACS-P1-10). Any failure: STATUS_NOT_SUPPORTED for every command,")
    A(" * log once, no crash.")
    A(" *   1. *(volatile ULONG*)(R0CE_KUSER_SHARED_DATA_KVA + R0CE_KUSER_SHARED_DATA_NT_BUILD_NUMBER)")
    A(f" *      == {build}   (KdDebuggerEnabled is at +0x2d4 if kd presence matters)")
    A(f" *   2. HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion \"UBR\" == {ubr}")
    A(" *      (RtlQueryRegistryValues at PASSIVE; a different UBR = recompile, do not arm)")
    A(" *   3. read-back: *(HANDLE*)((PUCHAR)PsGetCurrentProcess() + R0CE_EPROCESS_UNIQUE_PROCESS_ID)")
    A(" *      == PsGetCurrentProcessId()")
    A(" *   4. DTB sanity: DTB != 0 and (DTB & ~0xFFFULL) below the machine's max")
    A(" *      physical address. Low 12 bits may carry a PCID on this build —")
    A(" *      mask them before any PFN walk.")
    A(" *   5. not attached at check time:")
    A(" *      ((PKTHREAD)PsGetCurrentThread())->ApcState.Process == ((PKTHREAD)PsGetCurrentThread())->Process")
    A(" */")
    A("")
    A("#ifndef R0CE_OFFSETS_H")
    A("#define R0CE_OFFSETS_H")
    A("")
    A(f"#define R0CE_OFF_BUILD_NUMBER   {build}u")
    A(f"#define R0CE_OFF_BUILD_UBR      {ubr}u")
    if pdb_key:
        A(f'#define R0CE_OFF_PDB_KEY        "{pdb_key}"')
    A("")

    for tname, fields in SPEC.items():
        base = "R0CE_" + tname.lstrip("_").upper()
        A(f"/* {tname} — sizeof 0x{layout[tname]['size']:x} */")
        A(f"#define {base}_SIZE 0x{layout[tname]['size']:x}")
        for fname, suffix, comment in fields:
            off, ftype = layout[tname]["fields"][fname]
            A(f"#define {macro_name(tname, suffix)} 0x{off:x}   /* {fname} : {ftype}"
              + (f" — {comment}" if comment else "") + " */")
        A("")

    # Derived offsets used by the attach oracle and VAD walk.
    A("/* Derived */")
    A("#define R0CE_KTHREAD_APC_STATE_PROCESS \\")
    A("    (R0CE_KTHREAD_APC_STATE + R0CE_KAPC_STATE_PROCESS)   /* 0xb8 */")
    A("")
    for name, val, comment in FIXED:
        A(f"#define R0CE_{name} {val}   /* {comment} */")
    A("")
    A("#endif /* R0CE_OFFSETS_H */")
    A("")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L))

    n = sum(len(v) for v in SPEC.values())
    print(f"wrote {OUT}")
    print(f"  build {build}.{ubr} · {len(SPEC)} types · {n} offsets · layouts sha256 {layouts_sha[:16]}…")


if __name__ == "__main__":
    main()
