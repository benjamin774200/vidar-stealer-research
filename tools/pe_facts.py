"""Print PE header facts for a (realigned) sample. Reads only the file given on the command line."""
import sys, datetime, hashlib, math, collections
import pefile

path = sys.argv[1]
data = open(path, "rb").read()
pe = pefile.PE(data=data, fast_load=False)
fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
print("size", len(data))
print("machine", hex(fh.Machine), "sections", fh.NumberOfSections)
print("timestamp", fh.TimeDateStamp, datetime.datetime.utcfromtimestamp(fh.TimeDateStamp))
print("characteristics", hex(fh.Characteristics))
print("magic", hex(oh.Magic), "linker", oh.MajorLinkerVersion, oh.MinorLinkerVersion)
print("imagebase", hex(oh.ImageBase), "entry", hex(oh.AddressOfEntryPoint), "sizeofimage", hex(oh.SizeOfImage))
print("subsystem", oh.Subsystem, "dllchar", hex(oh.DllCharacteristics))
print("os version", oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion,
      "subsys version", oh.MajorSubsystemVersion, oh.MinorSubsystemVersion)
print("stack reserve", hex(oh.SizeOfStackReserve))


def entropy(b):
    if not b:
        return 0.0
    c = collections.Counter(b)
    return -sum(v / len(b) * math.log2(v / len(b)) for v in c.values())


for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode(errors="replace")
    body = s.get_data()
    print(f"section {name:8} va={s.VirtualAddress:#x} vsize={s.Misc_VirtualSize:#x} "
          f"raw={s.PointerToRawData:#x} rsize={s.SizeOfRawData:#x} chars={s.Characteristics:#x} "
          f"entropy={entropy(body):.2f}")

for i, d in enumerate(oh.DATA_DIRECTORY):
    if d.VirtualAddress or d.Size:
        print("datadir", i, d.name, hex(d.VirtualAddress), hex(d.Size))

print("imports", len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []))
for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
    print("  import dll", imp.dll, len(imp.imports))
exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
if exp:
    print("export name", exp.name, "count", len(exp.symbols))
tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
if tls:
    print("tls callbacks ptr", hex(tls.struct.AddressOfCallBacks))
rich = pe.parse_rich_header()
if rich:
    print("rich header entries", len(rich["values"]) // 2)
    vals = rich["values"]
    for j in range(0, len(vals), 2):
        comp = vals[j]
        print(f"  prodid={comp >> 16} build={comp & 0xffff} count={vals[j+1]}")
else:
    print("rich header: none")
dbg = getattr(pe, "DIRECTORY_ENTRY_DEBUG", None)
if dbg:
    for e in dbg:
        print("debug type", e.struct.Type, getattr(e.entry, "PdbFileName", None) if e.entry else None)
res = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
print("resources", bool(res))
pdata = [d for d in oh.DATA_DIRECTORY if d.name == "IMAGE_DIRECTORY_ENTRY_EXCEPTION"]
if pdata and pdata[0].Size:
    print("pdata functions", pdata[0].Size // 12)
# C++ leftovers: RTTI type names, std:: text, MSVC C++ EH magic
for tag in [b".?AV", b".?AU", b"std::", b"bad_alloc", b"\x20\x05\x93\x19", b"\x21\x05\x93\x19", b"\x22\x05\x93\x19"]:
    print("count", tag, data.count(tag))
