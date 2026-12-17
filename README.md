# Vidar 2.3 to 4.3: analysis scripts and YARA rules

Scripts and detection rules from our analysis of the Vidar stealer, builds 2.3, 4.2 and 4.3.
Everything here reads the files directly. Nothing here runs the malware, and the samples are not included.

## Samples

| Version | Build ID | Type | SHA-256 |
|---|---|---|---|
| 2.3 | 30e82a36fe6be8301f209eb26300f90d | memory capture | `e618dd67445e12d7c2bd9dada402f522b5456d891a81c7d1b0978b6409f21322` |
| 4.2 | e12d2f5783df20f4aed11e351aebde2b | file from disk | `55e85698c5b423b959cac0030f189d3a7e81253ca06fcfa8dcdd332cc2d8bd9c` |
| 4.3 | 879afb1f4ce7b290e94288bae6f63de4 | memory capture | `041485287d1a1e8b62ea27f57db6a554b3758e0b4348b7afe64550c56f2fedb8` |
| 4.3 | 879afb1f4ce7b290e94288bae6f63de4 | memory capture | `af968cde5e4f66ccafd2c06edbed79171f4220efe5fed294f195ed1cdf957926` |

## What is in each folder

| Folder | Contents |
|---|---|
| `yara/` | `vidar_core_behaviours.yar`: two rules built on the code behind Vidar's browser-key theft. `Vidar_Browser_Clone_And_Handle_Theft` matches 2.3, 4.2 and 4.3; `Vidar_Fake_Parent_Hidden_Desktop_Launch` matches 4.2 and 4.3 only. `tests/` holds small compile-only C files and `run_tests.sh` (needs clang and YARA-X `yr`). |
| `ghidra/` | `VidarRenameForBlog.java` renames the main steps and the string functions (`s_<text>`) in 2.3 and 4.3, and some variables and globals in the functions shown in the figures. It picks the build by image base (0x1a0000000 = 2.3, 0x14db50000 = 4.3) and leaves other files alone. It only replaces Ghidra's default `FUN_` names unless you set `FORCE = true`. `VerifyBlogNames.java` counts the names afterwards; `DisasmRange.java` prints the disassembly of address ranges. |
| `extractors/` | `config_static.py` reads the 2.3 settings block; `config_v4.py` reads the 4.x settings block (plain, XOR and key-stretch modes). |
| `decoders/` | `vm_check.py` re-implements the 2.3 string interpreter and stream cipher in Python and decodes one string as a check. |
| `tools/` | Small file helpers. `pe_facts.py` prints PE header facts (needs `pefile`); `pehdr.py` and `pe_ep.py` print the build time, linker, Rich header, sections, image base and entry point; `consts.py` counts known constants and plain strings; `sbox.py` finds 256-byte substitution tables; `rdq.py` reads 8-byte values at an address; `nz.py` lists non-zero byte runs; `cmp_strings.py` compares string exports between builds. |

## How to run

```bash
# YARA rules (YARA-X)
yr scan yara/vidar_core_behaviours.yar SAMPLE
zsh yara/tests/run_tests.sh [CLEAN_LIST]        # compile-only tests; CLEAN_LIST = one clean PE path per line

# Settings readers
python3 -I extractors/config_static.py SAMPLE_2.3_REALIGNED
python3 -I extractors/config_v4.py SAMPLE_4.x KEY_FILE_OFFSET_HEX

# String decoder check (2.3)
python3 -I decoders/vm_check.py SAMPLE_2.3_REALIGNED
```

Ghidra: copy the `.java` files from `ghidra/` into your `ghidra_scripts` folder, open the sample, and run them from the Script Manager (category `Blog`).

## Notes

- Run the Python scripts with `python3 -I` and keep samples in their own folder.
- Some scripts expect a realigned memory capture, where the file offset equals the address offset (RVA).
- YARA results (YARA-X 1.25): both rules behave as listed above on all four samples. On 15 Dec 2026 both gave 0 hits on 166 clean Windows programs; an earlier version of the first rule gave 0 hits on 1,844. Browsers and process tools have not been tested yet. Code built without optimisation (-O0) is not covered.
