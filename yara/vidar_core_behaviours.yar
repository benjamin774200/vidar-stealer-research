/*
   Vidar stealer: rules built on the code behind its strongest behaviours
   ---------------------------------------------------------------------
   Each pattern matches the machine code that sets up one Windows call the stealer
   cannot do without for that behaviour: the access right it asks for, or the
   option it passes. Hashes, text and settings are not used, so a rebuild with new
   settings, new strings or a new string key does not break the rules.

   Levels (Summiting the Pyramid) are for the BEHAVIOUR each pattern stands for.
   The byte patterns themselves sit lower: the author can rewrite the code that
   sets up these calls (other registers, other order, values built at run time).
   A rule that watches the running program sees the behaviour itself and stays
   stronger.

   Each behaviour on its own also shows up in normal software (installers start
   programs under explorer.exe, debuggers copy handles, crash tools clone
   processes). The rules only fire on combinations that normal software does not
   have.

   Checked on 15 Dec 2026 with YARA-X 1.25:
   - Vidar 2.3 (memory image + realigned copy), 4.2 (on disk) and 4.3 (two memory
     captures): the first rule matches all five files, the second rule the three 4.x
     files. Every pattern hit in 4.x sits in code that runs (the browser copy, the
     handle copy and the hidden fake-parent browser start for the v20 key).
   - Test objects built with clang (-O1, -O2, -Os) from small C files that each do one
     behaviour or a pair: none fires a rule; the files doing the Vidar combinations
     fire. Debug builds (-O0) are not covered.
   - Clean Windows program files: 1,844 (4 Dec, first rule; most from one game
     launcher) and 166 more (15 Dec, both rules): no rule fires. No Windows system
     files, browsers or process tools were in either set. Closest misses on 4 Dec:
     a Firefox engine file and a Chromium library, each with 3 of the 4 patterns of
     the first rule (no hidden desktop). Test browsers, Sysinternals and process
     viewers before relying on these rules.
*/

rule Vidar_Browser_Clone_And_Handle_Theft
{
    meta:
        description = "Code that copies another process, copies its open file handles and starts a program on a hidden desktop. Vidar uses this to take the Chrome v20 key and locked cookie files"
        family = "Vidar"
        builds = "2.3, 4.2, 4.3"
        date = "2026-12-15"
        level_open_create_right = "5 - Windows requires this right on the browser for a copy made with NtCreateProcessEx"
        level_clone_call = "4 - copying the browser is one of the ways to read its memory"
        level_open_dup_right = "4 - the handle-copy right is required to take a file another program holds open"
        level_hidden_desktop = "2 - one of several ways to hide the browser window"

    strings:
        // OpenProcess(rights with 0x80 "create process", FALSE, pid): 0x80, 0x90, 0x490 ...
        $open_create_right_a = { (31|33|29|2B) D2 [0-12] B9 (80|90|C0|D0) (00|04|10|14) 00 00 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $open_create_right_b = { B9 (80|90|C0|D0) (00|04|10|14) 00 00 [0-12] (31|33|29|2B) D2 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }

        // Clone call: parent handle as 4th argument, no object attributes, then the
        // stack arguments (flags, section = none ...) and the access wanted on the copy
        $clone_call_a = { ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-12] 45 (31|33|29|2B) C0 [0-12] 24 20 [0-5] BA ?? ?? ?? 00 [0-2] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $clone_call_b = { ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-12] 45 (31|33|29|2B) C0 [0-12] BA ?? ?? ?? 00 [0-6] 24 20 ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $clone_call_c = { 24 20 [0-24] BA ?? ?? ?? 00 [0-8] 45 (31|33|29|2B) C0 [0-8] ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-2] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }

        // OpenProcess(0x440 "copy handles + read information", FALSE, pid), or passed to a helper
        $open_dup_right_a = { (31|33|29|2B) D2 [0-12] B9 (40|50) (04|10|14) 00 00 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $open_dup_right_b = { B9 (40|50) (04|10|14) 00 00 [0-12] (31|33|29|2B) D2 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $open_dup_right_c = { BA 40 04 00 00 [0-12] E8 }

        // CreateDesktopA(name, NULL, NULL, 0, full access 0x10000000, NULL)
        $hidden_desktop_a = { C7 44 24 20 00 00 00 10 [0-16] (31|33|29|2B) D2 [0-8] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $hidden_desktop_b = { (31|33|29|2B) D2 [0-12] C7 44 24 20 00 00 00 10 [0-12] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }

    condition:
        uint16(0) == 0x5A4D and
        any of ($open_create_right_*) and
        any of ($clone_call_*) and
        any of ($open_dup_right_*) and
        any of ($hidden_desktop_*)
}

rule Vidar_Fake_Parent_Hidden_Desktop_Launch
{
    meta:
        description = "Code that starts a program on a hidden desktop under a fake parent and also copies a process. Vidar 4.x starts its hidden browser for the v20 key this way, then copies the browser to search its memory"
        family = "Vidar"
        builds = "4.2, 4.3"
        date = "2026-12-15"
        level_open_create_right = "5 - Windows requires this right on the parent for every program started under a fake parent"
        level_parent_attribute = "5 - CreateProcess can set a fake parent only through the parent attribute 0x20000"
        level_extended_flags = "5 - the parent attribute only works with the extended start block flag (0x80000)"
        level_clone_call = "4 - copying the browser is one of the ways to read its memory"
        level_hidden_desktop = "2 - one of several ways to hide the browser window"

    strings:
        $open_create_right_a = { (31|33|29|2B) D2 [0-12] B9 (80|90|C0|D0) (00|04|10|14) 00 00 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $open_create_right_b = { B9 (80|90|C0|D0) (00|04|10|14) 00 00 [0-12] (31|33|29|2B) D2 [0-16] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }

        // UpdateProcThreadAttribute(list, 0, 0x20000 "parent process", &handle, 8, NULL, NULL)
        $parent_attribute_a = { 41 B8 00 00 02 00 [0-12] (48 C7 44 24 20 | C7 44 24 20) 08 00 00 00 }
        $parent_attribute_b = { (48 C7 44 24 20 | C7 44 24 20) 08 00 00 00 [0-12] 41 B8 00 00 02 00 }

        // CreateProcess flags (6th argument) with the extended start block bit 0x80000 set
        $extended_flags = { C7 44 24 28 ?? ?? (08|09|0C|0D) ?? }

        $clone_call_a = { ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-12] 45 (31|33|29|2B) C0 [0-12] 24 20 [0-5] BA ?? ?? ?? 00 [0-2] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $clone_call_b = { ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-12] 45 (31|33|29|2B) C0 [0-12] BA ?? ?? ?? 00 [0-6] 24 20 ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $clone_call_c = { 24 20 [0-24] BA ?? ?? ?? 00 [0-8] 45 (31|33|29|2B) C0 [0-8] ( (4C|4D) 8B (C8|C9|CA|CB|CD|CE|CF) | (49|4D) 89 (C1|C9|D1|D9|E9|F1|F9) ) [0-2] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $hidden_desktop_a = { C7 44 24 20 00 00 00 10 [0-16] (31|33|29|2B) D2 [0-8] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }
        $hidden_desktop_b = { (31|33|29|2B) D2 [0-12] C7 44 24 20 00 00 00 10 [0-12] ( FF (15|5?|9?|D?) | 41 FF (5?|9?|D?) ) }

    condition:
        uint16(0) == 0x5A4D and
        any of ($open_create_right_*) and
        any of ($parent_attribute_*) and
        $extended_flags and
        any of ($clone_call_*) and
        any of ($hidden_desktop_*)
}
