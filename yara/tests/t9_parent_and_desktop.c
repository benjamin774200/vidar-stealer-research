#include "parts.h"
__declspec(dllexport) int t(DWORD ppid, LPSTR cmd) { start_on_desktop(cmd); return start_under_parent(ppid, cmd, 0x80000); }
