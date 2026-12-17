#include "parts.h"
__declspec(dllexport) int t(DWORD pid, LPSTR cmd) { return start_under_parent(pid, cmd, 0x8080004); }
