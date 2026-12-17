#include "parts.h"
__declspec(dllexport) HANDLE t(DWORD pid, DWORD ppid, LPSTR cmd) {
    start_on_desktop(cmd); start_under_parent(ppid, cmd, 0x80000); return clone_process(pid);
}
