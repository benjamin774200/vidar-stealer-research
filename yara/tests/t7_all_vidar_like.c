#include "parts.h"
__declspec(dllexport) HANDLE t(DWORD pid, DWORD ppid, HANDLE h, LPSTR cmd) {
    start_on_desktop(cmd); start_under_parent(ppid, cmd, 0x8080004); clone_process(pid); return copy_handle(pid, h);
}
