#include "win.h"
/* Start a program under another process as its parent (installers do this to start the app un-elevated). */
static int start_under_parent(DWORD parent_pid, LPSTR cmd, DWORD flags) {
    HANDLE parent = OpenProcess(0x80, 0, parent_pid);
    if (!parent) return 0;
    static char buf[64]; SIZE_T n = sizeof buf;
    STARTUPINFOEXA si = {0}; PROCESS_INFORMATION pi;
    si.si.cb = sizeof si; si.attrs = buf;
    InitializeProcThreadAttributeList(buf, 1, 0, &n);
    UpdateProcThreadAttribute(buf, 0, 0x20000, &parent, sizeof parent, 0, 0);
    return CreateProcessA(0, cmd, 0, 0, 0, flags, 0, 0, &si.si, &pi);
}
/* Clone another process (crash and dump tools do this). */
static HANDLE clone_process(DWORD pid) {
    NtCreateProcessEx_t f = (NtCreateProcessEx_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateProcessEx");
    HANDLE p = OpenProcess(0x90, 0, pid), c = 0;
    if (!p) p = OpenProcess(0x80, 0, pid);
    if (p && f) f(&c, 0x410, 0, p, 0, 0, 0, 0, 0);
    return c;
}
/* Copy a handle that another process holds open (debuggers and process viewers do this). */
static HANDLE copy_handle(DWORD pid, HANDLE remote) {
    HANDLE p = OpenProcess(0x440, 0, pid), mine = 0;
    if (p) DuplicateHandle(p, remote, GetCurrentProcess(), &mine, 0, 0, 2);
    return mine;
}
/* Start a program on a second desktop the user does not see. */
static int start_on_desktop(LPSTR cmd) {
    if (!CreateDesktopA("d1", 0, 0, 0, 0x10000000, 0)) return 0;
    STARTUPINFOA si = {0}; PROCESS_INFORMATION pi; si.cb = sizeof si; si.desk = "d1";
    return CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi);
}
