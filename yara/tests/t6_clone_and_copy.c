#include "parts.h"
__declspec(dllexport) HANDLE t(DWORD pid, HANDLE h) { clone_process(pid); return copy_handle(pid, h); }
