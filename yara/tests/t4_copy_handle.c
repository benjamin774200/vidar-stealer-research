#include "parts.h"
__declspec(dllexport) HANDLE t(DWORD pid, HANDLE h) { return copy_handle(pid, h); }
