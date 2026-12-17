#include "parts.h"
__declspec(dllexport) HANDLE t(DWORD pid) { return clone_process(pid); }
