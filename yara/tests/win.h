/* Minimal hand-written Windows declarations for compile-only test objects (never linked or run). */
typedef void *HANDLE; typedef unsigned long DWORD; typedef int BOOL; typedef unsigned long long SIZE_T;
typedef long NTSTATUS; typedef void *LPVOID; typedef const char *LPCSTR; typedef char *LPSTR;
typedef struct { DWORD cb; LPSTR r, desk, title; DWORD x[8]; unsigned short w[2]; void *p; HANDLE h[3]; } STARTUPINFOA;
typedef struct { STARTUPINFOA si; void *attrs; } STARTUPINFOEXA;
typedef struct { HANDLE hp, ht; DWORD pid, tid; } PROCESS_INFORMATION;
__declspec(dllimport) HANDLE __stdcall OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL __stdcall InitializeProcThreadAttributeList(void *, DWORD, DWORD, SIZE_T *);
__declspec(dllimport) BOOL __stdcall UpdateProcThreadAttribute(void *, DWORD, SIZE_T, void *, SIZE_T, void *, SIZE_T *);
__declspec(dllimport) BOOL __stdcall CreateProcessA(LPCSTR, LPSTR, void *, void *, BOOL, DWORD, void *, LPCSTR, STARTUPINFOA *, PROCESS_INFORMATION *);
__declspec(dllimport) BOOL __stdcall DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) void *__stdcall CreateDesktopA(LPCSTR, LPCSTR, void *, DWORD, DWORD, void *);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, LPCSTR);
__declspec(dllimport) void *__stdcall GetModuleHandleA(LPCSTR);
typedef NTSTATUS (__stdcall *NtCreateProcessEx_t)(HANDLE *, DWORD, void *, HANDLE, DWORD, HANDLE, HANDLE, HANDLE, DWORD);
typedef NTSTATUS (__stdcall *NtQSI_t)(DWORD, void *, DWORD, DWORD *);
