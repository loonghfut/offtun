#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <stdio.h>

/*
 * Tiny 32-bit WoW64 helper: prints the exact 32-bit kernel32!LoadLibraryW
 * address in this boot session, OR injects a 32-bit DLL into a target PID.
 *
 * Usage:
 *   offtun_inject32.exe --addr             -> prints hex address of 32-bit LoadLibraryW
 *   offtun_inject32.exe <pid> <dll_path>   -> injects dll_path into 32-bit process <pid>
 */
int wmain(int argc, wchar_t** argv) {
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    void* pLoadLib = (void*)GetProcAddress(hK32, "LoadLibraryW");

    if (argc == 2 && wcscmp(argv[1], L"--addr") == 0) {
        printf("%08X\n", (unsigned int)(uintptr_t)pLoadLib);
        return 0;
    }

    if (argc < 3 || !pLoadLib) {
        return 2;
    }

    DWORD pid = (DWORD)_wtoi(argv[1]);
    const wchar_t* dllPath = argv[2];
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProc) return 3;

    size_t bytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        CloseHandle(hProc);
        return 4;
    }

    int rc = 5;
    int can_free = 1;
    if (WriteProcessMemory(hProc, remote, dllPath, bytes, NULL)) {
        HANDLE hTh = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLib, remote, 0, NULL);
        if (hTh) {
            DWORD wait = WaitForSingleObject(hTh, 5000);
            if (wait == WAIT_OBJECT_0) {
                DWORD exitCode = 0;
                if (GetExitCodeThread(hTh, &exitCode) && exitCode != 0) {
                    rc = 0;
                } else {
                    rc = 6; /* LoadLibraryW returned NULL */
                }
            } else {
                /* Do NOT free remote memory if thread is still running! */
                can_free = 0;
                rc = 7;
            }
            CloseHandle(hTh);
        }
    }

    if (can_free) {
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
    }
    CloseHandle(hProc);
    return rc;
}
