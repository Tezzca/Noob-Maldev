
1. Headers -> stdio.h, windows.h, tlhelp32.h

2. GetProcessByPid -> return dwPid (process Pid)
#  PROCESSENTRY32W = {0}
# (_wcsicmp(pe32.szExeFile, wszName) == 0 ) => Pid matched with Process

3. GetThreadyPid