<#
.SYNOPSIS
    Dot-sourceable Win32 memory-inspection helper for Windows (PowerShell 5.1 / 7+).

.DESCRIPTION
    Thin P/Invoke layer over OpenProcess, ReadProcessMemory, WriteProcessMemory,
    VirtualQueryEx and the Toolhelp32 module snapshot. Everything is computed in
    the calling process; no driver, no injection, no third-party module.

    Addresses are handled as signed 64-bit integers ([long]). Any function that
    takes an -Address parameter also accepts an [IntPtr] or a string such as
    '0x7FF6A0000000' / '7FF6A0000000'.

    Process handles are cached per PID for the lifetime of the session; call
    Close-MemHandles to release them early or after the target restarts.

.PARAMETER none
    Dot-source this file:  . .\mem.ps1

.EXAMPLE
    . .\mem.ps1
    Enable-DebugPrivilege
    $p = Get-ProcessIdByName notepad
    Get-ModuleBase $p notepad.exe
    Read-Int32 $p (Get-ModuleBase $p notepad.exe)

.NOTES
    Requires SeDebugPrivilege (admin) to touch processes owned by other users
    or elevated processes. Read/Write on 64-bit targets requires 64-bit
    PowerShell (see: [Environment]::Is64BitProcess).
#>

# ---------------------------------------------------------------------------
# Native layer. Kept C# 5 compatible: Windows PowerShell 5.1 compiles Add-Type
# with the legacy csc, so no string interpolation / out var / expression bodies.
# ---------------------------------------------------------------------------
$script:AblMemSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public sealed class AblModuleInfo
{
    public string Name;
    public string Path;
    public long Base;
    public long Size;

    public AblModuleInfo(string name, string path, long baseAddress, long size)
    {
        Name = name;
        Path = path;
        Base = baseAddress;
        Size = size;
    }

    public override string ToString()
    {
        return string.Format("{0} base=0x{1:X} size=0x{2:X}", Name, Base, Size);
    }
}

public static class AblMem
{
    public const uint PROCESS_ALL_ACCESS          = 0x001F0FFF;
    public const uint PROCESS_VM_READ             = 0x0010;
    public const uint PROCESS_VM_WRITE            = 0x0020;
    public const uint PROCESS_VM_OPERATION        = 0x0008;
    public const uint PROCESS_QUERY_INFORMATION   = 0x0400;

    public const uint TH32CS_SNAPMODULE           = 0x00000008;
    public const uint TH32CS_SNAPMODULE32         = 0x00000010;
    public const uint TH32CS_SNAPPROCESS          = 0x00000002;

    public const uint MEM_COMMIT                  = 0x1000;
    public const uint PAGE_NOACCESS               = 0x0001;
    public const uint PAGE_READONLY               = 0x0002;
    public const uint PAGE_READWRITE              = 0x0004;
    public const uint PAGE_WRITECOPY              = 0x0008;
    public const uint PAGE_EXECUTE_READ           = 0x0020;
    public const uint PAGE_EXECUTE_READWRITE      = 0x0040;
    public const uint PAGE_EXECUTE_WRITECOPY      = 0x0080;
    public const uint PAGE_GUARD                  = 0x0100;

    public const uint TOKEN_ADJUST_PRIVILEGES     = 0x0020;
    public const uint TOKEN_QUERY                 = 0x0008;
    public const uint SE_PRIVILEGE_ENABLED        = 0x0002;
    public const int  ERROR_NOT_ALL_ASSIGNED      = 1300;
    public const int  ERROR_BAD_LENGTH            = 24;
    public const int  ERROR_NO_MORE_FILES         = 18;

    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint   AllocationProtect;
        public IntPtr RegionSize;
        public uint   State;
        public uint   Protect;
        public uint   Type;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct MODULEENTRY32W
    {
        public uint   dwSize;
        public uint   th32ModuleID;
        public uint   th32ProcessID;
        public uint   GlblcntUsage;
        public uint   ProccntUsage;
        public IntPtr modBaseAddr;
        public uint   modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExePath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PROCESSENTRY32W
    {
        public uint   dwSize;
        public uint   cntUsage;
        public uint   th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint   th32ModuleID;
        public uint   cntThreads;
        public uint   th32ParentProcessID;
        public int    pcPriClassBase;
        public uint   dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID
    {
        public uint LowPart;
        public int  HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress,
        [Out] byte[] lpBuffer, IntPtr nSize, out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress,
        byte[] lpBuffer, IntPtr nSize, out IntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress,
        out MEMORY_BASIC_INFORMATION lpBuffer, IntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Module32FirstW")]
    private static extern bool Module32FirstW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Module32NextW")]
    private static extern bool Module32NextW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Process32FirstW")]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Process32NextW")]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    // -- process / module discovery -----------------------------------------

    public static int[] FindProcessIds(string exeName)
    {
        List<int> ids = new List<int>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateToolhelp32Snapshot(processes) failed");

        try
        {
            PROCESSENTRY32W pe = new PROCESSENTRY32W();
            pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
            if (Process32FirstW(snap, ref pe))
            {
                do
                {
                    if (string.Equals(pe.szExeFile, exeName, StringComparison.OrdinalIgnoreCase))
                        ids.Add((int)pe.th32ProcessID);
                }
                while (Process32NextW(snap, ref pe));
            }
        }
        finally
        {
            CloseHandle(snap);
        }
        return ids.ToArray();
    }

    public static AblModuleInfo[] GetModules(int pid)
    {
        List<AblModuleInfo> modules = new List<AblModuleInfo>();
        IntPtr snap = INVALID_HANDLE_VALUE;
        int lastError = 0;

        // CreateToolhelp32Snapshot can transiently fail with ERROR_BAD_LENGTH
        // while the target is loading modules; retry briefly.
        for (int attempt = 0; attempt < 8; attempt++)
        {
            snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
            if (snap != INVALID_HANDLE_VALUE)
                break;
            lastError = Marshal.GetLastWin32Error();
            if (lastError != ERROR_BAD_LENGTH)
                break;
            System.Threading.Thread.Sleep(15);
        }

        if (snap == INVALID_HANDLE_VALUE)
            throw new Win32Exception(lastError, "CreateToolhelp32Snapshot(modules) failed for pid " + pid);

        try
        {
            MODULEENTRY32W me = new MODULEENTRY32W();
            me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W));
            if (Module32FirstW(snap, ref me))
            {
                do
                {
                    modules.Add(new AblModuleInfo(me.szModule, me.szExePath,
                        me.modBaseAddr.ToInt64(), (long)me.modBaseSize));
                }
                while (Module32NextW(snap, ref me));
            }
            else
            {
                int e = Marshal.GetLastWin32Error();
                if (e != ERROR_NO_MORE_FILES)
                    throw new Win32Exception(e, "Module32First failed for pid " + pid);
            }
        }
        finally
        {
            CloseHandle(snap);
        }
        return modules.ToArray();
    }

    // -- handle --------------------------------------------------------------

    public static IntPtr Open(int pid, out int error)
    {
        uint[] attempts = new uint[]
        {
            PROCESS_ALL_ACCESS,
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
        };

        error = 0;
        for (int i = 0; i < attempts.Length; i++)
        {
            IntPtr h = OpenProcess(attempts[i], false, pid);
            if (h != IntPtr.Zero)
                return h;
            error = Marshal.GetLastWin32Error();
        }
        return IntPtr.Zero;
    }

    public static void Close(IntPtr handle)
    {
        if (handle != IntPtr.Zero && handle != INVALID_HANDLE_VALUE)
            CloseHandle(handle);
    }

    // -- memory --------------------------------------------------------------

    private static IntPtr Validate(IntPtr hProcess, long address)
    {
        if (hProcess == IntPtr.Zero)
            throw new ArgumentException("null process handle");
        if (IntPtr.Size == 4 && (address < 0 || address > uint.MaxValue))
            throw new ArgumentOutOfRangeException("address", "address 0x" + address.ToString("X") + " is not reachable from a 32-bit process");
        return new IntPtr(address);
    }

    public static byte[] Read(IntPtr hProcess, long address, int size)
    {
        if (size <= 0 || size > 0x4000000)
            throw new ArgumentOutOfRangeException("size", "size must be between 1 and 64 MiB");

        byte[] buffer = new byte[size];
        IntPtr read;
        if (!ReadProcessMemory(hProcess, Validate(hProcess, address), buffer, new IntPtr(size), out read))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                string.Format("ReadProcessMemory failed at 0x{0:X} ({1} bytes)", address, size));
        if (read.ToInt64() != size)
            throw new InvalidOperationException(string.Format(
                "partial read at 0x{0:X}: {1} of {2} bytes", address, read.ToInt64(), size));
        return buffer;
    }

    public static int ReadInto(IntPtr hProcess, long address, byte[] buffer, int size)
    {
        if (buffer == null || size <= 0 || size > buffer.Length)
            throw new ArgumentOutOfRangeException("size");
        IntPtr read;
        if (!ReadProcessMemory(hProcess, Validate(hProcess, address), buffer, new IntPtr(size), out read))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                string.Format("ReadProcessMemory failed at 0x{0:X} ({1} bytes)", address, size));
        return (int)read.ToInt64();
    }

    public static int Write(IntPtr hProcess, long address, byte[] data)
    {
        if (data == null || data.Length == 0)
            throw new ArgumentException("nothing to write");
        IntPtr written;
        if (!WriteProcessMemory(hProcess, Validate(hProcess, address), data, new IntPtr(data.Length), out written))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                string.Format("WriteProcessMemory failed at 0x{0:X} ({1} bytes)", address, data.Length));
        return (int)written.ToInt64();
    }

    // -- pattern scan --------------------------------------------------------

    private static bool IsReadable(MEMORY_BASIC_INFORMATION mbi)
    {
        if (mbi.State != MEM_COMMIT)
            return false;
        if ((mbi.Protect & PAGE_GUARD) != 0)
            return false;
        uint readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        return (mbi.Protect & readable) != 0;
    }

    public static long[] Scan(IntPtr hProcess, long start, long size, byte[] pattern, byte[] mask, int maxResults)
    {
        if (pattern == null || pattern.Length == 0)
            throw new ArgumentException("empty pattern");
        if (mask == null || mask.Length != pattern.Length)
            throw new ArgumentException("mask length does not match pattern length");
        if (size <= 0)
            return new long[0];

        const int chunkSize = 1 << 20;
        List<long> hits = new List<long>();
        int patternLength = pattern.Length;
        int overlap = patternLength - 1;
        int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));

        long end = start + size;
        long cursor = start;

        while (cursor < end && (maxResults <= 0 || hits.Count < maxResults))
        {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQueryEx(hProcess, new IntPtr(cursor), out mbi, new IntPtr(mbiSize)) == IntPtr.Zero)
                break;

            long regionBase = mbi.BaseAddress.ToInt64();
            long regionEnd = regionBase + mbi.RegionSize.ToInt64();
            if (regionEnd <= cursor)
                break;

            if (!IsReadable(mbi))
            {
                cursor = regionEnd < end ? regionEnd : end;
                continue;
            }

            long segmentEnd = regionEnd < end ? regionEnd : end;
            while (cursor < segmentEnd && (maxResults <= 0 || hits.Count < maxResults))
            {
                long remaining = segmentEnd - cursor;
                int want = remaining > (long)(chunkSize + overlap) ? chunkSize + overlap : (int)remaining;
                if (want < patternLength)
                {
                    cursor = segmentEnd;
                    break;
                }

                byte[] buffer = new byte[want];
                int got = ReadInto(hProcess, cursor, buffer, want);
                if (got <= 0)
                {
                    cursor += 0x1000;
                    if (cursor > segmentEnd)
                        cursor = segmentEnd;
                    continue;
                }

                int limit = got - patternLength;
                for (int i = 0; i <= limit; i++)
                {
                    int j = 0;
                    while (j < patternLength && (buffer[i + j] & mask[j]) == pattern[j])
                        j++;
                    if (j == patternLength)
                    {
                        hits.Add(cursor + i);
                        if (maxResults > 0 && hits.Count >= maxResults)
                            break;
                    }
                }

                long step = got - overlap;
                if (step <= 0)
                    step = got;
                cursor += step;
            }
        }

        return hits.ToArray();
    }

    // -- privileges ----------------------------------------------------------

    public static bool EnablePrivilege(string name, out int error)
    {
        error = 0;
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
        {
            error = Marshal.GetLastWin32Error();
            return false;
        }

        try
        {
            LUID luid;
            if (!LookupPrivilegeValueW(null, name, out luid))
            {
                error = Marshal.GetLastWin32Error();
                return false;
            }

            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
            tp.PrivilegeCount = 1;
            tp.Privileges.Luid = luid;
            tp.Privileges.Attributes = SE_PRIVILEGE_ENABLED;

            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
            {
                error = Marshal.GetLastWin32Error();
                return false;
            }

            // AdjustTokenPrivileges returns TRUE even when the privilege was not
            // granted (ERROR_NOT_ALL_ASSIGNED on a non-elevated token).
            error = Marshal.GetLastWin32Error();
            return error != ERROR_NOT_ALL_ASSIGNED;
        }
        finally
        {
            CloseHandle(token);
        }
    }
}
'@

if (-not ('AblMem' -as [type])) {
    Add-Type -TypeDefinition $script:AblMemSource -Language CSharp -ErrorAction Stop
}

if (-not (Test-Path variable:script:MemHandles)) {
    $script:MemHandles = @{}
}

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

function ConvertTo-MemAddress {
    <#
    .SYNOPSIS
        Normalises an address value to [long].
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [object]$Value
    )

    if ($Value -is [System.IntPtr]) { return $Value.ToInt64() }
    if ($Value -is [System.UInt64]) { return [long]$Value }
    if ($Value -is [System.UInt32]) { return [long]$Value }

    if ($Value -is [string]) {
        $text = $Value.Trim()
        if ($text -match '^0[xX]') {
            return [Convert]::ToInt64($text.Substring(2), 16)
        }
        if ($text -match '^[0-9A-Fa-f]+$' -and $text -match '[A-Fa-f]') {
            return [Convert]::ToInt64($text, 16)
        }
        return [Convert]::ToInt64($text, 10)
    }

    return [Convert]::ToInt64($Value)
}

function Get-MemHandle {
    <#
    .SYNOPSIS
        Returns a cached process handle for the given PID, opening it if needed.
    #>
    [CmdletBinding()]
    [OutputType([System.IntPtr])]
    param(
        [Parameter(Mandatory)]
        [int]$ProcessId
    )

    if ($ProcessId -le 0) {
        throw "invalid PID $ProcessId"
    }

    if ($script:MemHandles.ContainsKey($ProcessId)) {
        $cached = $script:MemHandles[$ProcessId]
        if ($cached -ne [IntPtr]::Zero) { return $cached }
        $script:MemHandles.Remove($ProcessId)
    }

    $lastError = 0
    $handle = [AblMem]::Open($ProcessId, [ref]$lastError)
    if ($handle -eq [IntPtr]::Zero) {
        $message = (New-Object System.ComponentModel.Win32Exception($lastError)).Message
        throw ("OpenProcess failed for PID $ProcessId (Win32 error $lastError`: $message). Run elevated and call Enable-DebugPrivilege.")
    }

    $script:MemHandles[$ProcessId] = $handle
    return $handle
}

function Clear-MemHandle {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId)

    if ($script:MemHandles.ContainsKey($ProcessId)) {
        $handle = $script:MemHandles[$ProcessId]
        $script:MemHandles.Remove($ProcessId)
        [AblMem]::Close($handle)
    }
}

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

function Enable-DebugPrivilege {
    <#
    .SYNOPSIS
        Enables SeDebugPrivilege on the current process token.

    .DESCRIPTION
        Required to open most processes you do not own. Must be run from an
        elevated shell: a standard user token cannot hold SeDebugPrivilege, and
        AdjustTokenPrivileges then reports ERROR_NOT_ALL_ASSIGNED (1300).

    .OUTPUTS
        System.Boolean - $true when the privilege is enabled.

    .EXAMPLE
        Enable-DebugPrivilege
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $lastError = 0
    $ok = [AblMem]::EnablePrivilege('SeDebugPrivilege', [ref]$lastError)
    if (-not $ok) {
        if ($lastError -eq 1300) {
            Write-Warning 'SeDebugPrivilege was not assigned - the token is not elevated. Run PowerShell as Administrator.'
        }
        elseif ($lastError -ne 0) {
            $message = (New-Object System.ComponentModel.Win32Exception($lastError)).Message
            Write-Warning "EnablePrivilege failed (Win32 error $lastError`: $message)"
        }
    }
    return $ok
}

function Get-ProcessIdByName {
    <#
    .SYNOPSIS
        Returns the PID of a running process by executable name.

    .DESCRIPTION
        Matches the image name exactly (case-insensitive); '.exe' is appended
        when missing. With -All, every matching PID is returned (multi-instance
        games).

    .PARAMETER Name
        Image name, with or without the .exe suffix.

    .PARAMETER All
        Return all matching PIDs instead of the first.

    .OUTPUTS
        System.Int32, or System.Int32[] with -All.

    .EXAMPLE
        $pid = Get-ProcessIdByName 'notepad'
    #>
    [CmdletBinding()]
    [OutputType([int[]])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string]$Name,

        [switch]$All
    )

    process {
        $image = $Name.Trim()
        if ($image -notmatch '\.exe$') { $image = "$image.exe" }

        $ids = [AblMem]::FindProcessIds($image)
        if ($null -eq $ids -or $ids.Length -eq 0) {
            throw "process '$image' is not running"
        }

        if ($All) { return , $ids }
        return [int]$ids[0]
    }
}

function Get-ModuleInfo {
    <#
    .SYNOPSIS
        Returns base address, size and path for one loaded module of a process.

    .DESCRIPTION
        Walks the Toolhelp32 module snapshot. The module name match is
        case-insensitive and also accepts the name without the extension.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER ModuleName
        Module image name, e.g. 'game.exe' or 'client.dll'.

    .OUTPUTS
        PSCustomObject with ProcessId, Name, Path, BaseAddress, Size, EndAddress.

    .EXAMPLE
        Get-ModuleInfo -ProcessId $pid -ModuleName 'client.dll'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [int]$ProcessId,

        [Parameter(Mandatory, Position = 1)]
        [string]$ModuleName
    )

    $modules = [AblMem]::GetModules($ProcessId)
    if ($null -eq $modules -or $modules.Length -eq 0) {
        throw "no modules returned for PID $ProcessId (process exited, or access denied)"
    }

    $match = $modules | Where-Object { $_.Name -ieq $ModuleName }
    if (-not $match) {
        $bare = [System.IO.Path]::GetFileNameWithoutExtension($ModuleName)
        $match = $modules | Where-Object {
            $_.Name -ieq "$bare.exe" -or $_.Name -ieq "$bare.dll"
        }
    }
    if (-not $match) {
        throw "module '$ModuleName' is not loaded in PID $ProcessId"
    }

    $module = @($match)[0]
    [pscustomobject]@{
        ProcessId   = $ProcessId
        Name        = $module.Name
        Path        = $module.Path
        BaseAddress = [long]$module.Base
        Size        = [long]$module.Size
        EndAddress  = [long]$module.Base + [long]$module.Size
    }
}

function Get-ModuleBase {
    <#
    .SYNOPSIS
        Returns the base address of a loaded module as [long].

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER ModuleName
        Module image name.

    .OUTPUTS
        System.Int64

    .EXAMPLE
        Get-ModuleBase -ProcessId $pid -ModuleName 'client.dll'
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][string]$ModuleName
    )

    return (Get-ModuleInfo -ProcessId $ProcessId -ModuleName $ModuleName).BaseAddress
}

function Get-ModuleSize {
    <#
    .SYNOPSIS
        Returns the image size of a loaded module in bytes.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER ModuleName
        Module image name.

    .OUTPUTS
        System.Int64

    .EXAMPLE
        Get-ModuleSize -ProcessId $pid -ModuleName 'client.dll'
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][string]$ModuleName
    )

    return (Get-ModuleInfo -ProcessId $ProcessId -ModuleName $ModuleName).Size
}

function Read-Bytes {
    <#
    .SYNOPSIS
        Reads a raw byte range out of a target process.

    .DESCRIPTION
        ReadProcessMemory. Throws if the whole range cannot be read, so a
        truncated read never looks like success.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER Address
        Start address ([long], [IntPtr], or '0x...' string).

    .PARAMETER Size
        Number of bytes to read (1..64 MiB).

    .OUTPUTS
        System.Byte[]

    .EXAMPLE
        Read-Bytes -ProcessId $pid -Address $base -Size 16
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address,
        [Parameter(Mandatory, Position = 2)][int]$Size
    )

    $addressValue = ConvertTo-MemAddress $Address
    $handle = Get-MemHandle -ProcessId $ProcessId

    try {
        return [AblMem]::Read($handle, $addressValue, $Size)
    }
    catch [System.ComponentModel.Win32Exception] {
        Clear-MemHandle -ProcessId $ProcessId
        throw ("read failed at 0x{0:X} in PID {1}: {2}" -f $addressValue, $ProcessId, $_.Exception.Message)
    }
}

function Write-Bytes {
    <#
    .SYNOPSIS
        Writes a raw byte range into a target process.

    .DESCRIPTION
        WriteProcessMemory. Returns the number of bytes written; throws when
        the write fails.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER Address
        Destination address.

    .PARAMETER Bytes
        Byte array to write.

    .OUTPUTS
        System.Int32 - bytes written.

    .EXAMPLE
        Write-Bytes -ProcessId $pid -Address $addr -Bytes ([byte[]](0x90,0x90,0x90))
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address,
        [Parameter(Mandatory, Position = 2)][byte[]]$Bytes
    )

    $addressValue = ConvertTo-MemAddress $Address
    $handle = Get-MemHandle -ProcessId $ProcessId

    try {
        return [AblMem]::Write($handle, $addressValue, $Bytes)
    }
    catch [System.ComponentModel.Win32Exception] {
        Clear-MemHandle -ProcessId $ProcessId
        throw ("write failed at 0x{0:X} in PID {1}: {2}" -f $addressValue, $ProcessId, $_.Exception.Message)
    }
}

function Read-Int32 {
    <#
    .SYNOPSIS
        Reads a signed 32-bit integer.

    .EXAMPLE
        Read-Int32 -ProcessId $pid -Address 0x1234ABCD
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address
    )

    $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 4
    return [System.BitConverter]::ToInt32($bytes, 0)
}

function Read-Int64 {
    <#
    .SYNOPSIS
        Reads a signed 64-bit integer.

    .EXAMPLE
        Read-Int64 -ProcessId $pid -Address $addr
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address
    )

    $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 8
    return [System.BitConverter]::ToInt64($bytes, 0)
}

function Read-Float {
    <#
    .SYNOPSIS
        Reads a 32-bit IEEE-754 float.

    .EXAMPLE
        Read-Float -ProcessId $pid -Address $addr
    #>
    [CmdletBinding()]
    [OutputType([single])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address
    )

    $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 4
    return [System.BitConverter]::ToSingle($bytes, 0)
}

function Read-String {
    <#
    .SYNOPSIS
        Reads a UTF-8 / UTF-16 string from target memory.

    .DESCRIPTION
        Reads up to MaxLength characters and stops at the first NUL terminator.
        'Auto' peeks at the first wide character: UTF-16LE ASCII text has a zero
        high byte, which UTF-8 text does not.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER Address
        Start address of the string.

    .PARAMETER MaxLength
        Maximum characters to read (bytes = MaxLength * 2 for UTF-16).

    .PARAMETER Encoding
        UTF8 (default), Unicode (UTF-16LE), ASCII or Auto.

    .OUTPUTS
        System.String

    .EXAMPLE
        Read-String -ProcessId $pid -Address $addr -MaxLength 64
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address,
        [Parameter(Position = 2)][int]$MaxLength = 256,
        [ValidateSet('UTF8', 'Unicode', 'ASCII', 'Auto')][string]$Encoding = 'UTF8'
    )

    if ($MaxLength -le 0 -or $MaxLength -gt 0x100000) {
        throw 'MaxLength must be between 1 and 1048576'
    }

    $useWide = $false
    switch ($Encoding) {
        'Unicode' { $useWide = $true }
        'Auto' {
            try {
                $probe = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 2
                $useWide = ($probe[1] -eq 0)
            }
            catch {
                $useWide = $false
            }
        }
    }

    $size = if ($useWide) { $MaxLength * 2 } else { $MaxLength }
    $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size $size

    if ($useWide) {
        # UTF-16LE: the terminator is a 2-byte zero pair on an even boundary.
        $charCount = 0
        while (($charCount * 2) + 1 -lt $bytes.Length) {
            if ($bytes[$charCount * 2] -eq 0 -and $bytes[($charCount * 2) + 1] -eq 0) { break }
            $charCount++
        }
        if ($charCount -eq 0) { return '' }
        return [System.Text.Encoding]::Unicode.GetString($bytes, 0, $charCount * 2)
    }

    $nul = [Array]::IndexOf($bytes, [byte]0)
    if ($nul -eq 0) { return '' }
    if ($nul -gt 0) {
        $trimmed = New-Object 'byte[]' $nul
        [Array]::Copy($bytes, $trimmed, $nul)
        $bytes = $trimmed
    }
    if ($null -eq $bytes -or $bytes.Length -eq 0) { return '' }

    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

function Write-Int32 {
    <#
    .SYNOPSIS
        Writes a signed 32-bit integer.

    .EXAMPLE
        Write-Int32 -ProcessId $pid -Address $addr -Value 100
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address,
        [Parameter(Mandatory, Position = 2)][int]$Value
    )

    return (Write-Bytes -ProcessId $ProcessId -Address $Address -Bytes ([System.BitConverter]::GetBytes([int]$Value)))
}

function Read-Pointer {
    <#
    .SYNOPSIS
        Reads a 64-bit pointer (or 32-bit pointer in a 32-bit target).

    .DESCRIPTION
        Targets here are x64, so the default width is 8. Pass -PointerSize 4
        for a WOW64 process. A zero result is returned as 0 rather than thrown,
        which lets pointer-chain walks detect a dead chain.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER Address
        Address of the pointer slot.

    .PARAMETER PointerSize
        8 (default) or 4.

    .OUTPUTS
        System.Int64

    .EXAMPLE
        Read-Pointer -ProcessId $pid -Address $base
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Address,
        [ValidateSet(4, 8)][int]$PointerSize = 8
    )

    if ($PointerSize -eq 4) {
        $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 4
        return [long][System.BitConverter]::ToUInt32($bytes, 0)
    }

    $bytes = Read-Bytes -ProcessId $ProcessId -Address $Address -Size 8
    return [long][System.BitConverter]::ToUInt64($bytes, 0)
}

function Resolve-PointerChain {
    <#
    .SYNOPSIS
        Walks a Cheat Engine style pointer chain: [[base]+off1]+off2 ...

    .DESCRIPTION
        Starts at $Base, dereferences, adds each offset in order and
        dereferences again. The value returned is the address after the last
        offset, i.e. the field address - it is not dereferenced a final time.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER Base
        Static address of the base pointer (module base + static offset).

    .PARAMETER Offsets
        Offset list, outermost first.

    .OUTPUTS
        System.Int64

    .EXAMPLE
        Resolve-PointerChain -ProcessId $pid -Base ($base + 0x02A1B3C0) -Offsets @(0x10, 0x20, 0x1F8)
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Mandatory, Position = 1)][object]$Base,
        [Parameter(Mandatory, Position = 2)][long[]]$Offsets
    )

    $current = ConvertTo-MemAddress $Base
    foreach ($offset in $Offsets) {
        $pointer = Read-Pointer -ProcessId $ProcessId -Address $current
        if ($pointer -eq 0) { return [long]0 }
        $current = $pointer + $offset
    }
    return [long]$current
}

function ConvertFrom-Signature {
    <#
    .SYNOPSIS
        Parses an IDA style byte signature into a pattern/mask pair.

    .DESCRIPTION
        Accepts whitespace or comma separated tokens. '?' or '??' match a full
        byte; '4?' matches the high nibble only. Unspaced runs such as
        '488B??89' are split into byte pairs.

    .OUTPUTS
        PSCustomObject with Pattern ([byte[]]) and Mask ([byte[]]).

    .EXAMPLE
        ConvertFrom-Signature '48 8B ?? ?? 89'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Signature
    )

    $pattern = New-Object 'System.Collections.Generic.List[byte]'
    $mask = New-Object 'System.Collections.Generic.List[byte]'

    foreach ($rawToken in ($Signature -split '[\s,]+')) {
        $token = $rawToken.Trim()
        if ($token.Length -eq 0) { continue }
        if ($token -match '^0[xX]') { $token = $token.Substring(2) }

        $tokens = @($token)
        if ($token.Length -gt 2 -and ($token.Length % 2) -eq 0 -and $token -match '^[0-9A-Fa-f?*]+$') {
            $tokens = @()
            for ($i = 0; $i -lt $token.Length; $i += 2) {
                $tokens += $token.Substring($i, 2)
            }
        }

        foreach ($byteToken in $tokens) {
            if ($byteToken -eq '?' -or $byteToken -eq '??' -or $byteToken -eq '**') {
                $pattern.Add([byte]0)
                $mask.Add([byte]0)
                continue
            }
            if ($byteToken.Length -eq 1) { $byteToken = '0' + $byteToken }
            if ($byteToken.Length -ne 2 -or $byteToken -notmatch '^[0-9A-Fa-f?]{2}$') {
                throw "invalid signature token '$byteToken' in '$Signature'"
            }

            $value = 0
            $bits = 0
            if ($byteToken[0] -ne '?') {
                $value = $value -bor ([Convert]::ToInt32([string]$byteToken[0], 16) -shl 4)
                $bits = $bits -bor 0xF0
            }
            if ($byteToken[1] -ne '?') {
                $value = $value -bor [Convert]::ToInt32([string]$byteToken[1], 16)
                $bits = $bits -bor 0x0F
            }

            $pattern.Add([byte]$value)
            $mask.Add([byte]$bits)
        }
    }

    if ($pattern.Count -eq 0) {
        throw "signature '$Signature' contains no bytes"
    }

    [pscustomobject]@{
        Pattern = $pattern.ToArray()
        Mask    = $mask.ToArray()
        Length  = $pattern.Count
    }
}

function Find-Pattern {
    <#
    .SYNOPSIS
        Scans a module (or an explicit address range) for a byte signature.

    .DESCRIPTION
        Walks the range with VirtualQueryEx, skips non-committed, guard and
        no-access pages, and scans each readable region in 1 MiB chunks with
        pattern-length overlap, so a match straddling a chunk boundary is still
        found. Wildcards: '??' full byte, '4?' high nibble.

    .PARAMETER ProcessId
        Target PID.

    .PARAMETER ModuleName
        Module to scan. Required unless -Address is given.

    .PARAMETER Signature
        IDA style signature, e.g. '48 8B ?? ?? 89'.

    .PARAMETER Address
        Explicit scan start, overrides the module base.

    .PARAMETER Size
        Explicit scan length in bytes; defaults to the module image size.

    .PARAMETER MaxResults
        Stop after this many hits. 0 means no cap.

    .OUTPUTS
        System.Int64[] - absolute addresses.

    .EXAMPLE
        $hits = Find-Pattern -ProcessId $pid -ModuleName 'client.dll' -Signature '48 8B ?? ?? 89'
        $hits | ForEach-Object { '{0:X16} (+0x{1:X})' -f $_, ($_ - $base) }
    #>
    [CmdletBinding()]
    [OutputType([long[]])]
    param(
        [Parameter(Mandatory, Position = 0)][int]$ProcessId,
        [Parameter(Position = 1)][string]$ModuleName,
        [Parameter(Mandatory, Position = 2)][string]$Signature,
        [object]$Address,
        [long]$Size = 0,
        [int]$MaxResults = 100
    )

    $parsed = ConvertFrom-Signature -Signature $Signature

    if ($PSBoundParameters.ContainsKey('Address')) {
        $start = ConvertTo-MemAddress $Address
        if ($Size -le 0) {
            if (-not $ModuleName) {
                throw 'a -Size is required when scanning an explicit address without a module'
            }
            $Size = Get-ModuleSize -ProcessId $ProcessId -ModuleName $ModuleName
        }
    }
    else {
        if (-not $ModuleName) {
            throw 'ModuleName (or -Address) is required'
        }
        $module = Get-ModuleInfo -ProcessId $ProcessId -ModuleName $ModuleName
        $start = $module.BaseAddress
        if ($Size -le 0) { $Size = $module.Size }
    }

    $handle = Get-MemHandle -ProcessId $ProcessId
    $hits = [AblMem]::Scan($handle, [long]$start, [long]$Size, $parsed.Pattern, $parsed.Mask, $MaxResults)

    Write-Verbose ("scanned 0x{0:X} bytes at 0x{1:X}: {2} hit(s)" -f $Size, $start, $hits.Length)
    return , $hits
}

function Close-MemHandles {
    <#
    .SYNOPSIS
        Closes every cached process handle.

    .EXAMPLE
        Close-MemHandles
    #>
    [CmdletBinding()]
    param()

    foreach ($key in @($script:MemHandles.Keys)) {
        [AblMem]::Close($script:MemHandles[$key])
    }
    $script:MemHandles.Clear()
}

# --- example ---
# Dot-source, elevate, then walk a live process:
#
#   . .\mem.ps1
#   Enable-DebugPrivilege
#
#   $proc = Get-ProcessIdByName -Name notepad
#   $info = Get-ModuleInfo -ProcessId $proc -ModuleName notepad.exe
#   "base=0x{0:X} size=0x{1:X}" -f $info.BaseAddress, $info.Size
#
#   # Signature scan inside the module, then map hits back to RVA
#   $hits = Find-Pattern -ProcessId $proc -ModuleName notepad.exe -Signature '48 8B ?? ?? 89'
#   $hits | ForEach-Object { '{0:X16}  +0x{1:X}' -f $_, ($_ - $info.BaseAddress) }
#
#   # Typed read / write / pointer chain
#   Read-Int32   -ProcessId $proc -Address $hits[0]
#   Read-Float   -ProcessId $proc -Address ($hits[0] + 4)
#   Read-String  -ProcessId $proc -Address $hits[0] -MaxLength 32
#   $entity = Resolve-PointerChain -ProcessId $proc -Base ($info.BaseAddress + 0x02A1B3C0) -Offsets @(0x10, 0x20, 0x1F8)
#   Write-Int32  -ProcessId $proc -Address $entity -Value 100
#
#   Close-MemHandles
