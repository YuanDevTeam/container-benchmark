"""A per-window package-local lease for the synthetic Caddy client identity."""

from __future__ import annotations

import base64
import ctypes
import os
import re
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from pathlib import Path

_FILES = {"certificate": "client.pem", "private-key": "client.key"}
_READ_ATTRIBUTES = 0x80
_DELETE = 0x10000
_GENERIC_WRITE = 0x40000000
_SHARE_READ = 1
_SHARE_READ_WRITE = 3
_CREATE_NEW = 1
_OPEN_EXISTING = 3
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000
_ATTRIBUTE_DIRECTORY = 0x10
_ATTRIBUTE_REPARSE_POINT = 0x400
_FILE_DISPOSITION_INFO = 4
_FILE_ATTRIBUTE_TAG_INFO = 9


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


class _AttributeTag(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("reparse_tag", wintypes.DWORD)]


class _WindowsFiles:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE
        dword = wintypes.DWORD
        pointer = ctypes.c_void_p
        signatures = {
            "CreateFileW": (
                [wintypes.LPCWSTR, dword, dword, pointer, dword, dword, handle],
                handle,
            ),
            "GetFileInformationByHandleEx": (
                [handle, ctypes.c_int, pointer, dword],
                wintypes.BOOL,
            ),
            "SetFileInformationByHandle": (
                [handle, ctypes.c_int, pointer, dword],
                wintypes.BOOL,
            ),
            "WriteFile": (
                [handle, ctypes.c_char_p, dword, pointer, pointer],
                wintypes.BOOL,
            ),
            "FlushFileBuffers": ([handle], wintypes.BOOL),
            "CloseHandle": ([handle], wintypes.BOOL),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(kernel, name)
            function.argtypes, function.restype = arguments, result
        self.kernel = kernel

    @contextmanager
    def open(self, path, *, directory=False, own=False, create=False):
        access = _READ_ATTRIBUTES | (_DELETE if own else 0)
        if create:
            access |= _GENERIC_WRITE
        flags = _OPEN_REPARSE_POINT | (_BACKUP_SEMANTICS if directory else 0)
        handle = self.kernel.CreateFileW(
            str(path),
            access,
            _SHARE_READ if create else _SHARE_READ_WRITE,
            None,
            _CREATE_NEW if create else _OPEN_EXISTING,
            flags,
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = _AttributeTag()
            if not self.kernel.GetFileInformationByHandleEx(
                handle,
                _FILE_ATTRIBUTE_TAG_INFO,
                ctypes.byref(info),
                ctypes.sizeof(info),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            if info.attributes & _ATTRIBUTE_REPARSE_POINT or (
                bool(info.attributes & _ATTRIBUTE_DIRECTORY) != directory
            ):
                raise ValueError("Caddy package identity path changed type")
            yield handle
        finally:
            self.kernel.CloseHandle(handle)

    def write(self, handle, data):
        written = wintypes.DWORD()
        if (
            not self.kernel.WriteFile(
                handle, data, len(data), ctypes.byref(written), None
            )
            or written.value != len(data)
            or not self.kernel.FlushFileBuffers(handle)
        ):
            raise OSError("Caddy package identity write did not complete")

    def remove(self, handle):
        disposition = ctypes.c_ubyte(1)
        if not self.kernel.SetFileInformationByHandle(
            handle,
            _FILE_DISPOSITION_INFO,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        ):
            raise ctypes.WinError(ctypes.get_last_error())


def _package_sid(family):
    userenv = ctypes.WinDLL("userenv")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32")
    pointer = ctypes.c_void_p
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(pointer),
    ]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.FreeSid.argtypes = [pointer]
    advapi.FreeSid.restype = pointer
    kernel.LocalFree.argtypes = [pointer]
    kernel.LocalFree.restype = pointer
    sid = pointer()
    if (
        userenv.DeriveAppContainerSidFromAppContainerName(family, ctypes.byref(sid))
        != 0
    ):
        raise ValueError("could not derive the benchmark package AppContainer SID")
    try:
        value = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return value.value
        finally:
            kernel.LocalFree(ctypes.cast(value, pointer))
    finally:
        advapi.FreeSid(sid)


def _acl(path, package_sid, *, initialize):
    encoded = base64.b64encode(str(path).encode("utf-16-le")).decode("ascii")
    script = r"""
$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('__PATH__'))
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$sidType = [Security.Principal.SecurityIdentifier]
$read = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor 0x100000
$rights = @{
    'S-1-5-18' = [int][Security.AccessControl.FileSystemRights]::FullControl
    'S-1-5-32-544' = [int][Security.AccessControl.FileSystemRights]::FullControl
    '__PACKAGE__' = $read
}
$rights[$owner.Value] = [int][Security.AccessControl.FileSystemRights]::FullControl
$item = Get-Item -LiteralPath $path -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
if (__INITIALIZE__) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $rights.Keys) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]$rights[$sid],
            'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    $item.SetAccessControl($acl)
}
$actual = $item.GetAccessControl()
$seen = @{}
if ($actual.GetOwner($sidType) -ne $owner -or
    $actual.AreAccessRulesProtected -ne __INITIALIZE__) {
    throw 'Unexpected identity owner'
}
foreach ($rule in $actual.GetAccessRules($true, $true, $sidType)) {
    $sid = $rule.IdentityReference.Value
    if (!$rights.ContainsKey($sid) -or $seen.ContainsKey($sid) -or
        $rule.AccessControlType -ne 'Allow' -or
        [int]$rule.FileSystemRights -ne $rights[$sid] -or
        $rule.IsInherited -eq __INITIALIZE__ -or
        $rule.PropagationFlags -ne 'None' -or
        ($item.PSIsContainer -and [int]$rule.InheritanceFlags -ne 3) -or
        (!$item.PSIsContainer -and [int]$rule.InheritanceFlags -ne 0)) {
        throw 'Unexpected identity ACL'
    }
    $seen[$sid] = $true
}
if ($seen.Count -ne $rights.Count) { throw 'Missing identity ACL' }
"""
    script = (
        script.replace("__PATH__", encoded)
        .replace("__PACKAGE__", package_sid)
        .replace("__INITIALIZE__", "$true" if initialize else "$false")
    )
    shell = (
        Path(os.environ["SYSTEMROOT"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    result = subprocess.run(
        [
            str(shell),
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(script.encode("utf-16-le")).decode("ascii"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        raise ValueError("Caddy package identity owner or ACL did not verify")


class CaddyIdentity:
    def __init__(self, local_state, family, node):
        self.local_state = local_state
        self.family = family
        self.node = node
        self.attempted_start = False
        self.removed = False
        self.directory = None

    @contextmanager
    def stage(self):
        if (
            self.directory is not None
            or not self.local_state.is_absolute()
            or (self.local_state.parts[-3:] != ("Packages", self.family, "LocalState"))
        ):
            raise ValueError("Caddy identity requires the installed benchmark package")
        sid = _package_sid(self.family)
        if not re.fullmatch(r"S-1-15-2-(?:[0-9]+-){6}[0-9]+", sid or ""):
            raise ValueError("invalid benchmark AppContainer SID")
        files = _WindowsFiles()
        with (
            ExitStack() as parents,
            ExitStack() as directory,
            ExitStack() as identities,
        ):
            for parent in (*reversed(self.local_state.parents), self.local_state):
                parents.enter_context(files.open(parent, directory=True))
            root = self.directory = Path(
                tempfile.mkdtemp(prefix="vole-caddy-", dir=self.local_state)
            )
            directory_handle = directory.enter_context(
                files.open(root, directory=True, own=True)
            )
            members = {}
            self.paths = {field: root / name for field, name in _FILES.items()}
            try:
                _acl(root, sid, initialize=True)
                for field, path in self.paths.items():
                    handle = identities.enter_context(
                        files.open(path, own=True, create=True)
                    )
                    members[field] = handle
                    _acl(path, sid, initialize=False)
                    data = self.node[field].encode("ascii")
                    if not 0 < len(data) <= 65536:
                        raise ValueError(
                            "Caddy client identity is outside the fixture bounds"
                        )
                    files.write(handle, data)
                yield self.node | {
                    field: str(path) for field, path in self.paths.items()
                }
            finally:
                if not self.attempted_start:
                    self._remove(
                        files, directory, directory_handle, identities, members
                    )

    def _remove(self, files, directory, directory_handle, identities, members):
        for handle in members.values():
            files.remove(handle)
        identities.close()
        if not all(_absent(path) for path in self.paths.values()):
            raise RuntimeError("owned Caddy identity files did not disappear")
        files.remove(directory_handle)
        directory.close()
        if not _absent(self.directory):
            raise RuntimeError("owned Caddy identity directory did not disappear")
        self.removed = True

    def closing_after_join(self):
        """Authorize scope exit after the caller proves Stop and Session Host exit."""
        self.attempted_start = False
