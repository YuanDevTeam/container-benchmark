"""User-owned native Windows staging for synthetic benchmark credentials."""

from __future__ import annotations

import base64
import os
import subprocess
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def private_windows_root() -> Path:
    """Create or verify a private NTFS staging root without elevation."""
    if os.name != "nt":
        raise OSError("Windows benchmark credentials require a native Windows host")
    root = Path(os.environ["LOCALAPPDATA"]) / "VoleBenchmarkPrivate"
    encoded_path = base64.b64encode(str(root).encode("utf-16-le")).decode("ascii")
    script = r"""
$ErrorActionPreference = 'Stop'
$p = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('__PATH__'))
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$trusted = @($owner.Value, 'S-1-5-18', 'S-1-5-32-544')
if (![IO.Directory]::Exists($p)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $trusted) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    [IO.Directory]::CreateDirectory($p, $acl) | Out-Null
}
$d = Get-Item -LiteralPath $p -Force
if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
$actual = $d.GetAccessControl()
if (!$actual.AreAccessRulesProtected -or
    $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $owner -or
    @($actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and
            $_.IdentityReference.Value -notin $trusted }).Count) {
    throw 'Windows fixture staging access is not private'
}
""".replace("__PATH__", encoded_path)
    shell = (
        Path(os.environ["SYSTEMROOT"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    command = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-EncodedCommand", command],
        check=True,
        timeout=15,
        stdout=subprocess.DEVNULL,
    )
    return root.resolve(strict=True)


def private_windows_path(path: Path) -> Path:
    path = Path(path).absolute()
    root = private_windows_root()
    if ".." in path.parts or not path.is_relative_to(root) or root == path:
        raise ValueError(
            "fixture secrets require a child of the verified user-private root"
        )
    for parent in (path, *path.parents):
        if parent == root:
            break
        if parent.exists() and getattr(parent.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("fixture secrets cannot use a Windows reparse point")
    return path
