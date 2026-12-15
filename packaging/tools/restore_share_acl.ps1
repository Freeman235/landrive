<#
.SYNOPSIS
  LanDrive 目录默认权限一键恢复脚本（CR-01 第 2.2 节）
  需要管理员右键使用 PowerShell 手动执行，确保任何时候都不会锁死宿主机共享数据。
.EXAMPLE
  .\restore_share_acl.ps1 -Path "D:\LanDriveData\shares"
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Path
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "请以管理员身份运行 PowerShell 执行此脚本！"
}

$resolved = (Resolve-Path -LiteralPath $Path).Path
if (-not (Test-Path -LiteralPath $resolved -PathType Container)) {
  throw "目标路径不是有效目录: $resolved"
}

Write-Host "正在恢复目录标准继承权限与 Users 读写权限: $resolved" -ForegroundColor Yellow
& icacls.exe $resolved /inheritance:e
if ($LASTEXITCODE -ne 0) { throw "icacls /inheritance:e failed" }

& icacls.exe $resolved /grant "BUILTIN\Users:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) { throw "icacls /grant Users failed" }

Write-Host "已成功恢复目录默认 NTFS 权限: $resolved" -ForegroundColor Green
