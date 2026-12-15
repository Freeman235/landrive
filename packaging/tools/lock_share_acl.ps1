<#
.SYNOPSIS
  LanDrive 可选手动硬隔离运维脚本（CR-01 第 2.2 节）
  需要管理员右键使用 PowerShell 手动执行，严禁由主程序或安装脚本自动调用。
.DESCRIPTION
  移除宿主机普通 Users 组对底层真实共享目录的直接读写权限，仅保留 SYSTEM（LanDrive-Server 服务账号）
  与 Administrators 完全控制权，防止普通用户绕过 LanDrive 客户端直接打开底层文件。
.EXAMPLE
  .\lock_share_acl.ps1 -Path "D:\LanDriveData\shares"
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

Write-Host "正在收紧目录权限（仅保留 SYSTEM 与 Administrators 完全控制）: $resolved" -ForegroundColor Yellow
& icacls.exe $resolved /inheritance:r
if ($LASTEXITCODE -ne 0) { throw "icacls /inheritance:r failed" }

& icacls.exe $resolved /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed" }

& icacls.exe $resolved /remove:g "BUILTIN\Users" "NT AUTHORITY\Authenticated Users" 2>$null | Out-Null

Write-Host "已完成权限收紧！宿主机日常访问请统一通过 LanDrive 客户端挂载盘（如 Z: 盘）进行。" -ForegroundColor Green
Write-Host "如需恢复普通用户访问，请随时执行: .\restore_share_acl.ps1 -Path `"$resolved`""
