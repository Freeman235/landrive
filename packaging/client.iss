; LanDrive Client Inno Setup 6 Script (Windows 7 SP1 / Windows 10 / Windows 11 x64)
; Compliant with SPEC Section 9.2 & 9.3 (Go 1.20 binary + signed winfsp.msi via standard /qb UI)

#define MyAppName "LanDrive Client"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "LanDrive Project"
#define MyAppExeName "landrive-client.exe"

[Setup]
AppId={{4E2A9B74-84C7-4D0E-A6C9-73C8B0F1A202}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=6.1sp1
PrivilegesRequired=admin
UsedUserAreasWarning=no
SetupIconFile=landrive.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=yes
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
OutputBaseFilename=LanDrive-Client-Setup

[Languages]
Name: "default"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式 (&D)"; GroupDescription: "附加选项:"
Name: "autostart"; Description: "开机自动启动 LanDrive 客户端 (&A)"; GroupDescription: "附加选项:"

[Files]
Source: "..\dist\landrive-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "landrive.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build_cache\winfsp.msi"; DestDir: "{tmp}"; Flags: ignoreversion deleteafterinstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LanDriveClient"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 LanDrive 客户端"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{userappdata}\LanDrive"

[Code]
function IsWinFspInstalled(): Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\WinFsp') or
            RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\WinFsp') or
            FileExists(ExpandConstant('{pf32}\WinFsp\bin\winfsp-x64.dll')) or
            FileExists(ExpandConstant('{pf64}\WinFsp\bin\winfsp-x64.dll'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not IsWinFspInstalled() then
    begin
      { SPEC 9.2.1: Standard elevated msiexec /qb with visible progress bar (never hidden window) }
      Exec(ExpandConstant('{sys}\msiexec.exe'),
        '/i "' + ExpandConstant('{tmp}\winfsp.msi') + '" /qb /norestart',
        '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    { Safely terminate tray process so WinFsp virtual drive unmounts cleanly before file removal }
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM landrive-client.exe', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Sleep(800);
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'LanDriveClient');
  end;
end;
