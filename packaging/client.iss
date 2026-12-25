; LanDrive Client v2.0 Inno Setup 6 Script (Windows 7 SP1 / Windows 10 / Windows 11 x64)
; Go 1.20 binary + signed winfsp.msi + immediate WinFsp service activation (mount without reboot)

#define MyAppName "LanDrive Client"
#ifndef MyAppVersion
#define MyAppVersion "2.2.3"
#endif
#define MyAppPublisher "LanDrive Project"
#define MyAppExeName "landrive-client.exe"

[Setup]
AppId={{4E2A9B74-84C7-4D0E-A6C9-73C8B0F1A202}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=6.1sp1
PrivilegesRequired=admin
DisablePrecompiledFileVerifications=setupldr setupcustomstyle
UsedUserAreasWarning=no
SetupIconFile=landrive-client.ico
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
Name: "autostart"; Description: "开机自动启动 LanDrive 客户端（最小化至托盘） (&A)"; GroupDescription: "附加选项:"

[Files]
Source: "..\dist\landrive-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "landrive-client.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build_cache\winfsp.msi"; DestDir: "{tmp}"; Flags: ignoreversion deleteafterinstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\landrive-client.ico"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\landrive-client.ico"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LanDriveClient"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{win}\explorer.exe"; Parameters: """{app}\{#MyAppExeName}"""; Description: "立即启动 LanDrive 客户端"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\LanDrive"

[Code]
function IsWinFspInstalled(): Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\WinFsp') or
            RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\WinFsp') or
            FileExists(ExpandConstant('{pf32}\WinFsp\bin\winfsp-x64.dll')) or
            FileExists(ExpandConstant('{pf64}\WinFsp\bin\winfsp-x64.dll'));
end;

procedure ActivateWinFspServices();
var
  ResultCode: Integer;
begin
  { Activate WinFsp kernel driver and launcher service immediately so drives mount without rebooting PC }
  Exec(ExpandConstant('{sys}\sc.exe'), 'start WinFsp', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'start WinFsp.Launcher', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
end;

procedure SafeCopySystemDLL(SrcPath, DstPath: String);
var
  OldPath: String;
begin
  if not FileExists(SrcPath) then
    Exit;
  if FileCopy(SrcPath, DstPath, False) then
    Exit;
  OldPath := DstPath + '.old';
  DeleteFile(OldPath);
  if RenameFile(DstPath, OldPath) then
  begin
    if not FileCopy(SrcPath, DstPath, False) then
      RenameFile(OldPath, DstPath);
  end;
end;

procedure ConfigureWinFspWoW64Provider();
var
  RootDir, BinDir, SrcX64, SrcX86: String;
begin
  { Fix 32-bit (WoW64) apps showing WinFsp network drives as red-X "Disconnected Network Drive" }
  BinDir := '';
  if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\WinFsp', 'SxsDir', RootDir) and (RootDir <> '') then
    BinDir := RemoveBackslashUnlessRoot(RootDir) + '\bin'
  else if RegQueryStringValue(HKLM, 'SOFTWARE\WinFsp', 'SxsDir', RootDir) and (RootDir <> '') then
    BinDir := RemoveBackslashUnlessRoot(RootDir) + '\bin'
  else if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\WinFsp', 'InstallDir', RootDir) and (RootDir <> '') then
    BinDir := RemoveBackslashUnlessRoot(RootDir) + '\bin'
  else if RegQueryStringValue(HKLM, 'SOFTWARE\WinFsp', 'InstallDir', RootDir) and (RootDir <> '') then
    BinDir := RemoveBackslashUnlessRoot(RootDir) + '\bin'
  else if FileExists(ExpandConstant('{pf32}\WinFsp\bin\winfsp-x64.dll')) then
    BinDir := ExpandConstant('{pf32}\WinFsp\bin')
  else if FileExists(ExpandConstant('{pf64}\WinFsp\bin\winfsp-x64.dll')) then
    BinDir := ExpandConstant('{pf64}\WinFsp\bin');

  if BinDir = '' then
    Exit;

  SrcX64 := BinDir + '\winfsp-x64.dll';
  SrcX86 := BinDir + '\winfsp-x86.dll';
  if (not FileExists(SrcX64)) or (not FileExists(SrcX86)) then
    Exit;

  SafeCopySystemDLL(SrcX64, ExpandConstant('{sys}\winfsp-np.dll'));
  SafeCopySystemDLL(SrcX86, ExpandConstant('{syswow64}\winfsp-np.dll'));
  if FileExists(ExpandConstant('{sys}\winfsp-np.dll')) and FileExists(ExpandConstant('{syswow64}\winfsp-np.dll')) then
  begin
    RegWriteExpandStringValue(
      HKLM,
      'SYSTEM\CurrentControlSet\Services\WinFsp.Np\NetworkProvider',
      'ProviderPath',
      '%SystemRoot%\System32\winfsp-np.dll'
    );
  end;
end;

procedure StopRunningClient();
var
  ResultCode: Integer;
begin
  { Gracefully stop the LanDrive-Client SYSTEM service first (net stop waits synchronously for clean WinFsp unmount) }
  Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-Client', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM landrive-client.exe', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM landrive-client.exe', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;

procedure InstallAndStartClientService();
var
  ResultCode: Integer;
  DataDir: String;
  UpdatesDir: String;
  BinPathArg: String;
begin
  DataDir := ExpandConstant('{commonappdata}\LanDriveClient');
  UpdatesDir := DataDir + '\Updates';
  ForceDirectories(DataDir);
  ForceDirectories(UpdatesDir);

  { Secure %ProgramData%\LanDriveClient: SYSTEM & Administrators full inherited control;
    Authenticated Users get non-inherited Traverse/Read on root (so client.yaml stays locked to SYSTEM/Admins)
    and inherited Read/Execute on Updates\ so desktop users can run verified update installers. }
  Exec(ExpandConstant('{sys}\icacls.exe'),
    '"' + DataDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-11:(RX)"',
    '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\icacls.exe'),
    '"' + UpdatesDir + '" /grant:r "*S-1-5-11:(OI)(CI)(RX)"',
    '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);

  { Clean up legacy v2.0.18/v2.0.19 elevated scheduled task now superseded by native SYSTEM service }
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "LanDriveClientElevated" /F', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);

  BinPathArg := 'binPath= "\"' + ExpandConstant('{app}\landrive-client.exe') + '\" --service"';
  Exec(ExpandConstant('{sys}\sc.exe'), 'query LanDrive-Client', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  if ResultCode <> 0 then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'),
      'create LanDrive-Client ' + BinPathArg + ' start= auto DisplayName= "LanDrive Virtual Drive Service"',
      '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  end
  else
  begin
    Exec(ExpandConstant('{sys}\sc.exe'),
      'config LanDrive-Client ' + BinPathArg + ' start= auto DisplayName= "LanDrive Virtual Drive Service"',
      '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  end;
  Exec(ExpandConstant('{sys}\sc.exe'),
    'description LanDrive-Client "LanDrive 虚拟磁盘后台挂载服务（SYSTEM 全局挂载本地盘与网络盘，支持 Win7/Win10/Win11）"',
    '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'),
    'failure LanDrive-Client reset= 86400 actions= restart/5000/restart/10000/restart/30000',
    '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\net.exe'), 'start LanDrive-Client', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    StopRunningClient();
  end
  else if CurStep = ssPostInstall then
  begin
    { Clean up legacy v1 Explorer right-click menu entry if upgrading from v1.0 }
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\*\shell\LanDriveInspectLock');

    if not IsWinFspInstalled() then
    begin
      { Standard elevated msiexec /qb with visible progress bar (never hidden window) }
      Exec(ExpandConstant('{sys}\msiexec.exe'),
        '/i "' + ExpandConstant('{tmp}\winfsp.msi') + '" /qb /norestart',
        '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode);
      Sleep(800);
    end;
    ActivateWinFspServices();
    ConfigureWinFspWoW64Provider();
    { Allow mapped network drives to stay shared between standard and elevated UAC sessions after next logon }
    RegWriteDWordValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLinkedConnections', 1);
    InstallAndStartClientService();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningClient();
    Exec(ExpandConstant('{sys}\sc.exe'), 'delete LanDrive-Client', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'LanDriveClient');
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "LanDriveClientElevated" /F', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\*\shell\LanDriveInspectLock');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if DirExists(ExpandConstant('{userappdata}\LanDrive')) or DirExists(ExpandConstant('{commonappdata}\LanDriveClient')) then
    begin
      if not UninstallSilent() then
      begin
        if MsgBox('是否同时删除保存的磁盘连接配置与受信任服务器指纹？' + #13#10 + '（若计划重新安装或升级，建议选择“否”保留配置）', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        begin
          DelTree(ExpandConstant('{userappdata}\LanDrive'), True, True, True);
          DelTree(ExpandConstant('{commonappdata}\LanDriveClient'), True, True, True);
        end;
      end;
    end;
  end;
end;
