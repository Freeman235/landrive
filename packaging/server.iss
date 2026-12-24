; LanDrive Server Inno Setup 6 Script (Windows 10/11 x64 Host)
; Compliant with SPEC Section 9.1, 9.3 & CR-01 (No UPX, No hidden PowerShell Defender tampering)

#define MyAppName "LanDrive Server"
#ifndef MyAppVersion
#define MyAppVersion "2.1.7"
#endif
#define MyAppPublisher "LanDrive Project"
#define MyAppExeName "landrive-server.exe"
#define MyTrayExeName "landrive-server-tray.exe"

[Setup]
AppId={{8F6D31B0-9D4A-4A5E-9A2B-51D2C3A4E901}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
DisablePrecompiledFileVerifications=setupldr setupcustomstyle
SetupIconFile=landrive-server.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
OutputBaseFilename=LanDrive-Server-Setup
InfoAfterFile=server_notice.txt

[Languages]
Name: "default"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\dist\landrive-server.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\landrive-server-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "config.template.yaml"; DestDir: "{app}"; Flags: ignoreversion
Source: "landrive-server.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "tools\lock_share_acl.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion
Source: "tools\restore_share_acl.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion
Source: "..\build_cache\pgsql\*"; DestDir: "{app}\pgsql"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{commonappdata}\LanDrive Server"

[Icons]
Name: "{group}\LanDrive Web Admin"; Filename: "http://127.0.0.1:8443"; IconFilename: "{app}\landrive-server.ico"
Name: "{group}\LanDrive Server Tray"; Filename: "{app}\{#MyTrayExeName}"; IconFilename: "{app}\landrive-server.ico"
Name: "{autodesktop}\LanDrive 管理后台"; Filename: "http://127.0.0.1:8443"; IconFilename: "{app}\landrive-server.ico"
Name: "{group}\Uninstall LanDrive Server"; Filename: "{uninstallexe}"

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LanDriveServerTray"; ValueData: """{app}\{#MyTrayExeName}"""; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#MyTrayExeName}"; Description: "启动 LanDrive 服务端桌面通知伴侣"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
var
  DBModePage: TInputOptionWizardPage;
  ExtDBPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  DBModePage := CreateInputOptionPage(wpSelectDir,
    '数据库部署模式选择',
    '请选择 LanDrive 账号、权限与审计日志数据库的部署方式',
    '内置模式会自动在 ProgramData\LanDrive Server 初始化仅监听 127.0.0.1:5432 的便携版 PostgreSQL 16：',
    True, False);
  DBModePage.Add('内置便携 PostgreSQL 16（默认一键部署，推荐）');
  DBModePage.Add('连接已有 PostgreSQL 16 数据库');
  DBModePage.SelectedValueIndex := 0;

  ExtDBPage := CreateInputQueryPage(DBModePage.ID,
    '连接已有 PostgreSQL',
    '请输入现有 PostgreSQL 16 连接 URL',
    '请确保目标数据库已预先创建（例如 landrive）：');
  ExtDBPage.Add('Database URL:', False);
  ExtDBPage.Values[0] := 'postgres://postgres:postgres@127.0.0.1:5432/landrive?sslmode=disable';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = ExtDBPage.ID) and (DBModePage.SelectedValueIndex = 0) then
    Result := True;
end;

function GenerateRandomPassword(Len: Integer): String;
var
  Seed: String;
begin
  Seed := GetSHA256OfString(
    GetDateTimeString('yyyymmddhhnnss', '-', ':') + ':' +
    IntToStr(Random(2147483647)) + ':' +
    IntToStr(Random(2147483647)) + ':' +
    ExpandConstant('{tmp}') + ':' +
    GetComputerNameString()
  );
  Result := Copy(Seed, 1, Len);
end;

procedure WriteServerConfig(CfgPath, DbUrl: String);
var
  Content, CRLF: String;
begin
  CRLF := Chr(13) + Chr(10);
  Content :=
    'rpc_listen: "0.0.0.0:9443"' + CRLF +
    'admin_listen: "127.0.0.1:8443"' + CRLF +
    'admin_tls: false' + CRLF +
    'data_dir: "./data"' + CRLF +
    'database_url: "' + DbUrl + '"' + CRLF +
    'heartbeat_timeout_sec: 30' + CRLF;
  SaveStringToFile(CfgPath, Content, False);
end;

procedure SetupServicesAndFirewall(UseBundledPG: Boolean);
var
  ResultCode: Integer;
  AppDir, DataRoot, CfgPath, PgBin, PgData, PwFile, CmdFile, RandomPwd, DbUrl, BatContent, CRLF: String;
begin
  CRLF := Chr(13) + Chr(10);
  AppDir := ExpandConstant('{app}');
  DataRoot := ExpandConstant('{commonappdata}\LanDrive Server');
  ForceDirectories(DataRoot);
  CfgPath := DataRoot + '\config.yaml';
  PgBin := AppDir + '\pgsql\bin';
  PgData := DataRoot + '\pgdata';

  Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);

  if UseBundledPG then
  begin
    Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\sc.exe'), 'delete LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);

    RandomPwd := '';
    if not FileExists(PgData + '\PG_VERSION') then
    begin
      RandomPwd := GenerateRandomPassword(24);
      PwFile := ExpandConstant('{tmp}\ld_pg_pw.txt');
      SaveStringToFile(PwFile, RandomPwd, False);
      Exec(PgBin + '\initdb.exe',
        '-D "' + PgData + '" -U postgres -E UTF8 --locale=C -A scram-sha-256 --pwfile="' + PwFile + '"',
        PgBin, SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
      DeleteFile(PwFile);

      if not FileExists(PgData + '\PG_VERSION') then
      begin
        MsgBox('PostgreSQL 16 数据目录初始化失败 (initdb 退出码: ' + IntToStr(ResultCode) + ')，请检查杀毒软件是否拦截或磁盘空间是否充足。', mbError, MB_OK);
        Exit;
      end;

      SaveStringToFile(PgData + '\postgresql.conf',
        CRLF + 'listen_addresses = ''127.0.0.1''' + CRLF + 'port = 5432' + CRLF, True);
      DbUrl := 'postgres://postgres:' + RandomPwd + '@127.0.0.1:5432/landrive?sslmode=disable';
      WriteServerConfig(CfgPath, DbUrl);
    end;

    Exec(PgBin + '\pg_ctl.exe', 'register -N "LanDrive-PG" -D "' + PgData + '" -S auto', PgBin, SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\sc.exe'), 'failure LanDrive-PG reset= 86400 actions= restart/5000/restart/10000/restart/30000', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\net.exe'), 'start LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Sleep(2000);

    if RandomPwd <> '' then
    begin
      CmdFile := ExpandConstant('{tmp}\ld_createdb.cmd');
      BatContent :=
        '@echo off' + CRLF +
        'set PGPASSWORD=' + RandomPwd + CRLF +
        '"' + PgBin + '\createdb.exe" -h 127.0.0.1 -p 5432 -U postgres landrive' + CRLF;
      SaveStringToFile(CmdFile, BatContent, False);
      Exec(ExpandConstant('{cmd}'), '/C "' + CmdFile + '"', PgBin, SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
      DeleteFile(CmdFile);
    end;

    Exec(ExpandConstant('{sys}\sc.exe'),
      'create LanDrive-Server binPath= "\"' + AppDir + '\landrive-server.exe\" -config \"' + CfgPath + '\"" start= auto depend= LanDrive-PG DisplayName= "LanDrive Secure LAN Storage Server"',
      '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  end
  else
  begin
    WriteServerConfig(CfgPath, ExtDBPage.Values[0]);
    Exec(ExpandConstant('{sys}\sc.exe'),
      'create LanDrive-Server binPath= "\"' + AppDir + '\landrive-server.exe\" -config \"' + CfgPath + '\"" start= auto DisplayName= "LanDrive Secure LAN Storage Server"',
      '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  end;

  Exec(ExpandConstant('{sys}\sc.exe'), 'failure LanDrive-Server reset= 86400 actions= restart/5000/restart/10000/restart/30000', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="LanDrive TLS File Server"', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall add rule name="LanDrive TLS File Server" dir=in action=allow protocol=TCP localport=9443', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\net.exe'), 'start LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
end;

procedure StopExistingServices();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM landrive-server-tray.exe', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
  Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    StopExistingServices();
  end
  else if CurStep = ssPostInstall then
  begin
    SetupServicesAndFirewall(DBModePage.SelectedValueIndex = 0);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  AppDir, DataRoot, PromptText: String;
begin
  AppDir := ExpandConstant('{app}');
  DataRoot := ExpandConstant('{commonappdata}\LanDrive Server');
  if CurUninstallStep = usUninstall then
  begin
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM landrive-server-tray.exe', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);
    Exec(ExpandConstant('{sys}\sc.exe'), 'delete LanDrive-Server', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);

    Exec(ExpandConstant('{sys}\net.exe'), 'stop LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    Sleep(1000);
    Exec(ExpandConstant('{sys}\sc.exe'), 'delete LanDrive-PG', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);

    Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="LanDrive TLS File Server"', '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
    RegDeleteValue(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Run', 'LanDriveServerTray');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    DeleteFile(AppDir + '\landrive-server.log');
    DeleteFile(AppDir + '\config.yaml');
    DeleteFile(DataRoot + '\landrive-server.log');
    if not UninstallSilent then
    begin
      PromptText :=
        '服务端程序、系统服务及防火墙规则已卸载清理完毕。' + Chr(13) + Chr(10) + Chr(13) + Chr(10) +
        '是否同时彻底删除配置、100年自签 TLS 证书及内置账号权限数据库（' + DataRoot + '）？' + Chr(13) + Chr(10) +
        '（注：宿主机原共享目录中的真实业务文件绝不会被删除）';
      if MsgBox(PromptText, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataRoot, True, True, True);
        DelTree(AppDir + '\data', True, True, True);
        DelTree(AppDir + '\pgdata', True, True, True);
        RemoveDir(AppDir);
      end;
    end;
  end;
end;
