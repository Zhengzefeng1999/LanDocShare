; LanDocShare 安装包脚本（Inno Setup 6）
;
; 由 packaging/build-installer.ps1 调用并传入三个预定义值：
;   /DAppVersion=1.2.28                         版本号
;   /DPayloadDir=<解压好的程序目录>              便携版（自带运行时）的程序文件，不要以反斜杠结尾
;   /DOutputDir=<输出目录>                       生成的 Setup.exe 放哪里，不要以反斜杠结尾
;
; 设计上的几条硬约束（改之前先看）：
;   1. 安装目录里【只放】发布包里原有的文件。程序的一键更新会用新的发布包覆盖安装目录，
;      这里额外塞进去的文件更新后会不见，开始菜单里指向它的快捷方式就成了死链。
;   2. 只装给当前用户，不需要管理员。装进 Program Files 的话普通用户没有写权限，
;      程序自带的一键更新（覆盖自己所在目录）会失败。
;   3. 正在运行的实例由下面的 [Code] 关闭。本程序点窗口的 × 只是缩到托盘，
;      Inno 自带的「自动关闭应用程序」对它无效。
; 本文件含中文，必须保持 UTF-8 带 BOM。
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef PayloadDir
  #error 必须传入 /DPayloadDir=<程序文件目录>
#endif
#ifndef OutputDir
  #define OutputDir "..\..\distribution"
#endif

#define MyAppName "LanDocShare"
#define MyAppExeName "LanDocShare.exe"
; 与桌面程序 AutostartManager 用的值名一致（HKCU\Software\Microsoft\Windows\CurrentVersion\Run）
#define MyRunValueName "LanDocShare"

[Setup]
; AppId 一经发布就不能再改：以后升级安装、卸载、在「应用和功能」里的条目都靠它认出是同一个软件
AppId={{2D47CDC9-8C80-4FF9-AA73-37A7C1E9C914}
AppName={#MyAppName}
AppVersion={#AppVersion}
AppVerName={#MyAppName} {#AppVersion}
AppPublisher=LanDocShare
AppPublisherURL=https://github.com/Zhengzefeng1999/LanDocShare
AppUpdatesURL=https://github.com/Zhengzefeng1999/LanDocShare/releases
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#MyAppName}
PrivilegesRequired=lowest
; 不允许用 /ALLUSERS 强制装给所有用户（见文件开头的第 2 条）
PrivilegesRequiredOverridesAllowed=
; 程序是 64 位；Windows on ARM 用 x64 兼容层也能跑
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
DefaultDirName={localappdata}\Programs\{#MyAppName}
; 保留「选择目录」这一页，方便有人想放到 D 盘
DisableDirPage=no
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
CloseApplications=no
RestartApplications=no
OutputDir={#OutputDir}
OutputBaseFilename={#MyAppName}-Setup-{#AppVersion}
SetupIconFile=..\landoc.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/ultra64
LZMAUseSeparateProcess=yes
SolidCompression=yes
WizardStyle=modern

[Languages]
; 简体中文语言包：Inno Setup 官方安装包不带，取自其源码仓库的 Unofficial 目录（jrsoftware/issrc）
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"; GroupDescription: "{cm:TaskGroupShortcuts}"
Name: "autostart"; Description: "{cm:TaskAutoStart}"; GroupDescription: "{cm:TaskGroupOther}"

[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; 开始菜单里直接放一项，不再套一层文件夹
Name: "{userprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{userdesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; 与托盘菜单「开机自动启动」写的是同一个值，所以装完后托盘菜单里会显示为已勾选。
; 卸载时由 Inno 恢复安装前的值（如果以前手工解压的版本已经开过自启动，会还原成指向那一份）。
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyRunValueName}"; ValueData: """{app}\{#MyAppExeName}"" --autostart"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; 最后一页的「运行 LanDocShare」勾选项；静默安装时不启动
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:AutoStartProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent

[CustomMessages]
TaskGroupShortcuts=附加快捷方式：
TaskDesktopIcon=在桌面创建快捷方式(&D)
TaskGroupOther=其他任务：
TaskAutoStart=开机自动启动（推荐。不自动启动的话，电脑重启后你共享的库别人就搜不到）(&S)
AppRunning=检测到 LanDocShare 正在运行（%1）。%n%n安装前需要先退出它。%n%n点「确定」：自动退出并继续安装%n点「取消」：放弃本次安装
AppStillRunning=没能退出正在运行的 LanDocShare。%n%n请先在右下角托盘图标上点右键 →「退出 LanDocShare」，然后重新运行安装程序。
InstallAborted=安装已取消：LanDocShare 仍在运行。
OtherCopyRunning=检测到另一份 LanDocShare 正在运行：%1%n%n本机同一时间只能运行一份。请先在右下角托盘图标上点右键 →「退出 LanDocShare」，再用桌面快捷方式启动刚安装的这一份。
RemoveUserData=要同时删除本机的账号、设置和索引数据吗？%n%n• 选「是」：全部删除。只删 %1，你的原始文档不受影响；以后要用得重新登录并重建索引%n• 选「否」：保留，以后重新安装还能接着用%n• 选「取消」：放弃卸载
HubDataKept=这台电脑是登记中心，保存着全院的账号库。%n%n卸载程序不会删除它的数据，%1 原样保留，以免影响所有人登录。确实要清理请手工处理。
WebView2Missing=没有检测到 Microsoft Edge WebView2 运行时（Windows 10 / 11 一般自带）。%n%nLanDocShare 的界面需要它才能显示。如果运行后看不到窗口，请联系管理员安装 WebView2 运行时。

[Code]
{ 把模板里的 %1 换成 Value（Inno 的脚本环境里没有 Fmt 之类的格式化函数） }
function Fill1(const Template, Value: String): String;
var
  P: Integer;
begin
  Result := Template;
  P := Pos('%1', Result);
  if P > 0 then
    Result := Copy(Result, 1, P - 1) + Value + Copy(Result, P + 2, Length(Result));
end;

const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  DataDirName = 'LanDocShare';

var
  gRemoveUserData: Boolean;
  gHubStateDetected: Boolean;

{ 取出「从 Dir 目录里运行」的 LanDocShare.exe 的进程号。
  只认安装目录里的实例：同一台机器上别的目录里可能还有以前手工解压的一份，那份由用户自己处理，这里不动它。 }
function ConnectWmi(): Variant;
var
  Locator: Variant;
begin
  Locator := CreateOleObject('WbemScripting.SWbemLocator');
  Result := Locator.ConnectServer('.', 'root\cimv2', '', '');
end;

{ 查询所有 LanDocShare.exe 进程。返回值是 WMI 结果集；查询失败时返回空值。 }
function QueryLanDocProcesses(): Variant;
begin
  Result := Unassigned;
  try
    Result := ConnectWmi().ExecQuery('SELECT ProcessId, ExecutablePath FROM Win32_Process WHERE Name = "LanDocShare.exe"');
  except
    { WMI 查询失败：按「没发现」处理。文件如果真被占用，Inno 会提示重试或重启。 }
    Result := Unassigned;
  end;
end;

{ 取出「从 Dir 目录里运行」的 LanDocShare.exe 的进程号。
  只认安装目录里的实例：同一台机器上别的目录里可能还有以前手工解压的一份，那份由用户自己处理，这里不动它。 }
procedure CollectPidsInDir(const Dir: String; var PIDs: TArrayOfString);
var
  Items, Item: Variant;
  Prefix: String;
  I, N, Len: Integer;
begin
  SetArrayLength(PIDs, 0);
  N := 0;
  Prefix := Lowercase(AddBackslash(Dir));
  Len := Length(Prefix);
  Items := QueryLanDocProcesses();
  if VarIsEmpty(Items) then Exit;
  try
    SetArrayLength(PIDs, Items.Count);
    for I := 0 to Items.Count - 1 do
    begin
      Item := Items.ItemIndex(I);
      { 拿不到路径的进程（比如别人以管理员身份运行的）一律当作「不是这个目录的」 }
      if VarIsNull(Item.ExecutablePath) then Continue;
      if Copy(Lowercase(Trim(String(Item.ExecutablePath))), 1, Len) = Prefix then
      begin
        PIDs[N] := IntToStr(Item.ProcessId);
        N := N + 1;
      end;
    end;
  finally
    SetArrayLength(PIDs, N);
  end;
end;

{ 在 Dir 【之外】运行着的 LanDocShare.exe 的完整路径，多份时每行一个；没有则返回空串 }
function FindOtherCopiesRunning(const Dir: String): String;
var
  Items, Item: Variant;
  Prefix, ExePath: String;
  I: Integer;
begin
  Result := '';
  Prefix := Lowercase(AddBackslash(Dir));
  Items := QueryLanDocProcesses();
  if VarIsEmpty(Items) then Exit;
  try
    for I := 0 to Items.Count - 1 do
    begin
      Item := Items.ItemIndex(I);
      if VarIsNull(Item.ExecutablePath) then Continue;
      ExePath := Trim(String(Item.ExecutablePath));
      if Copy(Lowercase(ExePath), 1, Length(Prefix)) <> Prefix then
        Result := Result + ExePath + #13#10;
    end;
  except
    Result := '';
  end;
end;

procedure KillPids(const PIDs: TArrayOfString; const Force: Boolean);
var
  I, Code: Integer;
  Extra: String;
begin
  Extra := '';
  if Force then Extra := '/F ';
  for I := 0 to GetArrayLength(PIDs) - 1 do
    Exec(ExpandConstant('{sys}\taskkill.exe'), Extra + '/PID ' + PIDs[I], '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ 关闭安装目录里正在运行的实例。Interactive=True 时先征求用户同意（静默安装不询问，直接关）。
  返回 True = 可以继续。 }
function CloseRunningInAppDir(const Dir: String; const Interactive: Boolean): Boolean;
var
  PIDs, Left: TArrayOfString;
begin
  Result := True;
  CollectPidsInDir(Dir, PIDs);
  if GetArrayLength(PIDs) = 0 then Exit;
  if Interactive and (MsgBox(Fill1(CustomMessage('AppRunning'), Dir), mbConfirmation, MB_OKCANCEL) = IDCANCEL) then
  begin
    Result := False;
    Exit;
  end;
  { 先礼后兵：先发关闭消息，给程序机会把索引和日志收尾；3 秒还在的再强制结束 }
  KillPids(PIDs, False);
  Sleep(3000);
  CollectPidsInDir(Dir, Left);
  KillPids(Left, True);
  Sleep(500);
  CollectPidsInDir(Dir, Left);
  if GetArrayLength(Left) > 0 then
  begin
    if not WizardSilent and not UninstallSilent then
      MsgBox(CustomMessage('AppStillRunning'), mbError, MB_OK);
    Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not CloseRunningInAppDir(ExpandConstant('{app}'), not WizardSilent) then
    Result := CustomMessage('InstallAborted');
end;

function IsWebView2RuntimePresent(): Boolean;
var
  Pv: String;
begin
  Result := False;
  if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Pv) or
     RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Pv) or
     RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Pv) then
    Result := (Pv <> '') and (Pv <> '0.0.0.0');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Others: String;
begin
  if CurStep <> ssPostInstall then Exit;
  if WizardSilent then Exit;
  { 另一个目录里还有一份在跑：新装的这份启动后只会把旧的那份窗口叫出来，用户会以为「装了没用」 }
  Others := FindOtherCopiesRunning(ExpandConstant('{app}'));
  if Others <> '' then
    MsgBox(Fill1(CustomMessage('OtherCopyRunning'), Others), mbInformation, MB_OK);
  if not IsWebView2RuntimePresent() then
    MsgBox(CustomMessage('WebView2Missing'), mbInformation, MB_OK);
end;

function InitializeUninstall(): Boolean;
var
  AppDir, DataDir, Val: String;
begin
  Result := True;
  gRemoveUserData := False;
  AppDir := ExpandConstant('{app}');
  { 先关掉安装目录里的实例（卸载不询问，直接关） }
  if not CloseRunningInAppDir(AppDir, False) then
  begin
    Result := False;
    Exit;
  end;
  { 自启动项：只删「指向本安装目录」的那一条。别的目录里的副本可能还在用同一个值名。 }
  if RegQueryStringValue(HKCU, RunKey, '{#MyRunValueName}', Val) then
    if Pos(Lowercase(AddBackslash(AppDir)), Lowercase(Val)) > 0 then
      RegDeleteValue(HKCU, RunKey, '{#MyRunValueName}');
  { 用户数据默认保留：只有用户明确选「是」才删。静默卸载不询问，除非命令行带 /DELETEDATA=1 }
  DataDir := ExpandConstant('{localappdata}') + '\' + DataDirName;
  { 这台电脑如果同时是登记中心，账号库（hub\users.json）也在同一个数据目录里：删了全院都登不上，所以永远不替用户删 }
  gHubStateDetected := FileExists(DataDir + '\hub\users.json');
  if DirExists(DataDir) and not gHubStateDetected then
  begin
    if ExpandConstant('{param:DELETEDATA|0}') = '1' then
      gRemoveUserData := True
    else if not UninstallSilent then
      case MsgBox(Fill1(CustomMessage('RemoveUserData'), DataDir), mbConfirmation, MB_YESNOCANCEL or MB_DEFBUTTON2) of
        IDYES: gRemoveUserData := True;
        IDCANCEL: Result := False;
      end;
  end;
  if gHubStateDetected and not UninstallSilent then
  begin
    { P2-11：这段提示原来写成 `gRemoveUserData and gHubStateDetected and not UninstallSilent`，
      但上面那段把 gRemoveUserData := True 的前提设成了 `not gHubStateDetected`，
      两者互斥 → 这句永远不可达，中心机上卸载时用户看不到任何「账号库保留」的提示。
      现在只要检测到中心数据就提示，与是否要删数据无关。 }
    gRemoveUserData := False;
    MsgBox(Fill1(CustomMessage('HubDataKept'), DataDir), mbInformation, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep <> usPostUninstall then Exit;
  DataDir := ExpandConstant('{localappdata}') + '\' + DataDirName;
  if gRemoveUserData and DirExists(DataDir) then
    DelTree(DataDir, True, True, True);
  { 只收掉程序自己生成的零星文件（更新标记、日志目录）和空目录；目录里还有别的文件就原样保留。
    DelTree 的后两个参数是 DeleteFiles / DeleteSubdirsAlso。v1.2.32 之前写的是 (False, True, True)，
    意思是「删掉安装目录下的所有文件和子目录」——用户放进安装目录的东西一卸载就没了，和上面的注释正好相反。
    packaging\build-installer.ps1 的自检会在安装目录里放一个用户文件，卸载后断言它还在。 }
  DeleteFile(ExpandConstant('{app}\.landoc-ready'));
  DelTree(ExpandConstant('{app}\logs'), True, True, True);
  DelTree(ExpandConstant('{app}'), True, False, True);
end;
