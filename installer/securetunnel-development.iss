; Preview. Native route support is optional and requires separate connection consent.
#define AppName "SecureTunnel Windows Development"
#define AppVersion "0.4.0-rc5.3"
[Setup]
SetupArchitecture=x64
AppId={{74E26A90-5D2F-4690-9C51-147B58BC3C1D}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=SecureTunnel Development
DefaultDirName={pf64}\SecureTunnel Development
DisableDirPage=yes
DefaultGroupName=SecureTunnel Development
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.17763
OutputDir=..\installer-output
OutputBaseFilename=SecureTunnel-Windows-x64-DEVELOPMENT-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\SecureTunnel.Desktop.exe
CloseApplications=no
RestartApplications=no
UsePreviousAppDir=no
UsePreviousTasks=no
[Files]
Source: "..\bundle-dev\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Tasks]
Name: "wgclient"; Description: "Install signed WireGuard client if missing (shared Windows component)"; Flags: unchecked
Name: "globalguard"; Description: "Start with Windows Kill Switch ON (blocks host internet until protected connection, persists after Disconnect, use local console)"; Flags: unchecked
Name: "native"; Description: "VPN service (included in interactive setup)"; Flags: unchecked; Check: WizardSilent
; Only offered on Windows Pro/Enterprise/Education where Hyper-V is not installed yet. Silent installs
; (CI) skip it unless /EnableHyperV=1 is passed. It changes a Windows feature and needs a restart.
Name: "hyperv"; Description: "Turn on Hyper-V (needed to create the isolated virtual machine; Windows asks you to restart afterwards)"; Flags: unchecked; Check: HyperVCanBeEnabled
[Icons]
Name: "{group}\SecureTunnel Development"; Filename: "{app}\SecureTunnel.Desktop.exe"
Name: "{group}\Uninstall SecureTunnel Development"; Filename: "{uninstallexe}"
[Code]
var
  RestartWanted: Boolean;

function EditionStartsWith(const Prefix: String): Boolean;
var
  Edition: String;
begin
  Result := RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'EditionID', Edition) and (Pos(Prefix, Edition) = 1);
end;

function IsHyperVEdition: Boolean;
begin
  // Home editions (Core*) do not include Hyper-V.
  Result := EditionStartsWith('Professional') or EditionStartsWith('Enterprise') or EditionStartsWith('Education') or EditionStartsWith('IoTEnterprise');
end;

function HyperVInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\vmms');
end;

function HyperVCanBeEnabled: Boolean;
begin
  Result := IsHyperVEdition and (not HyperVInstalled) and ((not WizardSilent) or (ExpandConstant('{param:EnableHyperV|0}') = '1'));
end;

procedure EnableHyperV;
var
  Code: Integer;
begin
  Log('Turning on the Hyper-V Windows feature with DISM');
  if not Exec(ExpandConstant('{sys}\dism.exe'), '/online /enable-feature /featurename:Microsoft-Hyper-V-All /all /norestart', '', SW_HIDE, ewWaitUntilTerminated, Code) then
    SuppressibleMsgBox('Hyper-V could not be turned on (DISM did not start). The app is installed; you can turn on Hyper-V later in Windows Features.', mbError, MB_OK, IDOK)
  else if (Code = 0) or (Code = 3010) then
    RestartWanted := True
  else
    SuppressibleMsgBox('Hyper-V could not be turned on (DISM exit code ' + IntToStr(Code) + '). The app is installed; you can turn on Hyper-V later in Windows Features.', mbError, MB_OK, IDOK);
end;

function NeedRestart(): Boolean;
begin
  Result := RestartWanted;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{pf64}\SecureTunnel Development')) <> 0 then
    Result := 'The development preview requires its fixed Program Files directory.'
  else if DirExists(ExpandConstant('{app}')) then
    Result := 'An existing preview or installation directory was found. Uninstall it first; no in-place overwrite is permitted.'
  else if RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\SecureTunnelWindows') then
    Result := 'A reserved service already exists. This installer will not overwrite it.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
  InstallMode: String;
begin
  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('wgclient') then begin
      if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\tools\vm-isolation\Install-WireGuard.ps1') + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) then
        RaiseException('Cannot start WireGuard setup.')
      else if Code <> 0 then RaiseException('WireGuard publisher verification or installation failed.');
    end;
    InstallMode := '--install-development-status';
    if (not WizardSilent) or WizardIsTaskSelected('native') then
      InstallMode := '--install-route-preview';
    if WizardIsTaskSelected('globalguard') then
      InstallMode := '--install-global-guard';
    if not Exec(ExpandConstant('{app}\SecureTunnel.Service.exe'), InstallMode, '', SW_HIDE, ewWaitUntilTerminated, Code) then
      RaiseException('Development status service could not be registered.')
    else if Code <> 0 then
      RaiseException('Development status service rejected registration. Existing services were not overwritten.');
    if HyperVCanBeEnabled and (WizardIsTaskSelected('hyperv') or (WizardSilent and (ExpandConstant('{param:EnableHyperV|0}') = '1'))) then
    begin
      EnableHyperV;
      if RestartWanted then RegWriteStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'SecureTunnelResume', '"' + ExpandConstant('{app}\SecureTunnel.Desktop.exe') + '" --resume-vm');
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  Code: Integer;
begin
  Result := False;
  if Exec(ExpandConstant('{app}\SecureTunnel.Service.exe'), '--uninstall-development-status', '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code = 0;
  if not Result then
    MsgBox('Service retirement was not confirmed. Files are retained for recovery. No unrelated service will be removed.', mbError, MB_OK);
end;
