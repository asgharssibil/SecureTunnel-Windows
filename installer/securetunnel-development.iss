; Restricted CI preview, not production release. The service is status-only.
#define AppName "SecureTunnel Windows Development"
#define AppVersion "0.1.0"
[Setup]
AppId={{74E26A90-5D2F-4690-9C51-147B58BC3C1D}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=SecureTunnel Development
DefaultDirName={pf64}\SecureTunnel Development
DisableDirPage=yes
DefaultGroupName=SecureTunnel Development
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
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
[Files]
Source: "..\bundle-dev\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\SecureTunnel Development"; Filename: "{app}\SecureTunnel.Desktop.exe"
Name: "{group}\Uninstall SecureTunnel Development"; Filename: "{uninstallexe}"
[Code]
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
begin
  if CurStep = ssPostInstall then
  begin
    if not Exec(ExpandConstant('{app}\SecureTunnel.Service.exe'), '--install-development-status', '', SW_HIDE, ewWaitUntilTerminated, Code) then
      RaiseException('Development status service could not be registered.')
    else if Code <> 0 then
      RaiseException('Development status service rejected registration. Existing services were not overwritten.');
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
