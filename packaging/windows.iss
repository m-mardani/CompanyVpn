#define AppVersion GetEnv("COMPANY_CONNECT_VERSION")
[Setup]
AppId={{B60703D5-73EF-4588-87EA-8AD3451AC158}
AppName=Company Connect
AppVersion={#AppVersion}
AppPublisher=CompanyVpn contributors
AppPublisherURL=https://github.com/m-mardani/CompanyVpn
DefaultDirName={localappdata}\Programs\CompanyConnect
DefaultGroupName=Company Connect
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\release-artifacts
OutputBaseFilename=CompanyConnect-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\CompanyConnect.exe
[Files]
Source: "..\dist\CompanyConnect\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{autoprograms}\Company Connect"; Filename: "{app}\CompanyConnect.exe"
Name: "{autodesktop}\Company Connect"; Filename: "{app}\CompanyConnect.exe"; Tasks: desktopicon
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
[Run]
Filename: "{app}\CompanyConnect.exe"; Description: "Open Company Connect"; Flags: nowait postinstall skipifsilent
