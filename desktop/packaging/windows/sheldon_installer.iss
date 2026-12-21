[Setup]
AppName=Sheldon IT Tools
AppVersion=1.0.0
AppPublisher=Sheldon IT
DefaultDirName={autopf}\SheldonITTools
DefaultGroupName=Sheldon IT Tools
OutputDir=..\..\release
OutputBaseFilename=SheldonITTools-Offline-Setup
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern

[Files]
Source: "..\..\dist\SheldonITTools\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: ".\prereqs\nmap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall
Source: ".\prereqs\npcap-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\Sheldon IT Tools"; Filename: "{app}\SheldonITTools.exe"
Name: "{autodesktop}\Sheldon IT Tools"; Filename: "{app}\SheldonITTools.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{tmp}\nmap-setup.exe"; Parameters: "/S"; StatusMsg: "Installing Nmap Engine (Offline)..."; Check: not FileExists('C:\Program Files (x86)\Nmap\nmap.exe')
Filename: "{tmp}\npcap-setup.exe"; StatusMsg: "Launching Npcap Packet Driver Setup..."; Check: not FileExists('C:\Windows\System32\Npcap\wpcap.dll')
Filename: "{app}\SheldonITTools.exe"; Description: "Launch Sheldon IT Tools"; Flags: nowait postinstall skipifsilent runascurrentuser
