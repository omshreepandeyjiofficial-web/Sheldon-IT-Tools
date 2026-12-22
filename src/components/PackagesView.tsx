import { useState } from 'react';
import { Monitor, Smartphone, Terminal } from 'lucide-react';
import { DESKTOP_BUNDLE_FILES } from '../desktopBundle';

const RELEASE_ASSETS = [
  {
    name: 'SheldonITTools-Portable.exe',
    platform: 'Windows 10 / 11 (x64)',
    kind: 'Windows Portable',
    summary: 'Single standalone file with no setup wizard. Double-click to run directly from any folder or USB drive.',
    install: 'Run SheldonITTools-Portable.exe (prompts for Admin rights for ARP & packet capture).',
    icon: Monitor,
  },
  {
    name: 'SheldonITTools-Offline-Setup.exe',
    platform: 'Windows 10 / 11 (x64)',
    kind: 'Windows Offline Installer',
    summary: 'Full installer wizard bundling the desktop suite plus offline Nmap and Npcap setup packages.',
    install: 'Run the installer, complete the wizard, and launch from the Desktop shortcut.',
    icon: Monitor,
  },
  {
    name: 'sheldon-it-tools_1.0.0_amd64.deb',
    platform: 'Ubuntu 22.04 / 24.04 & Debian',
    kind: 'Linux Package',
    summary: 'Native system package with desktop menu entry and automatic root prompt for packet capture.',
    install: 'sudo apt install ./sheldon-it-tools_1.0.0_amd64.deb',
    icon: Terminal,
  },
  {
    name: 'SheldonITTools-Android.apk',
    platform: 'Android 8.0+ (Phone & Tablet)',
    kind: 'Android App',
    summary: 'Offline mobile toolkit with subnet calculator, password & hash lab, .pcap viewer, WoL builder, IP range exports, and ROS 2 script generator.',
    install: 'Download on Android, allow "Install unknown apps" if prompted, and tap to install.',
    icon: Smartphone,
  },
];

export function PackagesView() {
  const [selectedPath, setSelectedPath] = useState(DESKTOP_BUNDLE_FILES[0].path);
  const selectedFile = DESKTOP_BUNDLE_FILES.find((f) => f.path === selectedPath) ?? DESKTOP_BUNDLE_FILES[0];

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-4">
        <div className="space-y-1 max-w-3xl">
          <h2 className="text-base font-semibold text-[#eef4fb]">GitHub Release Installers</h2>
          <p className="text-sm text-[#8fa3b8] leading-relaxed">
            Syncing this repository to GitHub triggers the automated build workflow, which compiles and publishes
            all four end-user builds directly to your repository&apos;s <span className="text-[#dce6f2] font-medium">Releases</span> page
            (plus the air-gapped Linux bundle <span className="font-mono text-[#c5d4e3]">sheldon-linux-offline-bundle.tar.gz</span>).
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
          {RELEASE_ASSETS.map((asset) => {
            const Icon = asset.icon;
            return (
              <div key={asset.name} className="rounded-lg border border-[#1d2936] bg-[#0b1016] p-4 flex flex-col justify-between gap-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#10d9a3]">{asset.kind}</span>
                    <Icon className="w-4 h-4 text-[#6f859b] shrink-0" />
                  </div>
                  <div className="font-mono text-xs font-semibold text-[#eef4fb] break-all">{asset.name}</div>
                  <div className="text-xs text-[#7c92a8]">{asset.platform}</div>
                  <p className="text-xs text-[#9fb2c6] leading-relaxed pt-1">{asset.summary}</p>
                </div>
                <div className="pt-2 border-t border-[#1a2531] font-mono text-[11px] text-[#c5d4e3] break-all">
                  {asset.install}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <section className="lg:col-span-4 rounded-lg border border-[#1d2936] bg-[#0f151d] p-3">
          <div className="px-2 pb-2 text-xs font-semibold text-[#8fa3b8] border-b border-[#1a2531]">
            Desktop Build Files ({DESKTOP_BUNDLE_FILES.length})
          </div>
          <div className="mt-2 space-y-1 max-h-[420px] overflow-y-auto">
            {DESKTOP_BUNDLE_FILES.map((file) => {
              const active = file.path === selectedPath;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full text-left rounded-md px-3 py-2 transition-colors cursor-pointer ${
                    active ? 'bg-[#122d2c] text-[#10d9a3]' : 'text-[#c5d4e3] hover:bg-[#141d27]'
                  }`}
                >
                  <div className="font-mono text-xs truncate">{file.path}</div>
                  <div className="text-[11px] text-[#7c92a8] truncate mt-0.5">{file.description}</div>
                </button>
              );
            })}
          </div>
        </section>

        <section className="lg:col-span-8 rounded-lg border border-[#1d2936] bg-[#0b1016] p-4 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-2.5 mb-3 border-b border-[#1a2531]">
            <span className="font-mono text-xs text-[#10d9a3] truncate">{selectedFile.path}</span>
            <span className="text-xs text-[#7c92a8] shrink-0">{selectedFile.description}</span>
          </div>
          <pre className="flex-1 overflow-auto max-h-[420px] font-mono text-xs text-[#a9bdd1] leading-relaxed whitespace-pre">
            {selectedFile.content}
          </pre>
        </section>
      </div>
    </div>
  );
}
