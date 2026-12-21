import { useState } from 'react';
import { Download } from 'lucide-react';
import { DESKTOP_BUNDLE_FILES } from '../desktopBundle';

interface PackagesViewProps {
  onDownloadBundle: () => void;
}

export function PackagesView({ onDownloadBundle }: PackagesViewProps) {
  const [selectedPath, setSelectedPath] = useState(DESKTOP_BUNDLE_FILES[0].path);
  const selectedFile = DESKTOP_BUNDLE_FILES.find((f) => f.path === selectedPath) ?? DESKTOP_BUNDLE_FILES[0];

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <h2 className="text-base font-semibold text-[#eef4fb]">
            Desktop Suite Source &amp; Offline Installer Bundle
          </h2>
          <p className="text-sm text-[#8fa3b8] leading-relaxed">
            Download a single ZIP containing the fixed Python/PySide6 desktop source, PyInstaller spec,
            Windows Inno Setup offline installer builder (<span className="font-mono text-[#c5d4e3]">.exe</span>),
            Debian/Ubuntu offline builder (<span className="font-mono text-[#c5d4e3]">.deb</span> + air-gapped APT bundle),
            and the GitHub Actions workflow that compiles both automatically.
          </p>
        </div>
        <button
          type="button"
          onClick={onDownloadBundle}
          className="inline-flex items-center gap-2 rounded-md bg-[#10d9a3] px-4 py-2.5 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-4 h-4" />
          Download Complete ZIP
        </button>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <section className="lg:col-span-4 rounded-lg border border-[#1d2936] bg-[#0f151d] p-3">
          <div className="px-2 pb-2 text-xs font-semibold text-[#8fa3b8] border-b border-[#1a2531]">
            Included Files ({DESKTOP_BUNDLE_FILES.length})
          </div>
          <div className="mt-2 space-y-1 max-h-[480px] overflow-y-auto">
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
          <pre className="flex-1 overflow-auto max-h-[460px] font-mono text-xs text-[#a9bdd1] leading-relaxed whitespace-pre">
            {selectedFile.content}
          </pre>
        </section>
      </div>
    </div>
  );
}
