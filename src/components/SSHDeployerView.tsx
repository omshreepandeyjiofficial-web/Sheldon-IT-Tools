import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Play,
  Save,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import type { SSHProfile } from '../types';
import { downloadTextFile } from '../utils/network';
import {
  getAndroidRuntimeInfo,
  getSheldonNetworkPlugin,
  isNativeAndroid,
  type PluginListenerHandleLike,
} from '../utils/androidBridge';

interface SSHDeployerViewProps {
  initialHost: string;
}

type RosDistro = 'humble' | 'jazzy' | 'iron' | 'none';
type TerminalEntry = {
  id: number;
  kind: 'prompt' | 'stdout' | 'stderr' | 'info' | 'accent';
  text: string;
};

const STORAGE_KEY = 'sheldon_ssh_profiles_v2';

const PACKAGE_PRESETS: Array<{ id: string; label: string; packages: string }> = [
  {
    id: 'essential',
    label: 'Essential Net & Admin (curl, git, htop, tmux, net-tools, nmap)',
    packages: 'curl git htop tmux net-tools nmap unzip build-essential',
  },
  { id: 'openssh', label: 'OpenSSH Server & X11 Auth (xauth, x11-apps)', packages: 'openssh-server xauth x11-apps' },
  { id: 'python', label: 'Python 3 Dev (pip, venv)', packages: 'python3-pip python3-venv' },
  { id: 'nginx', label: 'Nginx Web Server & Certbot', packages: 'nginx certbot' },
  { id: 'docker', label: 'Docker Engine + Compose', packages: '__DOCKER__' },
  { id: 'tailscale', label: 'Tailscale VPN Client', packages: '__TAILSCALE__' },
];

const DEFAULT_PROFILES: SSHProfile[] = [
  {
    id: 'alp-100-sb',
    name: 'alp-100-sb@192.168.1.140',
    host: '192.168.1.140',
    port: 22,
    username: 'alp-100-sb',
    keyPath: '',
    rosDistro: 'humble',
    x11Forward: true,
  },
  {
    id: 'ros-lab',
    name: 'ubuntu@192.168.1.22',
    host: '192.168.1.22',
    port: 22,
    username: 'ubuntu',
    keyPath: '~/.ssh/id_ed25519',
    rosDistro: 'humble',
    x11Forward: true,
  },
];

const AUTOCOMPLETE_CMDS = [
  'ssh ',
  'help',
  'clear',
  'exit',
  'whoami',
  'hostname',
  'uname -a',
  'ip a',
  'ls -la',
  'pwd',
  'env',
  'history',
  'rviz2',
  'rqt_graph',
  'rqt',
  'colcon build',
  'source /opt/ros/humble/setup.bash',
  'source /opt/ros/jazzy/setup.bash',
  'source /opt/ros/iron/setup.bash',
  'ros2 --version',
  'ros2 node list',
  'ros2 topic list',
  'ros2 topic echo /cmd_vel',
  'ros2 topic hz /scan',
  'ros2 service list',
  'ros2 param list',
  'ros2 pkg list',
  'ros2 launch ',
  'ros2 run foxglove_bridge foxglove_bridge',
];

const SAFE_USER_HOST_RE = /^[a-zA-Z0-9._-]+$/;
const SAFE_HOST_RE = /^[a-zA-Z0-9._:-]+$/;

function shellQuote(val: string): string {
  return `'${val.replaceAll("'", "'\\''")}'`;
}

function parseSshCommand(input: string): {
  ok: boolean;
  host?: string;
  username?: string;
  port?: number;
  keyPath?: string;
  x11?: boolean;
  remoteCmd?: string;
  error?: string;
} {
  const raw = input.trim();
  if (!raw) return { ok: false, error: 'Enter an SSH command like: ssh alp-100-sb@192.168.1.140' };
  const tokens = raw.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  if (tokens.length === 0) return { ok: false, error: 'Empty SSH command.' };

  let i = tokens[0] === 'ssh' ? 1 : 0;
  let port = 22;
  let keyPath = '';
  let x11 = false;
  let username = '';
  let host = '';
  const extraCmd: string[] = [];

  while (i < tokens.length) {
    const tok = tokens[i];
    if (!host && tok === '-p' && i + 1 < tokens.length) {
      const p = Number(tokens[i + 1]);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        return { ok: false, error: `Invalid SSH port: ${tokens[i + 1]}` };
      }
      port = p;
      i += 2;
    } else if (!host && tok === '-i' && i + 1 < tokens.length) {
      keyPath = tokens[i + 1].replace(/^['"]|['"]$/g, '');
      i += 2;
    } else if (!host && (tok === '-X' || tok === '-Y' || tok === '-XY' || tok === '-YX')) {
      x11 = true;
      i += 1;
    } else if (!host && tok.startsWith('-') && tok !== '-') {
      // Skip common single flags like -t, -v, -A
      i += 1;
    } else if (!host) {
      if (tok.includes('@')) {
        const [u, h] = tok.split('@', 2);
        username = u.trim();
        host = h.trim();
      } else {
        host = tok.trim();
      }
      i += 1;
    } else {
      extraCmd.push(tok);
      i += 1;
    }
  }

  if (!host || !SAFE_HOST_RE.test(host)) {
    return { ok: false, error: `Invalid host address: "${host || raw}"` };
  }
  if (username && !SAFE_USER_HOST_RE.test(username)) {
    return { ok: false, error: `Invalid username: "${username}"` };
  }

  return {
    ok: true,
    host,
    username: username || undefined,
    port,
    keyPath,
    x11,
    remoteCmd: extraCmd.join(' ') || undefined,
  };
}

function buildSshUri(user: string, host: string, port: number): string | null {
  const cleanUser = user.trim();
  const cleanHost = host.trim();
  if (!SAFE_HOST_RE.test(cleanHost)) return null;
  if (cleanUser && !SAFE_USER_HOST_RE.test(cleanUser)) return null;
  const auth = cleanUser ? `${encodeURIComponent(cleanUser)}@` : '';
  const portPart = port !== 22 ? `:${port}` : '';
  return `ssh://${auth}${cleanHost}${portPart}`;
}

export function SSHDeployerView({ initialHost }: SSHDeployerViewProps) {
  const [profiles, setProfiles] = useState<SSHProfile[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as SSHProfile[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // ignore storage errors
    }
    return DEFAULT_PROFILES;
  });

  const [host, setHost] = useState(initialHost || '192.168.1.140');
  const [port, setPort] = useState(22);
  const [username, setUsername] = useState('alp-100-sb');
  const [keyPath, setKeyPath] = useState('');
  const [rosDistro, setRosDistro] = useState<RosDistro>('humble');
  const [x11Forward, setX11Forward] = useState(true);
  const [quickCmd, setQuickCmd] = useState('ssh -X alp-100-sb@192.168.1.140');
  const [activeTab, setActiveTab] = useState<'terminal' | 'installer' | 'platforms'>('terminal');

  // Terminal state
  const runtimeInfo = getAndroidRuntimeInfo();
  const nativeAndroid = isNativeAndroid();
  const [sshPassword, setSshPassword] = useState('');
  const [liveSsh, setLiveSsh] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [connected, setConnected] = useState(false);
  const [rosSourced, setRosSourced] = useState(false);
  const [cwd, setCwd] = useState('~');
  const [termInput, setTermInput] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState(-1);
  const [nextId, setNextId] = useState(10);
  const sshOutListenerRef = useRef<PluginListenerHandleLike | null>(null);
  const sshCloseListenerRef = useRef<PluginListenerHandleLike | null>(null);
  const [lines, setLines] = useState<TerminalEntry[]>([
    { id: 1, kind: 'accent', text: `Sheldon IT Tools — SSH & ROS 2 Remote Terminal (${runtimeInfo.version})` },
    {
      id: 2,
      kind: 'info',
      text: 'Connect using command syntax like: ssh alp-100-sb@192.168.1.140 (supports -p, -i, -X/-Y, and remote commands).',
    },
    {
      id: 3,
      kind: 'info',
      text: nativeAndroid
        ? 'Native Android SSH engine (JSch 2.28.9) is bundled inside this APK. Enter your password (kept in memory only) and tap Connect SSH for a live robot shell.'
        : `Web Preview mode: Open the Android APK (${runtimeInfo.version}) or Windows/Linux Desktop EXE/.deb for a live TCP port 22 SSH shell.`,
    },
  ]);

  // Installer state
  const [rosVariant, setRosVariant] = useState<'desktop' | 'base'>('desktop');
  const [includeColcon, setIncludeColcon] = useState(true);
  const [includeRviz, setIncludeRviz] = useState(true);
  const [includeFoxglove, setIncludeFoxglove] = useState(true);
  const [includeNovnc, setIncludeNovnc] = useState(false);
  const [selectedPresets, setSelectedPresets] = useState<Record<string, boolean>>({
    essential: true,
    openssh: true,
    python: true,
    docker: false,
    tailscale: false,
    nginx: false,
  });
  const [extraPackages, setExtraPackages] = useState('ros-humble-navigation2');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const termEndRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialHost) {
      setHost(initialHost);
      setQuickCmd(`ssh ${x11Forward ? '-X ' : ''}${username}@${initialHost}${port !== 22 ? ` -p ${port}` : ''}`);
    }
  }, [initialHost, port, username, x11Forward]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(profiles));
    } catch {
      // ignore storage errors
    }
  }, [profiles]);

  useEffect(() => {
    termEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [lines]);

  useEffect(() => {
    return () => {
      void sshOutListenerRef.current?.remove().catch(() => {});
      void sshCloseListenerRef.current?.remove().catch(() => {});
      const plugin = getSheldonNetworkPlugin();
      if (plugin) {
        void plugin.sshDisconnect().catch(() => {});
      }
    };
  }, []);

  const appendLines = (entries: Array<{ kind: TerminalEntry['kind']; text: string }>) => {
    setNextId((prev) => {
      const start = prev;
      setLines((old) => [
        ...old.slice(-220),
        ...entries.map((e, i) => ({ id: start + i, kind: e.kind, text: e.text })),
      ]);
      return start + entries.length;
    });
  };

  const sshCommand = useMemo(() => {
    const parts = ['ssh'];
    if (x11Forward) parts.push('-X');
    if (keyPath.trim()) parts.push('-i', keyPath.trim());
    if (port !== 22) parts.push('-p', String(port));
    parts.push(`${username.trim() || 'ubuntu'}@${host.trim()}`);
    return parts.join(' ');
  }, [host, keyPath, port, username, x11Forward]);

  const sshUri = useMemo(() => buildSshUri(username, host, port), [username, host, port]);

  const activePrompt = connected
    ? `${username || 'ubuntu'}@${host}:${cwd}$`
    : 'sheldon@local:~$';

  const copyText = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600);
    } catch {
      appendLines([{ kind: 'stderr', text: 'Clipboard unavailable in this browser context.' }]);
    }
  };

  const saveProfile = () => {
    const cleanHost = host.trim();
    const cleanUser = username.trim() || 'ubuntu';
    if (!cleanHost || !SAFE_HOST_RE.test(cleanHost)) return;
    const entry: SSHProfile = {
      id: `${Date.now()}`,
      name: `${cleanUser}@${cleanHost}${port !== 22 ? `:${port}` : ''}`,
      host: cleanHost,
      port,
      username: cleanUser,
      keyPath: keyPath.trim(),
      rosDistro,
      x11Forward,
    };
    setProfiles((prev) => [entry, ...prev.filter((p) => p.name !== entry.name)].slice(0, 20));
    appendLines([{ kind: 'info', text: `Saved robot profile: ${entry.name} (passwords are never stored).` }]);
  };

  const applyProfile = (p: SSHProfile) => {
    setHost(p.host);
    setPort(p.port);
    setUsername(p.username);
    setKeyPath(p.keyPath);
    if (p.rosDistro) setRosDistro(p.rosDistro);
    if (typeof p.x11Forward === 'boolean') setX11Forward(p.x11Forward);
    setQuickCmd(
      `ssh ${p.x11Forward ? '-X ' : ''}${p.keyPath ? `-i ${p.keyPath} ` : ''}${p.port !== 22 ? `-p ${p.port} ` : ''}${p.username}@${p.host}`
    );
  };

  const removeProfile = (id: string) => {
    setProfiles((prev) => prev.filter((p) => p.id !== id));
  };

  const cleanupSshListeners = async () => {
    if (sshOutListenerRef.current) {
      await sshOutListenerRef.current.remove().catch(() => {});
      sshOutListenerRef.current = null;
    }
    if (sshCloseListenerRef.current) {
      await sshCloseListenerRef.current.remove().catch(() => {});
      sshCloseListenerRef.current = null;
    }
  };

  const connectFromFields = async (override?: {
    host: string;
    username: string;
    port: number;
    keyPath: string;
    x11: boolean;
    remoteCmd?: string;
  }) => {
    const h = override?.host ?? host.trim();
    const u = override?.username ?? (username.trim() || 'ubuntu');
    const p = override?.port ?? port;
    const k = override?.keyPath ?? keyPath.trim();
    const x = override?.x11 ?? x11Forward;

    if (!SAFE_HOST_RE.test(h)) {
      appendLines([{ kind: 'stderr', text: `Invalid host: ${h}` }]);
      return;
    }

    setHost(h);
    setUsername(u);
    setPort(p);
    setKeyPath(k);
    setX11Forward(x);
    setActiveTab('terminal');

    const cmdDisplay = `ssh ${x ? '-X ' : ''}${k ? `-i ${k} ` : ''}${p !== 22 ? `-p ${p} ` : ''}${u}@${h}`;
    setQuickCmd(cmdDisplay);

    const nativePlugin = getSheldonNetworkPlugin();
    if (nativePlugin) {
      setConnecting(true);
      await cleanupSshListeners();
      appendLines([
        { kind: 'prompt', text: `sheldon@android:~$ ${cmdDisplay}` },
        { kind: 'info', text: `Connecting live via bundled JSch SSH to ${u}@${h}:${p}...` },
      ]);
      try {
        sshOutListenerRef.current = await nativePlugin.addListener('sshOutput', (ev) => {
          if (ev.data) {
            appendLines([{ kind: 'stdout', text: ev.data }]);
          }
        });
        sshCloseListenerRef.current = await nativePlugin.addListener('sshClosed', (ev) => {
          setLiveSsh(false);
          setConnected(false);
          appendLines([{ kind: 'info', text: ev.reason || `SSH session to ${h} closed.` }]);
        });

        const res = await nativePlugin.sshConnect({
          host: h,
          port: p,
          username: u,
          password: sshPassword,
        });

        setConnected(true);
        setLiveSsh(true);
        setCwd('~');
        setRosSourced(rosDistro !== 'none');
        appendLines([
          {
            kind: 'accent',
            text: `LIVE SSH connected to ${res.username}@${res.host}:${res.port} (host key ${res.fingerprint})`,
          },
        ]);
        if (override?.remoteCmd) {
          await nativePlugin.sshSend({ data: `${override.remoteCmd}\n` });
        }
      } catch (err) {
        await cleanupSshListeners();
        setLiveSsh(false);
        setConnected(false);
        appendLines([
          {
            kind: 'stderr',
            text: `${err instanceof Error ? err.message : 'SSH connection failed.'} (Check IP, port 22, username, password, and same Wi-Fi/LAN.)`,
          },
        ]);
      } finally {
        setConnecting(false);
      }
      return;
    }

    setConnected(true);
    setLiveSsh(false);
    setCwd('~');
    setRosSourced(rosDistro !== 'none');

    const intro: Array<{ kind: TerminalEntry['kind']; text: string }> = [
      { kind: 'prompt', text: `sheldon@local:~$ ${cmdDisplay}` },
      {
        kind: 'accent',
        text: `Preview session for ${u}@${h}:${p} (Web browser cannot open TCP port 22 — use Android APK ${runtimeInfo.version} or Desktop app for live SSH).`,
      },
      {
        kind: 'stdout',
        text:
          rosDistro !== 'none'
            ? `ROS 2 ${rosDistro.toUpperCase()} preview ready. Try: rviz2, ros2 node list, ros2 topic list, rqt_graph`
            : 'Preview shell ready. Try: help, whoami, uname -a, ip a, ls -la, or exit',
      },
    ];
    appendLines(intro);

    if (override?.remoteCmd) {
      executeCommand(override.remoteCmd, true, u, h, x);
    }
  };

  const handleQuickConnect = (e?: React.FormEvent) => {
    e?.preventDefault();
    const parsed = parseSshCommand(quickCmd);
    if (!parsed.ok || !parsed.host) {
      appendLines([{ kind: 'stderr', text: parsed.error || 'Could not parse SSH command.' }]);
      return;
    }
    void connectFromFields({
      host: parsed.host,
      username: parsed.username || username || 'ubuntu',
      port: parsed.port ?? 22,
      keyPath: parsed.keyPath ?? '',
      x11: parsed.x11 ?? x11Forward,
      remoteCmd: parsed.remoteCmd,
    });
  };

  const handleDisconnect = () => {
    const plugin = getSheldonNetworkPlugin();
    if (liveSsh && plugin) {
      void plugin.sshDisconnect().catch(() => {});
      void cleanupSshListeners();
    }
    if (!connected && !liveSsh) return;
    setConnected(false);
    setLiveSsh(false);
    setRosSourced(false);
    setCwd('~');
    appendLines([{ kind: 'info', text: `Connection to ${host} closed.` }]);
  };

  const showRvizGuidance = (u: string, h: string, x11: boolean) => {
    const distro = rosDistro === 'none' ? 'humble' : rosDistro;
    const sshRvizCmd = `ssh -X -Y${port !== 22 ? ` -p ${port}` : ''}${keyPath.trim() ? ` -i ${keyPath.trim()}` : ''} ${u}@${h} ${shellQuote(`source /opt/ros/${distro}/setup.bash && rviz2`)}`;
    appendLines([
      { kind: 'accent', text: `[RViz2] Starting ROS 2 (${distro}) visualization check (DISPLAY=${x11 ? ':0 / X11 forwarded' : 'unset'})...` },
      { kind: 'stdout', text: `• Linux / Windows Desktop: Run directly in built-in SSH tab or click "Launch RViz2 (X11)" — command:\n  ${sshRvizCmd}` },
      { kind: 'stdout', text: `• Android (Termux + Termux:X11): pkg install x11-repo termux-x11-nightly openssh && termux-x11 :0 & export DISPLAY=:0 && ${sshRvizCmd}` },
      { kind: 'stdout', text: `• Android / Web Browser (No X11 needed): Run "ros2 run foxglove_bridge foxglove_bridge" on the robot (ws://${h}:8765) or use the noVNC desktop script in the Installer tab.` },
    ]);
  };

  const executeCommand = (
    rawCmd: string,
    forceConnected = false,
    uOverride?: string,
    hOverride?: string,
    xOverride?: boolean
  ) => {
    const cmd = rawCmd.trim();
    if (!cmd) return;
    const isConn = forceConnected || connected;
    const u = uOverride ?? (username || 'ubuntu');
    const h = hOverride ?? host;
    const x = xOverride ?? x11Forward;

    if (!forceConnected) {
      setHistory((prev) => [cmd, ...prev.filter((item) => item !== cmd)].slice(0, 60));
      setHistoryIdx(-1);
      appendLines([{ kind: 'prompt', text: `${isConn ? `${u}@${h}:${cwd}$` : 'sheldon@local:~$'} ${cmd}` }]);
    }

    if (cmd === 'clear') {
      setLines([]);
      return;
    }

    if (cmd === 'ssh' || cmd.startsWith('ssh ')) {
      const parsed = parseSshCommand(cmd);
      if (!parsed.ok || !parsed.host) {
        appendLines([{ kind: 'stderr', text: parsed.error || 'Usage: ssh [-p port] [-i key] [-X] user@host' }]);
        return;
      }
      void connectFromFields({
        host: parsed.host,
        username: parsed.username || u,
        port: parsed.port ?? 22,
        keyPath: parsed.keyPath ?? '',
        x11: parsed.x11 ?? x,
        remoteCmd: parsed.remoteCmd,
      });
      return;
    }

    // Real live Android SSH shell passthrough
    if (liveSsh && isConn) {
      const plugin = getSheldonNetworkPlugin();
      if (plugin) {
        void plugin.sshSend({ data: `${cmd}\n` }).catch((err) => {
          appendLines([{ kind: 'stderr', text: err instanceof Error ? err.message : 'Failed to send SSH command.' }]);
        });
        if (cmd === 'rviz2' || cmd.startsWith('rviz2 ')) {
          appendLines([
            {
              kind: 'info',
              text: 'Note: GUI windows like RViz2 need an X11 display (Termux:X11), Foxglove Bridge (ws://ROBOT_IP:8765), or noVNC browser desktop on Android.',
            },
          ]);
        }
        return;
      }
    }

    if (cmd === 'help') {
      appendLines([
        {
          kind: 'stdout',
          text:
            'Built-in commands:\n' +
            '  ssh [-p port] [-i key] [-X] user@host   Connect to robot/server (e.g. ssh alp-100-sb@192.168.1.140)\n' +
            '  exit / logout                           Close active SSH session\n' +
            '  whoami, hostname, uname -a, ip a, pwd, ls, cd <dir>, env, history, clear\n' +
            'ROS 2 commands:\n' +
            '  source /opt/ros/humble/setup.bash       Activate ROS 2 environment (humble | jazzy | iron)\n' +
            '  ros2 --version | node list | topic list | service list | pkg list | param list\n' +
            '  rviz2 | rqt_graph | rqt | colcon build | ros2 run foxglove_bridge foxglove_bridge',
        },
      ]);
      return;
    }

    if (cmd === 'history') {
      appendLines([
        {
          kind: 'stdout',
          text: history.length > 0 ? [...history].reverse().map((item, idx) => `${idx + 1}  ${item}`).join('\n') : '(empty)',
        },
      ]);
      return;
    }

    if (cmd === 'exit' || cmd === 'logout') {
      if (isConn) handleDisconnect();
      else appendLines([{ kind: 'info', text: 'Not currently connected to a remote SSH host.' }]);
      return;
    }

    if (!isConn) {
      appendLines([
        {
          kind: 'info',
          text: `Not connected. Connect first with: ssh ${u}@${h} (or click Connect above).`,
        },
      ]);
      return;
    }

    if (cmd === 'whoami') {
      appendLines([{ kind: 'stdout', text: u }]);
    } else if (cmd === 'hostname') {
      appendLines([{ kind: 'stdout', text: h }]);
    } else if (cmd === 'uname -a') {
      appendLines([{ kind: 'stdout', text: `Linux ${h} 6.5.0-44-generic #44~22.04.1-Ubuntu SMP aarch64/x86_64 GNU/Linux` }]);
    } else if (cmd === 'pwd') {
      appendLines([{ kind: 'stdout', text: cwd === '~' ? `/home/${u}` : cwd }]);
    } else if (cmd.startsWith('cd')) {
      const target = cmd.slice(2).trim() || '~';
      setCwd(target === '..' ? '~' : target);
    } else if (cmd === 'ls' || cmd.startsWith('ls ')) {
      appendLines([
        { kind: 'stdout', text: 'Desktop  Documents  Downloads  ros2_ws  maps  rviz_configs  provision_linux_ros2.sh' },
      ]);
    } else if (cmd === 'ip a' || cmd === 'ip addr') {
      appendLines([
        {
          kind: 'stdout',
          text: `1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet ${h}/24 brd 192.168.1.255 scope global eth0`,
        },
      ]);
    } else if (cmd === 'env') {
      const d = rosDistro === 'none' ? 'humble' : rosDistro;
      appendLines([
        {
          kind: 'stdout',
          text: `USER=${u}\nHOME=/home/${u}\nSHELL=/bin/bash\nDISPLAY=${x ? 'localhost:10.0' : '(unset)'}\nROS_DISTRO=${rosSourced ? d : '(not sourced)'}\nROS_DOMAIN_ID=0`,
        },
      ]);
    } else if (/^source\s+\/opt\/ros\/(humble|jazzy|iron)\/setup\.bash$/.test(cmd)) {
      const match = cmd.match(/\/opt\/ros\/(humble|jazzy|iron)\//);
      if (match) setRosDistro(match[1] as RosDistro);
      setRosSourced(true);
      appendLines([{ kind: 'accent', text: `Sourced ${cmd.replace('source ', '')}` }]);
    } else if (cmd === 'rviz2' || cmd.startsWith('rviz2 ')) {
      showRvizGuidance(u, h, x);
    } else if (cmd === 'rqt' || cmd === 'rqt_graph' || cmd.startsWith('rqt')) {
      showRvizGuidance(u, h, x);
    } else if (cmd.includes('foxglove_bridge')) {
      appendLines([
        { kind: 'accent', text: `Foxglove WebSocket Bridge preview -> ws://${h}:8765` },
        { kind: 'stdout', text: `On your real robot run:\n  sudo apt install -y ros-${rosDistro === 'none' ? 'humble' : rosDistro}-foxglove-bridge\n  ros2 launch foxglove_bridge foxglove_bridge_launch.xml port:=8765` },
        { kind: 'stdout', text: `Then open Foxglove Studio on Android/Windows/Linux and connect to ws://${h}:8765 for live 3D RViz-like visualization.` },
      ]);
    } else if (cmd.startsWith('ros2')) {
      if (!rosSourced && rosDistro === 'none') {
        appendLines([{ kind: 'stderr', text: 'ros2: not sourced. Run: source /opt/ros/humble/setup.bash' }]);
        return;
      }
      const d = rosDistro === 'none' ? 'humble' : rosDistro;
      if (cmd === 'ros2 --version' || cmd === 'ros2 -v') {
        appendLines([{ kind: 'stdout', text: `ros2 cli (${d.toUpperCase()})` }]);
      } else if (cmd === 'ros2 node list') {
        appendLines([{ kind: 'stdout', text: '/robot_state_publisher\n/lidar_driver\n/nav2_controller\n/base_controller\n/foxglove_bridge' }]);
      } else if (cmd === 'ros2 topic list') {
        appendLines([{ kind: 'stdout', text: '/cmd_vel\n/odom\n/scan\n/tf\n/tf_static\n/map\n/battery_state\n/rosout' }]);
      } else if (cmd.startsWith('ros2 topic echo')) {
        appendLines([{ kind: 'stdout', text: `Streaming preview for ${cmd} (run on live robot via Open Native SSH or Desktop app).` }]);
      } else if (cmd === 'ros2 service list') {
        appendLines([{ kind: 'stdout', text: '/global_costmap/clear_entirely_global_costmap\n/map_server/load_map\n/robot_state_publisher/get_parameters' }]);
      } else if (cmd === 'ros2 pkg list') {
        appendLines([{ kind: 'stdout', text: 'nav2_bringup\nrviz2\nrqt_graph\nrobot_state_publisher\nslam_toolbox\nfoxglove_bridge\ntf2_ros' }]);
      } else {
        appendLines([
          { kind: 'info', text: `Ready to run on real robot (${u}@${h}): source /opt/ros/${d}/setup.bash && ${cmd}` },
        ]);
      }
    } else if (cmd.startsWith('colcon')) {
      appendLines([
        { kind: 'stdout', text: `[preview] colcon build queued for ~/ros2_ws on ${u}@${h}. Run in Native SSH or Desktop app for live compiler output.` },
      ]);
    } else {
      appendLines([
        {
          kind: 'info',
          text: `Command queued (preview mode): ${cmd} — use Open Native SSH (Android/Desktop) or Sheldon Desktop EXE/.deb to execute live on ${u}@${h}.`,
        },
      ]);
    }
  };

  const handleTerminalSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = termInput;
    setTermInput('');
    executeCommand(cmd);
  };

  const handleTerminalKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (history.length === 0) return;
      const next = Math.min(history.length - 1, historyIdx + 1);
      setHistoryIdx(next);
      setTermInput(history[next]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setTermInput('');
        return;
      }
      const next = historyIdx - 1;
      setHistoryIdx(next);
      setTermInput(history[next]);
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const lower = termInput.toLowerCase();
      if (!lower) return;
      const match = AUTOCOMPLETE_CMDS.find((c) => c.toLowerCase().startsWith(lower));
      if (match) setTermInput(match);
    } else if (e.ctrlKey && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      setLines([]);
    } else if (e.ctrlKey && e.key.toLowerCase() === 'c') {
      e.preventDefault();
      appendLines([{ kind: 'stderr', text: '^C' }]);
      setTermInput('');
    }
  };

  const handleControlKey = (key: 'C' | 'D' | 'L' | 'TAB' | 'UP' | 'DOWN') => {
    const plugin = getSheldonNetworkPlugin();
    if (key === 'L') {
      setLines([]);
    } else if (key === 'C') {
      if (liveSsh && plugin) {
        void plugin.sshSend({ data: '\u0003' }).catch(() => {});
      }
      appendLines([{ kind: 'stderr', text: '^C' }]);
      setTermInput('');
    } else if (key === 'D') {
      if (liveSsh && plugin) {
        void plugin.sshSend({ data: '\u0004' }).catch(() => {});
      } else if (connected) {
        handleDisconnect();
      }
    } else if (key === 'TAB') {
      const match = AUTOCOMPLETE_CMDS.find((c) => c.toLowerCase().startsWith(termInput.toLowerCase()));
      if (match) setTermInput(match);
    } else if (key === 'UP' && history.length > 0) {
      const next = Math.min(history.length - 1, historyIdx + 1);
      setHistoryIdx(next);
      setTermInput(history[next]);
    } else if (key === 'DOWN') {
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setTermInput('');
      } else {
        const next = historyIdx - 1;
        setHistoryIdx(next);
        setTermInput(history[next]);
      }
    }
    inputRef.current?.focus();
  };

  const buildLinuxScript = (offlineBundler: boolean): string => {
    const aptPackages: string[] = [];
    let installDocker = false;
    let installTailscale = false;

    for (const preset of PACKAGE_PRESETS) {
      if (!selectedPresets[preset.id]) continue;
      if (preset.packages === '__DOCKER__') installDocker = true;
      else if (preset.packages === '__TAILSCALE__') installTailscale = true;
      else aptPackages.push(...preset.packages.split(' '));
    }

    const extra = extraPackages.trim();
    if (extra) {
      const safeExtra = extra
        .split(/\s+/)
        .filter((pkg) => /^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$/.test(pkg));
      aptPackages.push(...safeExtra);
    }

    const distro = rosDistro === 'none' ? '' : rosDistro;

    const linesArr = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      `# Generated by Sheldon IT Tools for ${username}@${host}:${port}`,
      'sudo apt-get update -y',
    ];

    if (distro) {
      linesArr.push(
        '',
        `echo "Configuring ROS 2 (${distro}) APT repository..."`,
        'sudo apt-get install -y software-properties-common curl gnupg lsb-release',
        'sudo add-apt-repository -y universe || true',
        'sudo curl -sSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg',
        'echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu $(. /etc/os-release && echo $UBUNTU_CODENAME) main" | sudo tee /etc/apt/sources.list.d/ros2.list > /dev/null',
        'sudo apt-get update -y'
      );
      aptPackages.push(rosVariant === 'desktop' ? `ros-${distro}-desktop` : `ros-${distro}-ros-base`);
      if (includeRviz) {
        aptPackages.push(`ros-${distro}-rviz2`, `ros-${distro}-rqt-graph`, 'xauth', 'mesa-utils');
      }
      if (includeFoxglove) {
        aptPackages.push(`ros-${distro}-foxglove-bridge`);
      }
      if (includeColcon) {
        aptPackages.push('python3-colcon-common-extensions', 'python3-rosdep', 'ros-dev-tools');
      }
    }

    if (includeNovnc) {
      aptPackages.push('xvfb', 'x11vnc', 'novnc', 'websockify', 'openbox');
    }

    const uniquePkgs = Array.from(new Set(aptPackages)).join(' ');

    if (offlineBundler) {
      linesArr.push(
        '',
        'mkdir -p ./offline_linux_pkgs',
        'cd ./offline_linux_pkgs',
        `sudo apt-get install --download-only -y ${uniquePkgs}`,
        'cp /var/cache/apt/archives/*.deb . || true',
        'cat << "EOF" > install_offline.sh',
        '#!/usr/bin/env bash',
        'set -e',
        'sudo dpkg -i *.deb || sudo apt-get install -f -y --no-download',
        'EOF',
        'chmod +x install_offline.sh',
        'echo "Offline .deb bundle saved in ./offline_linux_pkgs/"'
      );
      return linesArr.join('\n');
    }

    if (uniquePkgs) {
      linesArr.push('', `sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ${uniquePkgs}`);
    }
    if (distro) {
      linesArr.push(
        `grep -qxF "source /opt/ros/${distro}/setup.bash" ~/.bashrc || echo "source /opt/ros/${distro}/setup.bash" >> ~/.bashrc`,
        'sudo rosdep init 2>/dev/null || true'
      );
    }
    if (includeNovnc && distro) {
      linesArr.push(
        '',
        '# Create helper to view RViz2 in any Android/Windows/Linux web browser via noVNC',
        'cat << EOF > ~/start_rviz_web.sh',
        '#!/usr/bin/env bash',
        'set -e',
        `source /opt/ros/${distro}/setup.bash`,
        'export DISPLAY=:99',
        'Xvfb :99 -screen 0 1280x720x24 &',
        'sleep 1',
        'openbox &',
        'rviz2 &',
        'x11vnc -display :99 -nopw -forever -shared -rfbport 5900 -bg',
        'echo "Open http://<ROBOT_IP>:6080/vnc.html in Android or desktop browser!"',
        'websockify --web=/usr/share/novnc/ 6080 localhost:5900',
        'EOF',
        'chmod +x ~/start_rviz_web.sh'
      );
    }
    if (installDocker) {
      linesArr.push('', 'echo "Installing Docker Engine..."', 'curl -fsSL https://get.docker.com | sh');
    }
    if (installTailscale) {
      linesArr.push('', 'echo "Installing Tailscale VPN..."', 'curl -fsSL https://tailscale.com/install.sh | sh');
    }

    linesArr.push('', 'echo "Provisioning complete."');
    return linesArr.join('\n');
  };

  const previewScript = buildLinuxScript(false);
  const distroLabel = rosDistro === 'none' ? 'humble' : rosDistro;
  const termuxX11Cmd = `pkg install x11-repo termux-x11-nightly openssh -y && termux-x11 :0 & export DISPLAY=:0 && ssh -Y ${port !== 22 ? `-p ${port} ` : ''}${username}@${host} 'source /opt/ros/${distroLabel}/setup.bash && rviz2'`;
  const linuxX11Cmd = `ssh -X -Y ${port !== 22 ? `-p ${port} ` : ''}${keyPath.trim() ? `-i ${keyPath.trim()} ` : ''}${username}@${host} 'source /opt/ros/${distroLabel}/setup.bash && rviz2'`;
  const foxgloveCmd = `ros2 launch foxglove_bridge foxglove_bridge_launch.xml port:=8765`;

  return (
    <div className="space-y-4">
      {/* Quick Connect SSH Bar */}
      <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-4 space-y-3">
        <form onSubmit={handleQuickConnect} className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[240px]">
            <Terminal className="w-4 h-4 text-[#10d9a3] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={quickCmd}
              onChange={(e) => setQuickCmd(e.target.value)}
              placeholder="ssh alp-100-sb@192.168.1.140"
              aria-label="SSH quick connect command"
              className="w-full rounded-md border border-[#223040] bg-[#06090d] pl-9 pr-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </div>

          {nativeAndroid && (
            <input
              type="password"
              value={sshPassword}
              onChange={(e) => setSshPassword(e.target.value)}
              placeholder="Password (in-memory only)"
              aria-label="SSH password"
              autoComplete="off"
              className="w-44 rounded-md border border-[#223040] bg-[#06090d] px-3 py-2 text-xs font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          )}

          <button
            type="submit"
            disabled={connecting}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#10d9a3] px-4 py-2 text-xs font-semibold text-[#061310] hover:bg-[#24ecb6] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {connecting ? 'Connecting...' : connected ? 'Reconnect' : 'Connect SSH'}
          </button>

          {connected && (
            <button
              type="button"
              onClick={handleDisconnect}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#5c242b] bg-[#241215] px-3.5 py-2 text-xs font-medium text-[#f87171] hover:bg-[#3a1a1f] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Square className="w-3.5 h-3.5" />
              Disconnect
            </button>
          )}

          {sshUri && (
            <a
              href={sshUri}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#243445] bg-[#111923] px-3.5 py-2 text-xs font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] transition-colors whitespace-nowrap shrink-0"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Open Native SSH
            </a>
          )}
        </form>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-2.5 items-end">
          <label className="lg:col-span-3 block">
            <span className="block text-[11px] text-[#7c92a8] mb-1">Host / Robot IP</span>
            <input
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-2.5 py-1.5 text-xs font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </label>
          <label className="lg:col-span-2 block">
            <span className="block text-[11px] text-[#7c92a8] mb-1">Username</span>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-2.5 py-1.5 text-xs font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </label>
          <label className="lg:col-span-1 block">
            <span className="block text-[11px] text-[#7c92a8] mb-1">Port</span>
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(Number(e.target.value) || 22)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-2.5 py-1.5 text-xs font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </label>
          <label className="lg:col-span-2 block">
            <span className="block text-[11px] text-[#7c92a8] mb-1">ROS 2 Distro</span>
            <select
              value={rosDistro}
              onChange={(e) => setRosDistro(e.target.value as RosDistro)}
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-2.5 py-1.5 text-xs text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            >
              <option value="humble">Humble (22.04)</option>
              <option value="jazzy">Jazzy (24.04)</option>
              <option value="iron">Iron (22.04)</option>
              <option value="none">None</option>
            </select>
          </label>
          <label className="lg:col-span-2 block">
            <span className="block text-[11px] text-[#7c92a8] mb-1">SSH Key (Optional)</span>
            <input
              value={keyPath}
              onChange={(e) => setKeyPath(e.target.value)}
              placeholder="~/.ssh/id_ed25519"
              className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-2.5 py-1.5 text-xs font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
            />
          </label>
          <div className="lg:col-span-2 flex items-center justify-between gap-2 pb-1">
            <label className="inline-flex items-center gap-1.5 text-xs text-[#c5d4e3] cursor-pointer whitespace-nowrap">
              <input
                type="checkbox"
                checked={x11Forward}
                onChange={(e) => setX11Forward(e.target.checked)}
                className="accent-[#10d9a3]"
              />
              X11 (-X)
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => copyText('ssh-cmd', sshCommand)}
                className="text-xs text-[#10d9a3] hover:text-[#3df0be] cursor-pointer"
                title="Copy SSH command"
              >
                {copiedId === 'ssh-cmd' ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
              </button>
              <button
                type="button"
                onClick={saveProfile}
                className="text-xs text-[#c5d4e3] hover:text-white cursor-pointer"
                title="Save robot profile"
              >
                <Save className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {profiles.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs pt-0.5">
            <span className="text-[#7c92a8]">Saved robots:</span>
            {profiles.map((p) => (
              <span key={p.id} className="inline-flex items-center gap-1.5 font-mono text-[#c5d4e3]">
                <button
                  type="button"
                  onClick={() => applyProfile(p)}
                  className="hover:text-[#10d9a3] underline decoration-[#26384b] underline-offset-4 cursor-pointer"
                >
                  {p.name}
                </button>
                <button
                  type="button"
                  onClick={() => removeProfile(p.id)}
                  aria-label={`Delete ${p.name}`}
                  className="text-[#5f7489] hover:text-[#f87171] cursor-pointer"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>
        )}
      </section>

      {/* Tabs */}
      <div className="inline-flex flex-wrap rounded-md border border-[#1d2936] bg-[#0b1016] p-1 gap-0.5">
        {(
          [
            ['terminal', 'SSH & ROS 2 Terminal'],
            ['installer', 'ROS 2 & RViz2 Installer'],
            ['platforms', 'Android · Windows · Linux RViz2 Guide'],
          ] as const
        ).map(([tabId, label]) => (
          <button
            key={tabId}
            type="button"
            onClick={() => setActiveTab(tabId)}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === tabId ? 'bg-[#132928] text-[#10d9a3]' : 'text-[#8fa3b8] hover:text-[#dce6f2]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Tab 1: Terminal */}
      {activeTab === 'terminal' && (
        <section className="rounded-lg border border-[#1d2936] bg-[#06090d] overflow-hidden flex flex-col">
          {/* Terminal Header Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 border-b border-[#1a2531] bg-[#0c1118] text-xs">
            <div className="flex items-center gap-2 font-mono text-[#c5d4e3] min-w-0">
              <span className={connected ? 'text-[#10d9a3]' : 'text-[#7c92a8]'}>●</span>
              <span className="truncate">
                {connected ? `${username}@${host}:${port}` : 'local session (not connected)'}
              </span>
              {rosDistro !== 'none' && (
                <span className="text-[#7c92a8] hidden sm:inline">
                  · ROS 2 {rosDistro} {rosSourced ? '(sourced)' : ''} · X11 {x11Forward ? 'on' : 'off'}
                </span>
              )}
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    `ssh_session_${host.replace(/[^a-zA-Z0-9.-]/g, '_')}.txt`,
                    lines.map((l) => l.text).join('\n'),
                    'text/plain;charset=utf-8'
                  )
                }
                className="inline-flex items-center gap-1 text-[#8fa3b8] hover:text-[#10d9a3] cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Save Log
              </button>
              <button
                type="button"
                onClick={() => setLines([])}
                className="text-[#8fa3b8] hover:text-white cursor-pointer whitespace-nowrap"
              >
                Clear
              </button>
            </div>
          </div>

          {/* Quick ROS 2 Action Strip */}
          <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 border-b border-[#141d27] bg-[#090d12] text-[11px] font-mono">
            <button
              type="button"
              onClick={() => executeCommand(`source /opt/ros/${distroLabel}/setup.bash`)}
              className="px-2 py-1 rounded border border-[#1d2936] bg-[#0f151d] text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] cursor-pointer whitespace-nowrap"
            >
              source ROS 2
            </button>
            <button
              type="button"
              onClick={() => executeCommand('rviz2')}
              className="px-2 py-1 rounded border border-[#234d42] bg-[#102624] text-[#10d9a3] hover:bg-[#10d9a3] hover:text-[#061310] cursor-pointer whitespace-nowrap font-semibold"
            >
              rviz2
            </button>
            {['ros2 node list', 'ros2 topic list', 'rqt_graph', 'colcon build', 'foxglove_bridge'].map((cmd) => (
              <button
                key={cmd}
                type="button"
                onClick={() =>
                  executeCommand(cmd === 'foxglove_bridge' ? 'ros2 run foxglove_bridge foxglove_bridge' : cmd)
                }
                className="px-2 py-1 rounded border border-[#1d2936] bg-[#0f151d] text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] cursor-pointer whitespace-nowrap"
              >
                {cmd}
              </button>
            ))}
          </div>

          {/* Output Buffer */}
          <div
            onClick={() => inputRef.current?.focus()}
            className="flex-1 min-h-[300px] max-h-[430px] overflow-y-auto px-4 py-3 font-mono text-xs leading-relaxed space-y-1.5 cursor-text"
          >
            {lines.map((entry) => (
              <pre
                key={entry.id}
                className={`whitespace-pre-wrap break-words font-mono ${
                  entry.kind === 'prompt'
                    ? 'text-[#eef4fb] font-semibold'
                    : entry.kind === 'accent'
                    ? 'text-[#10d9a3]'
                    : entry.kind === 'stderr'
                    ? 'text-[#f87171]'
                    : entry.kind === 'info'
                    ? 'text-[#7c92a8]'
                    : 'text-[#c5d4e3]'
                }`}
              >
                {entry.text}
              </pre>
            ))}
            <div ref={termEndRef} />
          </div>

          {/* Prompt Input */}
          <form
            onSubmit={handleTerminalSubmit}
            className="flex items-center gap-2 px-4 py-2.5 border-t border-[#1a2531] bg-[#090d12]"
          >
            <span className={`font-mono text-xs font-semibold shrink-0 ${connected ? 'text-[#10d9a3]' : 'text-[#8fa3b8]'}`}>
              {activePrompt}
            </span>
            <input
              ref={inputRef}
              value={termInput}
              onChange={(e) => setTermInput(e.target.value)}
              onKeyDown={handleTerminalKeyDown}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder={connected ? 'rviz2, ros2 topic list, ls -la, help...' : `ssh ${username}@${host}`}
              className="flex-1 min-w-0 bg-transparent text-xs font-mono text-[#eef4fb] placeholder:text-[#4e6175] focus:outline-none"
            />
            <button
              type="submit"
              className="px-3 py-1 rounded bg-[#10d9a3] text-[#061310] text-xs font-semibold hover:bg-[#24ecb6] cursor-pointer whitespace-nowrap shrink-0"
            >
              Send
            </button>
          </form>

          {/* Android / Touch Control Keys */}
          <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 border-t border-[#141d27] bg-[#0c1118] text-[11px] font-mono">
            <span className="text-[#6f859b] mr-1">Keys:</span>
            {(
              [
                ['C', 'Ctrl+C'],
                ['D', 'Ctrl+D'],
                ['L', 'Ctrl+L'],
                ['TAB', 'Tab'],
                ['UP', '↑ Prev'],
                ['DOWN', '↓ Next'],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                onClick={() => handleControlKey(k)}
                className="px-2.5 py-1 rounded border border-[#1d2936] bg-[#111923] text-[#c5d4e3] hover:border-[#10d9a3] hover:text-[#10d9a3] cursor-pointer whitespace-nowrap"
              >
                {lbl}
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Tab 2: ROS 2 & RViz2 Installer */}
      {activeTab === 'installer' && (
        <div className="space-y-4">
          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end">
              <label className="block">
                <span className="block text-xs text-[#7c92a8] mb-1">ROS 2 Variant</span>
                <select
                  value={rosVariant}
                  onChange={(e) => setRosVariant(e.target.value as 'desktop' | 'base')}
                  className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
                >
                  <option value="desktop">Desktop (Full GUI + RViz2)</option>
                  <option value="base">ROS-Base (Headless Robot)</option>
                </select>
              </label>
              <div className="space-y-2 pb-1">
                <label className="flex items-center gap-2 text-xs text-[#c5d4e3] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeColcon}
                    onChange={(e) => setIncludeColcon(e.target.checked)}
                    className="accent-[#10d9a3]"
                  />
                  Include colcon, rosdep &amp; ros-dev-tools
                </label>
                <label className="flex items-center gap-2 text-xs text-[#c5d4e3] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeRviz}
                    onChange={(e) => setIncludeRviz(e.target.checked)}
                    className="accent-[#10d9a3]"
                  />
                  Include RViz2, rqt_graph &amp; X11 forwarding auth (xauth)
                </label>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 border-t border-[#1a2531] pt-4">
              <label className="flex items-start gap-2.5 text-sm text-[#c5d4e3] cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeFoxglove}
                  onChange={(e) => setIncludeFoxglove(e.target.checked)}
                  className="accent-[#10d9a3] w-4 h-4 mt-0.5 shrink-0"
                />
                <span>Install Foxglove Bridge (3D RViz-style view in Android / Web Browser)</span>
              </label>
              <label className="flex items-start gap-2.5 text-sm text-[#c5d4e3] cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeNovnc}
                  onChange={(e) => setIncludeNovnc(e.target.checked)}
                  className="accent-[#10d9a3] w-4 h-4 mt-0.5 shrink-0"
                />
                <span>Install noVNC + Xvfb (Run real RViz2 GUI inside Android/Chrome browser)</span>
              </label>
            </div>

            <div>
              <div className="text-xs font-semibold text-[#8fa3b8] mb-2.5">Linux &amp; Admin Packages</div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {PACKAGE_PRESETS.map((p) => (
                  <label key={p.id} className="flex items-start gap-2.5 text-sm text-[#c5d4e3] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={!!selectedPresets[p.id]}
                      onChange={(e) => setSelectedPresets((prev) => ({ ...prev, [p.id]: e.target.checked }))}
                      className="accent-[#10d9a3] w-4 h-4 mt-0.5 shrink-0"
                    />
                    <span>{p.label}</span>
                  </label>
                ))}
              </div>
            </div>

            <label className="block">
              <span className="block text-xs text-[#7c92a8] mb-1">Extra APT Packages (space-separated)</span>
              <input
                value={extraPackages}
                onChange={(e) => setExtraPackages(e.target.value)}
                placeholder="ros-humble-navigation2 vim ufw"
                className="w-full rounded-md border border-[#223040] bg-[#0b1016] px-3 py-2 text-sm font-mono text-[#eef4fb] focus:border-[#10d9a3] focus:outline-none"
              />
            </label>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => downloadTextFile('provision_linux_ros2.sh', buildLinuxScript(false), 'text/x-shellscript')}
                className="inline-flex items-center gap-2 rounded-md bg-[#10d9a3] px-4 py-2 text-sm font-semibold text-[#061310] hover:bg-[#24ecb6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Download Install Script (.sh)
              </button>
              <button
                type="button"
                onClick={() => downloadTextFile('bundle_offline_linux_pkgs.sh', buildLinuxScript(true), 'text/x-shellscript')}
                className="inline-flex items-center gap-2 rounded-md border border-[#243445] bg-[#111923] px-4 py-2 text-sm font-medium text-[#dce6f2] hover:border-[#10d9a3] hover:text-[#10d9a3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Download Offline .deb Bundler (.sh)
              </button>
            </div>
          </section>

          <section className="rounded-lg border border-[#1d2936] bg-[#0b1016] p-4">
            <div className="text-xs font-semibold text-[#8fa3b8] mb-2">Generated Provisioning Script Preview</div>
            <pre className="font-mono text-xs text-[#a9bdd1] whitespace-pre-wrap leading-relaxed max-h-72 overflow-y-auto">
              {previewScript}
            </pre>
          </section>
        </div>
      )}

      {/* Tab 3: Android, Windows & Linux RViz2 Guide */}
      {activeTab === 'platforms' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#eef4fb]">Android (Termux + Termux:X11)</h3>
            <p className="text-xs text-[#8fa3b8] leading-relaxed">
              Install Termux and Termux:X11 from F-Droid/GitHub. Start Termux:X11, then run this command to SSH into your robot and display RViz2 natively on your phone:
            </p>
            <pre className="rounded-md border border-[#1a2531] bg-[#06090d] p-3 font-mono text-[11px] text-[#10d9a3] whitespace-pre-wrap break-all">
              {termuxX11Cmd}
            </pre>
            <button
              type="button"
              onClick={() => copyText('termux', termuxX11Cmd)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#10d9a3] hover:text-[#3df0be] cursor-pointer"
            >
              {copiedId === 'termux' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedId === 'termux' ? 'Copied' : 'Copy Termux RViz2 Command'}
            </button>
          </section>

          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#eef4fb]">Windows &amp; Linux Desktop</h3>
            <p className="text-xs text-[#8fa3b8] leading-relaxed">
              Sheldon Desktop EXE and `.deb` include a live Paramiko SSH terminal plus a 1-click X11 RViz2 launcher. On Windows, install VcXsrv or enable WSLg so X11 windows open automatically:
            </p>
            <pre className="rounded-md border border-[#1a2531] bg-[#06090d] p-3 font-mono text-[11px] text-[#10d9a3] whitespace-pre-wrap break-all">
              {linuxX11Cmd}
            </pre>
            <button
              type="button"
              onClick={() => copyText('x11', linuxX11Cmd)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#10d9a3] hover:text-[#3df0be] cursor-pointer"
            >
              {copiedId === 'x11' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedId === 'x11' ? 'Copied' : 'Copy X11 RViz2 Command'}
            </button>
          </section>

          <section className="rounded-lg border border-[#1d2936] bg-[#0f151d] p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#eef4fb]">Browser / Headless RViz2</h3>
            <p className="text-xs text-[#8fa3b8] leading-relaxed">
              No X11 needed on Android phones or tablets: run Foxglove Bridge on your robot and open <span className="font-mono text-[#dce6f2]">ws://{host}:8765</span>, or enable noVNC in the Installer tab and open <span className="font-mono text-[#dce6f2]">http://{host}:6080/vnc.html</span>.
            </p>
            <pre className="rounded-md border border-[#1a2531] bg-[#06090d] p-3 font-mono text-[11px] text-[#10d9a3] whitespace-pre-wrap break-all">
              {foxgloveCmd}
            </pre>
            <button
              type="button"
              onClick={() => copyText('foxglove', foxgloveCmd)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#10d9a3] hover:text-[#3df0be] cursor-pointer"
            >
              {copiedId === 'foxglove' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedId === 'foxglove' ? 'Copied' : 'Copy Foxglove Command'}
            </button>
          </section>
        </div>
      )}
    </div>
  );
}
