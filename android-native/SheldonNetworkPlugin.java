package com.sheldon.ittools;

import android.app.ActivityManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Environment;
import android.os.SystemClock;
import android.provider.MediaStore;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.jcraft.jsch.ChannelShell;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

@CapacitorPlugin(name = "SheldonNetwork")
public class SheldonNetworkPlugin extends Plugin {

    private static final int[] COMMON_PORTS = {
        22, 53, 80, 135, 139, 443, 445, 515, 554, 631,
        1883, 2869, 3389, 5000, 5001, 5357, 5432, 5555, 5900,
        6379, 7000, 7680, 8000, 8008, 8009, 8080, 8443, 9100,
        11311, 32400, 62078
    };

    private static final int[] FAST_DISCOVERY_PORTS = {
        62078, 5357, 445, 135, 80, 443, 22, 9100, 631, 8008, 8009, 7680, 5555, 7000, 8080, 554, 3389, 11311
    };

    private static final Pattern PING_TIME_PATTERN =
        Pattern.compile("time[=<]([0-9.]+)\\s*ms", Pattern.CASE_INSENSITIVE);
    private static final Pattern PING_TTL_PATTERN =
        Pattern.compile("ttl=([0-9]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern HTTP_TITLE_PATTERN =
        Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern HTTP_SERVER_PATTERN =
        Pattern.compile("^server:\\s*(.+)$", Pattern.CASE_INSENSITIVE | Pattern.MULTILINE);
    private static final Pattern SSDP_SERVER_PATTERN =
        Pattern.compile("^server:\\s*(.+)$", Pattern.CASE_INSENSITIVE | Pattern.MULTILINE);
    private static final Pattern SSDP_LOCATION_PATTERN =
        Pattern.compile("^location:\\s*(.+)$", Pattern.CASE_INSENSITIVE | Pattern.MULTILINE);

    private final AtomicBoolean scanCancelled = new AtomicBoolean(false);
    private final ExecutorService ioExecutor = Executors.newCachedThreadPool();
    private volatile Session sshSession = null;
    private volatile ChannelShell sshChannel = null;
    private volatile OutputStream sshStdin = null;
    private static final Pattern ANSI_ESCAPE_PATTERN = Pattern.compile("\u001B\\[[0-9;?]*[ -/]*[@-~]");

    @Override
    protected void handleOnDestroy() {
        scanCancelled.set(true);
        closeSshQuietly();
        ioExecutor.shutdownNow();
        super.handleOnDestroy();
    }

    @PluginMethod
    public void stopScan(PluginCall call) {
        scanCancelled.set(true);
        JSObject ret = new JSObject();
        ret.put("stopped", true);
        call.resolve(ret);
    }

    @PluginMethod
    public void getNetworkTelemetry(PluginCall call) {
        ioExecutor.execute(() -> {
            try {
                Context ctx = getContext();
                JSObject result = new JSObject();

                String deviceName = (Build.MANUFACTURER + " " + Build.MODEL).trim();
                result.put("hostname", deviceName.isEmpty() ? "Android Device" : deviceName);
                result.put("platform", "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
                result.put("arch", Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "arm64-v8a");
                result.put("nodeVersion", "Native");
                result.put("uptimeSeconds", SystemClock.elapsedRealtime() / 1000L);
                result.put("cpuCount", Math.max(1, Runtime.getRuntime().availableProcessors()));
                result.put("cpuModel", Build.HARDWARE);
                JSArray loadAvg = new JSArray();
                loadAvg.put(0);
                loadAvg.put(0);
                loadAvg.put(0);
                result.put("loadAvg", loadAvg);

                ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
                if (am != null) {
                    ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
                    am.getMemoryInfo(mi);
                    long total = mi.totalMem;
                    long used = Math.max(0L, total - mi.availMem);
                    int pct = total > 0 ? (int) Math.round((used * 100.0) / total) : 0;
                    result.put("memoryTotalBytes", total);
                    result.put("memoryUsedBytes", used);
                    result.put("memoryPercent", pct);
                } else {
                    result.put("memoryTotalBytes", 0L);
                    result.put("memoryUsedBytes", 0L);
                    result.put("memoryPercent", 0);
                }

                String gatewayIp = "";
                String activeIfaceName = "";
                String transportType = "Offline";
                List<String> dnsServers = new ArrayList<>();
                JSArray linkSubnets = new JSArray();

                ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
                Set<String> seenSubnets = new LinkedHashSet<>();
                if (cm != null) {
                    Network activeNet = cm.getActiveNetwork();
                    Network[] allNets = cm.getAllNetworks();
                    List<Network> orderedNets = new ArrayList<>();
                    if (activeNet != null) orderedNets.add(activeNet);
                    if (allNets != null) {
                        for (Network n : allNets) {
                            if (n != null && !n.equals(activeNet)) orderedNets.add(n);
                        }
                    }

                    for (Network net : orderedNets) {
                        boolean isActive = net.equals(activeNet);
                        NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                        String netType = "Connected";
                        if (caps != null) {
                            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                netType = "Wi-Fi";
                            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                                netType = "Ethernet";
                            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                netType = "VPN";
                            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                                netType = "Cellular";
                            }
                        }
                        if (isActive) transportType = netType;

                        LinkProperties lp = cm.getLinkProperties(net);
                        if (lp == null) continue;
                        String ifName = lp.getInterfaceName() != null ? lp.getInterfaceName() : netType;
                        if (isActive && lp.getInterfaceName() != null) {
                            activeIfaceName = lp.getInterfaceName();
                        }
                        for (RouteInfo route : lp.getRoutes()) {
                            if (route.isDefaultRoute() && route.getGateway() != null) {
                                InetAddress gw = route.getGateway();
                                if (!gw.isAnyLocalAddress() && gw instanceof Inet4Address && (gatewayIp.isEmpty() || isActive)) {
                                    gatewayIp = gw.getHostAddress();
                                    break;
                                }
                            }
                        }
                        if (isActive) {
                            for (InetAddress dns : lp.getDnsServers()) {
                                if (dns.getHostAddress() != null) dnsServers.add(dns.getHostAddress());
                            }
                        }
                        // Skip carrier cellular subnets for auto LAN sweeping unless no LAN exists
                        if ("Cellular".equals(netType) && !orderedNets.isEmpty() && linkSubnets.length() > 0) {
                            continue;
                        }
                        for (LinkAddress la : lp.getLinkAddresses()) {
                            InetAddress addr = la.getAddress();
                            if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                                String ip = addr.getHostAddress();
                                int prefix = Math.max(8, Math.min(30, la.getPrefixLength()));
                                String cidr = networkCidr(ip, prefix);
                                if (cidr != null && seenSubnets.add(cidr)) {
                                    JSObject s = new JSObject();
                                    s.put("name", ifName);
                                    s.put("address", ip);
                                    s.put("prefix", prefix);
                                    s.put("netmask", prefixToNetmask(prefix));
                                    s.put("cidr", cidr);
                                    linkSubnets.put(s);
                                }
                            }
                        }
                    }
                }

                String wifiSsid = "";
                int wifiLinkMbps = 0;
                try {
                    WifiManager wm = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                    if (wm != null) {
                        @SuppressWarnings("deprecation")
                        WifiInfo info = wm.getConnectionInfo();
                        if (info != null) {
                            wifiLinkMbps = info.getLinkSpeed();
                            String rawSsid = info.getSSID();
                            if (rawSsid != null && !rawSsid.equals("<unknown ssid>")) {
                                wifiSsid = rawSsid.replaceAll("^\"|\"$", "");
                            }
                        }
                    }
                } catch (Exception ignored) {
                }

                JSArray interfaces = new JSArray();
                String primaryLocalIp = "";
                Enumeration<NetworkInterface> nis = NetworkInterface.getNetworkInterfaces();
                if (nis != null) {
                    while (nis.hasMoreElements()) {
                        NetworkInterface ni = nis.nextElement();
                        boolean isUp = false;
                        boolean isLoopback = false;
                        try {
                            isUp = ni.isUp();
                            isLoopback = ni.isLoopback();
                        } catch (Exception ignored) {
                        }
                        if (!isUp) continue;

                        String macStr = "N/A";
                        try {
                            byte[] hw = ni.getHardwareAddress();
                            if (hw != null && hw.length == 6) {
                                macStr = formatMac(hw);
                            }
                        } catch (Exception ignored) {
                        }

                        for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                            InetAddress addr = ia.getAddress();
                            if (addr == null) continue;
                            String hostAddr = addr.getHostAddress();
                            if (hostAddr == null) continue;
                            int zoneIdx = hostAddr.indexOf('%');
                            if (zoneIdx >= 0) hostAddr = hostAddr.substring(0, zoneIdx);

                            if (addr instanceof Inet4Address) {
                                int prefix = ia.getNetworkPrefixLength();
                                if (prefix <= 0 || prefix > 32) prefix = 24;
                                JSObject iface = new JSObject();
                                iface.put("name", ni.getName());
                                iface.put("address", hostAddr);
                                iface.put("netmask", prefixToNetmask(prefix));
                                iface.put("prefix", prefix);
                                iface.put("mac", macStr);
                                iface.put("internal", isLoopback || addr.isLoopbackAddress());
                                interfaces.put(iface);

                                if (!isLoopback && !addr.isLoopbackAddress()) {
                                    if (primaryLocalIp.isEmpty() || ni.getName().equals(activeIfaceName)) {
                                        primaryLocalIp = hostAddr;
                                    }
                                }
                            }
                        }
                    }
                }

                result.put("localIp", primaryLocalIp.isEmpty() ? "127.0.0.1" : primaryLocalIp);
                result.put("interfaces", interfaces);
                result.put("gateway", gatewayIp);
                result.put("transport", transportType);
                result.put("wifiSsid", wifiSsid);
                result.put("wifiLinkMbps", wifiLinkMbps);
                JSArray dnsArr = new JSArray();
                for (String d : dnsServers) dnsArr.put(d);
                result.put("dnsServers", dnsArr);
                result.put("subnets", linkSubnets);
                result.put("androidApi", Build.VERSION.SDK_INT);

                call.resolve(result);
            } catch (Exception e) {
                call.reject("Failed to read Android network telemetry: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void scanNetwork(PluginCall call) {
        JSArray rawTargets = call.getArray("targets");
        String engine = call.getString("engine", "DEEP");
        boolean enrich = call.getBoolean("enrich", true);
        String gateway = call.getString("gateway", "");

        List<String> targets = new ArrayList<>();
        if (rawTargets != null) {
            for (int i = 0; i < rawTargets.length(); i++) {
                try {
                    String ip = rawTargets.getString(i);
                    if (ip != null && !ip.trim().isEmpty()) {
                        targets.add(ip.trim());
                    }
                } catch (Exception ignored) {
                }
            }
        }

        if (targets.isEmpty()) {
            call.reject("No targets supplied for Android scan.");
            return;
        }
        if (targets.size() > 2048) {
            targets = targets.subList(0, 2048);
        }

        final List<String> finalTargets = targets;
        final String finalEngine = engine != null ? engine.toUpperCase(Locale.US) : "DEEP";
        final String finalGateway = gateway != null ? gateway : "";
        scanCancelled.set(false);

        ioExecutor.execute(() -> {
            WifiManager.MulticastLock multicastLock = null;
            ExecutorService pool = null;
            try {
                Context ctx = getContext();
                try {
                    WifiManager wm = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                    if (wm != null) {
                        multicastLock = wm.createMulticastLock("sheldon-discovery");
                        multicastLock.setReferenceCounted(false);
                        multicastLock.acquire();
                    }
                } catch (Exception ignored) {
                }

                Map<String, String> ssdpHints = new ConcurrentHashMap<>();
                Map<String, String> mdnsNames = new ConcurrentHashMap<>();
                Map<String, String> wsdHints = new ConcurrentHashMap<>();
                Set<String> targetSet = new LinkedHashSet<>(finalTargets);
                Set<String> localIps = getLocalIpv4Addresses();
                String firstSeen = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());

                // Stage 1: Wake sleeping Wi-Fi radios + Multicast SSDP / WS-Discovery / mDNS / NsdManager
                if (finalEngine.equals("DEEP") || finalEngine.equals("ARP")) {
                    emitProgress(0, finalTargets.size(), "Waking LAN devices & running SSDP / WS-Discovery / mDNS / NSD...", null);
                    sendUdpWakeBurst(finalTargets);

                    // Run SSDP (2 bursts), WS-Discovery (printers/Windows PCs), mDNS (multi-service), and Android NsdManager in parallel
                    ExecutorService stage1Pool = Executors.newFixedThreadPool(4);
                    List<Future<?>> s1 = new ArrayList<>();
                    s1.add(stage1Pool.submit(() -> discoverSsdp(ssdpHints, 1800)));
                    s1.add(stage1Pool.submit(() -> discoverWsDiscovery(wsdHints, 1600)));
                    s1.add(stage1Pool.submit(() -> discoverMdns(mdnsNames, 2000)));
                    s1.add(stage1Pool.submit(() -> discoverViaNsdManager(ctx, mdnsNames, 2000)));
                    for (Future<?> f : s1) {
                        try {
                            f.get(3, TimeUnit.SECONDS);
                        } catch (Exception ignored) {
                        }
                    }
                    stage1Pool.shutdownNow();
                    Set<String> stage1Ips = new LinkedHashSet<>();
                    stage1Ips.addAll(ssdpHints.keySet());
                    stage1Ips.addAll(mdnsNames.keySet());
                    stage1Ips.addAll(wsdHints.keySet());
                    emitProgress(0, finalTargets.size(),
                        "Passive discovery found " + stage1Ips.size() + " responder(s). Probing every IP (ICMP + TCP/RST + NetBIOS)...", null);
                }

                // Stage 2: Parallel ultra-deep probing across every requested target
                int threadCount = Math.min(64, Math.max(24, finalTargets.size()));
                pool = Executors.newFixedThreadPool(threadCount);
                Map<String, JSObject> discoveredMap = new ConcurrentHashMap<>();
                Map<String, String> arpTable = readArpCache();
                AtomicInteger doneCount = new AtomicInteger(0);

                List<Future<?>> futures = new ArrayList<>();
                for (String ip : finalTargets) {
                    futures.add(pool.submit(() -> {
                        if (scanCancelled.get()) return;
                        try {
                            String combinedHint = mergeHints(ssdpHints.get(ip), wsdHints.get(ip));
                            JSObject hostObj = probeSingleHost(
                                ip,
                                finalEngine,
                                enrich,
                                localIps.contains(ip),
                                ip.equals(finalGateway),
                                combinedHint,
                                mdnsNames.get(ip),
                                arpTable.get(ip),
                                firstSeen
                            );
                            if (hostObj != null) {
                                discoveredMap.put(ip, hostObj);
                                int cur = doneCount.incrementAndGet();
                                emitProgress(cur, finalTargets.size(), "", hostObj);
                            } else {
                                int cur = doneCount.incrementAndGet();
                                if (cur % 6 == 0 || cur == finalTargets.size()) {
                                    emitProgress(cur, finalTargets.size(), "", null);
                                }
                            }
                        } catch (Exception ignored) {
                            int cur = doneCount.incrementAndGet();
                            if (cur % 6 == 0 || cur == finalTargets.size()) {
                                emitProgress(cur, finalTargets.size(), "", null);
                            }
                        }
                    }));
                }

                for (Future<?> f : futures) {
                    if (scanCancelled.get()) {
                        f.cancel(true);
                    } else {
                        try {
                            f.get();
                        } catch (Exception ignored) {
                        }
                    }
                }

                // Stage 3: Ensure every multicast/NSD responder (phones, tablets, printers, TVs) appears even outside active probe reply
                if (!scanCancelled.get()) {
                    Set<String> extraIps = new LinkedHashSet<>();
                    extraIps.addAll(ssdpHints.keySet());
                    extraIps.addAll(mdnsNames.keySet());
                    extraIps.addAll(wsdHints.keySet());
                    for (String extraIp : extraIps) {
                        if (!discoveredMap.containsKey(extraIp) && (targetSet.contains(extraIp) || extraIp.equals(finalGateway))) {
                            List<String> m = new ArrayList<>();
                            if (ssdpHints.containsKey(extraIp)) m.add("SSDP");
                            if (wsdHints.containsKey(extraIp)) m.add("WSD");
                            if (mdnsNames.containsKey(extraIp)) m.add("mDNS");
                            JSObject h = buildHostRecord(
                                extraIp,
                                arpTable.get(extraIp),
                                mdnsNames.get(extraIp),
                                "",
                                Collections.emptyList(),
                                new LinkedHashMap<>(),
                                mergeHints(ssdpHints.get(extraIp), wsdHints.get(extraIp)),
                                0,
                                0.0,
                                m,
                                extraIp.equals(finalGateway),
                                localIps.contains(extraIp),
                                firstSeen
                            );
                            discoveredMap.put(extraIp, h);
                            emitProgress(finalTargets.size(), finalTargets.size(), "", h);
                        }
                    }
                }

                // Refresh ARP table best-effort after probing (helps on Android 8/9 or rooted devices)
                Map<String, String> postArp = readArpCache();
                for (Map.Entry<String, JSObject> entry : discoveredMap.entrySet()) {
                    String mac = postArp.get(entry.getKey());
                    if (mac != null && !mac.isEmpty() && !"00:00:00:00:00:00".equals(mac)) {
                        try {
                            entry.getValue().put("mac", mac.toUpperCase(Locale.US));
                        } catch (Exception ignored) {
                        }
                    }
                }

                JSArray hostList = new JSArray();
                List<String> sortedKeys = new ArrayList<>(discoveredMap.keySet());
                Collections.sort(sortedKeys, SheldonNetworkPlugin::compareIpStrings);
                for (String key : sortedKeys) {
                    hostList.put(discoveredMap.get(key));
                }

                JSObject ret = new JSObject();
                ret.put("hosts", hostList);
                ret.put("cancelled", scanCancelled.get());
                ret.put("arpRestricted", Build.VERSION.SDK_INT >= 29 && postArp.isEmpty());
                ret.put("scannedCount", doneCount.get());
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("Android network scan failed: " + e.getMessage(), e);
            } finally {
                if (pool != null) {
                    pool.shutdownNow();
                }
                if (multicastLock != null && multicastLock.isHeld()) {
                    try {
                        multicastLock.release();
                    } catch (Exception ignored) {
                    }
                }
            }
        });
    }

    @PluginMethod
    public void scanPorts(PluginCall call) {
        String host = call.getString("host", "").trim();
        JSArray portsArr = call.getArray("ports");
        if (host.isEmpty()) {
            call.reject("Host is required.");
            return;
        }
        List<Integer> ports = new ArrayList<>();
        if (portsArr != null && portsArr.length() > 0) {
            for (int i = 0; i < portsArr.length(); i++) {
                try {
                    int p = portsArr.getInt(i);
                    if (p >= 1 && p <= 65535) ports.add(p);
                } catch (Exception ignored) {
                }
            }
        }
        if (ports.isEmpty()) {
            for (int p : COMMON_PORTS) ports.add(p);
        }
        if (ports.size() > 256) {
            ports = ports.subList(0, 256);
        }

        final List<Integer> finalPorts = ports;
        ioExecutor.execute(() -> {
            ExecutorService pool = Executors.newFixedThreadPool(Math.min(32, Math.max(4, finalPorts.size())));
            try {
                InetAddress addr = InetAddress.getByName(host);
                String resolvedIp = addr.getHostAddress();
                Map<Integer, JSObject> openMap = new ConcurrentHashMap<>();
                List<Future<?>> futures = new ArrayList<>();
                long started = System.nanoTime();

                for (int port : finalPorts) {
                    futures.add(pool.submit(() -> {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress(addr, port), 500);
                            s.setSoTimeout(450);
                            String banner = grabBanner(s, port, host);
                            JSObject row = new JSObject();
                            row.put("host", resolvedIp);
                            row.put("port", port);
                            row.put("protocol", "TCP");
                            row.put("state", "open");
                            row.put("service", guessServiceName(port));
                            row.put("version", banner);
                            openMap.put(port, row);
                        } catch (Exception ignored) {
                        }
                    }));
                }

                for (Future<?> f : futures) {
                    try {
                        f.get(4, TimeUnit.SECONDS);
                    } catch (Exception ignored) {
                    }
                }

                double elapsedSec = (System.nanoTime() - started) / 1_000_000_000.0;
                List<Integer> sortedPorts = new ArrayList<>(openMap.keySet());
                Collections.sort(sortedPorts);
                JSArray rows = new JSArray();
                for (int p : sortedPorts) rows.put(openMap.get(p));

                JSObject ret = new JSObject();
                ret.put("resolvedIp", resolvedIp);
                ret.put("hostname", addr.getCanonicalHostName());
                ret.put("elapsedSeconds", Math.round(elapsedSec * 100.0) / 100.0);
                ret.put("scannedPorts", finalPorts.size());
                ret.put("rows", rows);
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("Port scan failed: " + e.getMessage(), e);
            } finally {
                pool.shutdownNow();
            }
        });
    }

    @PluginMethod
    public void pingHost(PluginCall call) {
        String host = call.getString("host", "").trim();
        int timeoutMs = call.getInt("timeoutMs", 1500);
        if (host.isEmpty()) {
            call.reject("Target host is required.");
            return;
        }
        // Basic host validation to prevent unsafe characters
        if (!host.matches("^[a-zA-Z0-9.:\\-_]+$")) {
            call.reject("Invalid host format.");
            return;
        }
        ioExecutor.execute(() -> {
            JSObject ret = new JSObject();
            PingResult pr = runSystemPing(host, 1, Math.max(1, (timeoutMs + 999) / 1000));
            if (pr.alive) {
                ret.put("alive", true);
                ret.put("rttMs", round1(pr.rttMs));
                ret.put("ttl", pr.ttl);
                ret.put("method", "ICMP");
                call.resolve(ret);
                return;
            }
            // Fallback to TCP connect timing for ICMP-blocked hosts
            int[] fallbackPorts = {80, 443, 22, 53, 8080};
            for (int p : fallbackPorts) {
                long t0 = System.nanoTime();
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(host, p), Math.min(800, timeoutMs));
                    double ms = (System.nanoTime() - t0) / 1_000_000.0;
                    ret.put("alive", true);
                    ret.put("rttMs", round1(ms));
                    ret.put("ttl", 0);
                    ret.put("method", "TCP/" + p);
                    call.resolve(ret);
                    return;
                } catch (Exception ignored) {
                }
            }
            ret.put("alive", false);
            ret.put("rttMs", -1);
            ret.put("ttl", 0);
            ret.put("method", "TIMEOUT");
            call.resolve(ret);
        });
    }

    @PluginMethod
    public void sendWolPacket(PluginCall call) {
        String mac = call.getString("mac", "");
        String broadcast = call.getString("broadcast", "255.255.255.255");
        int port = call.getInt("port", 9);

        String clean = mac.replaceAll("[^0-9a-fA-F]", "");
        if (clean.length() != 12) {
            call.reject("MAC address must contain 12 hex characters.");
            return;
        }
        ioExecutor.execute(() -> {
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.setBroadcast(true);
                byte[] macBytes = new byte[6];
                for (int i = 0; i < 6; i++) {
                    macBytes[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
                }
                byte[] payload = new byte[6 + 16 * 6];
                for (int i = 0; i < 6; i++) payload[i] = (byte) 0xFF;
                for (int i = 0; i < 16; i++) {
                    System.arraycopy(macBytes, 0, payload, 6 + i * 6, 6);
                }
                InetAddress addr = InetAddress.getByName(broadcast.trim().isEmpty() ? "255.255.255.255" : broadcast.trim());
                DatagramPacket packet = new DatagramPacket(payload, payload.length, addr, Math.max(1, Math.min(65535, port)));
                socket.send(packet);
                JSObject ret = new JSObject();
                ret.put("sent", true);
                ret.put("target", addr.getHostAddress() + ":" + port);
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("Failed to send Wake-on-LAN packet: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void dnsLookup(PluginCall call) {
        String hostname = call.getString("hostname", "").trim();
        if (hostname.isEmpty()) {
            call.reject("Hostname is required.");
            return;
        }
        ioExecutor.execute(() -> {
            try {
                InetAddress[] addrs = InetAddress.getAllByName(hostname);
                JSArray aArr = new JSArray();
                JSArray aaaaArr = new JSArray();
                for (InetAddress a : addrs) {
                    String ip = a.getHostAddress();
                    if (ip == null) continue;
                    if (a instanceof Inet4Address) aArr.put(ip);
                    else if (a instanceof Inet6Address) aaaaArr.put(ip);
                }
                JSObject records = new JSObject();
                records.put("A", aArr);
                records.put("AAAA", aaaaArr);
                records.put("MX", new JSArray());
                records.put("TXT", new JSArray());
                records.put("NS", new JSArray());
                records.put("CNAME", new JSArray());
                JSObject ret = new JSObject();
                ret.put("hostname", hostname);
                ret.put("records", records);
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("DNS lookup failed: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void inspectSsl(PluginCall call) {
        String hostname = call.getString("hostname", "").trim();
        int port = call.getInt("port", 443);
        if (hostname.isEmpty()) {
            call.reject("Hostname is required.");
            return;
        }
        ioExecutor.execute(() -> {
            SSLSocket socket = null;
            try {
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                socket = (SSLSocket) factory.createSocket();
                socket.connect(new InetSocketAddress(hostname, Math.max(1, Math.min(65535, port))), 5000);
                socket.setSoTimeout(5000);
                if (Build.VERSION.SDK_INT >= 24 && !hostname.matches("^[0-9.]+$")) {
                    SSLParameters params = socket.getSSLParameters();
                    params.setServerNames(Collections.singletonList(new SNIHostName(hostname)));
                    socket.setSSLParameters(params);
                }
                socket.startHandshake();
                Certificate[] certs = socket.getSession().getPeerCertificates();
                if (certs == null || certs.length == 0 || !(certs[0] instanceof X509Certificate)) {
                    throw new Exception("No X.509 certificate returned.");
                }
                X509Certificate cert = (X509Certificate) certs[0];
                Date now = new Date();
                long daysLeft = (cert.getNotAfter().getTime() - now.getTime()) / (1000L * 60L * 60L * 24L);
                String status = daysLeft < 0 ? "EXPIRED" : daysLeft <= 30 ? "EXPIRING_SOON" : "VALID";

                SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
                iso.setTimeZone(TimeZone.getTimeZone("UTC"));

                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] fp = md.digest(cert.getEncoded());
                StringBuilder fpSb = new StringBuilder();
                for (int i = 0; i < fp.length; i++) {
                    if (i > 0) fpSb.append(':');
                    fpSb.append(String.format(Locale.US, "%02X", fp[i]));
                }

                JSArray sans = new JSArray();
                try {
                    Collection<List<?>> sanList = cert.getSubjectAlternativeNames();
                    if (sanList != null) {
                        for (List<?> item : sanList) {
                            if (item.size() >= 2 && item.get(1) != null) {
                                sans.put(String.valueOf(item.get(1)));
                            }
                        }
                    }
                } catch (Exception ignored) {
                }

                JSObject ret = new JSObject();
                ret.put("hostname", hostname);
                ret.put("port", port);
                ret.put("commonName", extractCn(cert.getSubjectX500Principal().getName()));
                ret.put("issuer", extractCn(cert.getIssuerX500Principal().getName()));
                ret.put("validFrom", iso.format(cert.getNotBefore()));
                ret.put("validUntil", iso.format(cert.getNotAfter()));
                ret.put("daysLeft", daysLeft);
                ret.put("status", status);
                ret.put("protocol", socket.getSession().getProtocol());
                ret.put("cipher", socket.getSession().getCipherSuite());
                ret.put("sans", sans);
                ret.put("fingerprint256", fpSb.toString());
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("SSL inspection failed: " + e.getMessage(), e);
            } finally {
                if (socket != null) {
                    try {
                        socket.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        });
    }

    @PluginMethod
    public void saveTextFile(PluginCall call) {
        String filename = call.getString("filename", "sheldon_export.txt");
        String content = call.getString("content", "");
        String mimeType = call.getString("mimeType", "text/plain");
        ioExecutor.execute(() -> {
            try {
                Context ctx = getContext();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Downloads.DISPLAY_NAME, filename);
                    values.put(MediaStore.Downloads.MIME_TYPE, mimeType.split(";")[0]);
                    values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                    Uri uri = ctx.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri != null) {
                        try (OutputStream os = ctx.getContentResolver().openOutputStream(uri)) {
                            if (os != null) {
                                os.write(content.getBytes(StandardCharsets.UTF_8));
                            }
                        }
                        JSObject ret = new JSObject();
                        ret.put("saved", true);
                        ret.put("location", "Downloads/" + filename);
                        call.resolve(ret);
                        return;
                    }
                }
                // Fallback: native Android Share Sheet
                Intent share = new Intent(Intent.ACTION_SEND);
                share.setType(mimeType.split(";")[0]);
                share.putExtra(Intent.EXTRA_SUBJECT, filename);
                share.putExtra(Intent.EXTRA_TEXT, content);
                share.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                Intent chooser = Intent.createChooser(share, "Save or Share " + filename);
                chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ctx.startActivity(chooser);
                JSObject ret = new JSObject();
                ret.put("saved", true);
                ret.put("location", "Share Sheet");
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("Could not save file: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void sshConnect(PluginCall call) {
        String host = call.getString("host", "").trim();
        int port = call.getInt("port", 22);
        String username = call.getString("username", "").trim();
        String password = call.getString("password", "");
        String privateKey = call.getString("privateKey", "");

        if (host.isEmpty() || username.isEmpty()) {
            call.reject("Host and username are required for SSH.");
            return;
        }
        ioExecutor.execute(() -> {
            closeSshQuietly();
            try {
                JSch jsch = new JSch();
                if (privateKey != null && !privateKey.trim().isEmpty()) {
                    byte[] keyBytes = privateKey.getBytes(StandardCharsets.UTF_8);
                    byte[] passBytes = (password != null && !password.isEmpty())
                        ? password.getBytes(StandardCharsets.UTF_8)
                        : null;
                    jsch.addIdentity("sheldon-key", keyBytes, null, passBytes);
                }
                Session session = jsch.getSession(username, host, Math.max(1, Math.min(65535, port)));
                if (password != null && !password.isEmpty()) {
                    session.setPassword(password);
                }
                session.setConfig("StrictHostKeyChecking", "no");
                session.setConfig("PreferredAuthentications", "publickey,keyboard-interactive,password");
                session.setTimeout(10000);
                session.connect(10000);

                String fingerprint = "unknown";
                try {
                    HostKey hk = session.getHostKey();
                    if (hk != null) {
                        fingerprint = hk.getFingerPrint(jsch);
                    }
                } catch (Exception ignored) {
                }

                ChannelShell channel = (ChannelShell) session.openChannel("shell");
                channel.setPtyType("xterm-256color");
                channel.setPtySize(120, 36, 960, 720);
                InputStream in = channel.getInputStream();
                OutputStream out = channel.getOutputStream();
                channel.connect(8000);

                sshSession = session;
                sshChannel = channel;
                sshStdin = out;

                // Stream live SSH output back to the WebView terminal
                ioExecutor.execute(() -> {
                    byte[] buf = new byte[4096];
                    try {
                        while (sshChannel == channel && !channel.isClosed()) {
                            int n = in.read(buf);
                            if (n < 0) break;
                            if (n > 0) {
                                String raw = new String(buf, 0, n, StandardCharsets.UTF_8);
                                String clean = ANSI_ESCAPE_PATTERN.matcher(raw).replaceAll("");
                                JSObject ev = new JSObject();
                                ev.put("data", clean);
                                notifyListeners("sshOutput", ev);
                            }
                        }
                    } catch (Exception ignored) {
                    } finally {
                        if (sshChannel == channel) {
                            closeSshQuietly();
                            JSObject closed = new JSObject();
                            closed.put("reason", "Session closed by remote host.");
                            notifyListeners("sshClosed", closed);
                        }
                    }
                });

                JSObject ret = new JSObject();
                ret.put("connected", true);
                ret.put("fingerprint", fingerprint);
                ret.put("host", host);
                ret.put("username", username);
                ret.put("port", port);
                call.resolve(ret);
            } catch (Exception e) {
                closeSshQuietly();
                call.reject("SSH connection failed: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void sshSend(PluginCall call) {
        String data = call.getString("data", "");
        OutputStream out = sshStdin;
        if (out == null || sshChannel == null || sshChannel.isClosed()) {
            call.reject("SSH session is not connected.");
            return;
        }
        ioExecutor.execute(() -> {
            try {
                out.write(data.getBytes(StandardCharsets.UTF_8));
                out.flush();
                JSObject ret = new JSObject();
                ret.put("sent", true);
                call.resolve(ret);
            } catch (Exception e) {
                call.reject("Failed to send SSH data: " + e.getMessage(), e);
            }
        });
    }

    @PluginMethod
    public void sshDisconnect(PluginCall call) {
        closeSshQuietly();
        JSObject ret = new JSObject();
        ret.put("disconnected", true);
        call.resolve(ret);
    }

    private synchronized void closeSshQuietly() {
        try {
            if (sshStdin != null) sshStdin.close();
        } catch (Exception ignored) {
        }
        try {
            if (sshChannel != null) sshChannel.disconnect();
        } catch (Exception ignored) {
        }
        try {
            if (sshSession != null) sshSession.disconnect();
        } catch (Exception ignored) {
        }
        sshStdin = null;
        sshChannel = null;
        sshSession = null;
    }

    // ---- Helpers ----

    private void emitProgress(int current, int total, String message, JSObject host) {
        JSObject ev = new JSObject();
        ev.put("current", current);
        ev.put("total", total);
        if (message != null && !message.isEmpty()) ev.put("message", message);
        if (host != null) ev.put("host", host);
        notifyListeners("scanProgress", ev);
    }

    private JSObject probeSingleHost(
        String ip,
        String engine,
        boolean enrich,
        boolean isLocalSelf,
        boolean isGateway,
        String discoveryHint,
        String mdnsName,
        String arpMac,
        String firstSeen
    ) {
        List<String> methods = new ArrayList<>();
        boolean alive = isLocalSelf || isGateway;
        double rttMs = isLocalSelf ? 0.1 : -1;
        int ttl = isLocalSelf ? 64 : 0;

        if (isLocalSelf) methods.add("LOCAL");
        if (isGateway && !methods.contains("GW")) methods.add("GW");

        // 1. ICMP / Ping probe (2 packets wakes power-saving smartphones & tablets!)
        if (!engine.equals("TCP") && !isLocalSelf) {
            PingResult pr = runSystemPing(ip, 2, 1);
            if (pr.alive) {
                alive = true;
                rttMs = pr.rttMs;
                ttl = pr.ttl;
                methods.add("ICMP");
            } else {
                long t0 = System.nanoTime();
                try {
                    if (InetAddress.getByName(ip).isReachable(550)) {
                        alive = true;
                        rttMs = (System.nanoTime() - t0) / 1_000_000.0;
                        methods.add("REACH");
                    }
                } catch (Exception ignored) {
                }
            }
        }

        // 2. Proactive NetBIOS NBSTAT query (catches Windows laptops even with firewall blocking ICMP & TCP!)
        String netbios = "";
        if (!isLocalSelf && !engine.equals("ICMP") && (engine.equals("DEEP") || engine.equals("ARP"))) {
            netbios = queryNetbiosName(ip, 260);
            if (!netbios.isEmpty()) {
                alive = true;
                if (!methods.contains("NBNS")) methods.add("NBNS");
            }
        }

        // 3. TCP Connect + TCP RST (ECONNREFUSED) Alive Detection!
        //    CRITICAL: Live smartphones, tablets, and laptops reply with TCP RST (ConnectException: refused)
        //    even when ping is blocked and zero ports are open! Offline IPs time out.
        List<Integer> openPorts = new ArrayList<>();
        Map<Integer, String> banners = new LinkedHashMap<>();

        if (!isLocalSelf && !engine.equals("ICMP")) {
            int[] firstPass = alive
                ? (enrich ? COMMON_PORTS : new int[]{22, 80, 135, 443, 445, 631, 3389, 5357, 8008, 8080, 9100, 62078})
                : FAST_DISCOVERY_PORTS;
            int timeoutMs = alive ? 320 : 380;

            for (int port : firstPass) {
                if (scanCancelled.get()) break;
                long t0 = System.nanoTime();
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(ip, port), timeoutMs);
                    double ms = (System.nanoTime() - t0) / 1_000_000.0;
                    if (!alive) {
                        alive = true;
                        rttMs = ms;
                        methods.add("TCP");
                    } else if (rttMs < 0) {
                        rttMs = ms;
                    }
                    openPorts.add(port);
                    if (enrich) {
                        s.setSoTimeout(350);
                        String b = grabBanner(s, port, ip);
                        if (!b.isEmpty()) banners.put(port, b);
                    }
                } catch (ConnectException ce) {
                    String msg = ce.getMessage() != null ? ce.getMessage().toLowerCase(Locale.US) : "";
                    if (msg.contains("refused") || msg.contains("econnrefused")) {
                        double ms = (System.nanoTime() - t0) / 1_000_000.0;
                        if (!alive) {
                            alive = true;
                            rttMs = ms;
                            methods.add("RST");
                            // Once proven alive via RST, stop early if not enriching
                            if (!enrich) break;
                        }
                    }
                } catch (Exception ignored) {
                }
            }

            // If confirmed alive and enrichment enabled, scan remaining ports
            if (alive && enrich && !scanCancelled.get() && firstPass != COMMON_PORTS) {
                Set<Integer> checked = new LinkedHashSet<>();
                for (int p : firstPass) checked.add(p);
                for (int port : COMMON_PORTS) {
                    if (checked.contains(port) || scanCancelled.get()) continue;
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress(ip, port), 260);
                        openPorts.add(port);
                        s.setSoTimeout(320);
                        String b = grabBanner(s, port, ip);
                        if (!b.isEmpty()) banners.put(port, b);
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        if (discoveryHint != null && !discoveryHint.isEmpty()) {
            alive = true;
            if (discoveryHint.contains("WSD") && !methods.contains("WSD")) {
                methods.add("WSD");
            }
            if (!discoveryHint.equals("WSD Printer") && !discoveryHint.equals("WSD Windows PC")
                && !discoveryHint.equals("WSD IP Camera") && !discoveryHint.equals("WSD Device")
                && !methods.contains("SSDP")) {
                methods.add("SSDP");
            }
        }
        if (mdnsName != null && !mdnsName.isEmpty()) {
            alive = true;
            if (!methods.contains("mDNS")) methods.add("mDNS");
        }
        if (arpMac != null && !arpMac.isEmpty() && !"00:00:00:00:00:00".equals(arpMac)) {
            alive = true;
            if (!methods.contains("ARP")) methods.add("ARP");
        }

        if (!alive) return null;

        String hostname = "";
        if (isLocalSelf) {
            hostname = (Build.MANUFACTURER + " " + Build.MODEL).trim();
        } else if (mdnsName != null && !mdnsName.isEmpty()) {
            hostname = mdnsName;
        } else {
            try {
                InetAddress a = InetAddress.getByName(ip);
                String canon = a.getCanonicalHostName();
                if (canon != null && !canon.equals(ip)) hostname = canon;
            } catch (Exception ignored) {
            }
        }

        if (netbios.isEmpty() && enrich && !isLocalSelf && (openPorts.contains(139) || openPorts.contains(445) || openPorts.contains(5357) || ttl >= 120)) {
            netbios = queryNetbiosName(ip, 320);
        }

        return buildHostRecord(
            ip,
            arpMac,
            hostname,
            netbios,
            openPorts,
            banners,
            discoveryHint,
            ttl,
            Math.max(0.1, rttMs),
            methods,
            isGateway,
            isLocalSelf,
            firstSeen
        );
    }

    private JSObject buildHostRecord(
        String ip,
        String mac,
        String hostname,
        String netbios,
        List<Integer> openPorts,
        Map<Integer, String> banners,
        String ssdpInfo,
        int ttl,
        double rttMs,
        List<String> methods,
        boolean isGateway,
        boolean isLocalSelf,
        String firstSeen
    ) {
        JSObject h = new JSObject();
        h.put("ip", ip);
        h.put("ipv6", new JSArray());
        h.put("status", "ONLINE (" + (methods.isEmpty() ? "LIVE" : methods.get(0)) + ")");
        String cleanMac = (mac != null && !mac.isEmpty() && !"00:00:00:00:00:00".equals(mac))
            ? mac.toUpperCase(Locale.US)
            : (Build.VERSION.SDK_INT >= 29 ? "Restricted (Android 10+)" : "N/A");
        h.put("mac", cleanMac);
        h.put("vendor", isLocalSelf ? Build.MANUFACTURER : "");
        h.put("hostname", hostname != null && !hostname.isEmpty() ? hostname : (netbios != null && !netbios.isEmpty() ? netbios : ip));
        if (netbios != null && !netbios.isEmpty()) {
            h.put("netbiosName", netbios);
        }
        String deviceType = classifyDevice(openPorts, banners, ssdpInfo, hostname, isGateway, isLocalSelf);
        h.put("deviceType", deviceType);
        h.put("osHint", guessOs(ttl, openPorts, banners, ssdpInfo, isLocalSelf));
        if (ttl > 0) h.put("ttl", ttl);
        h.put("ifaceName", isLocalSelf ? "this-phone" : "lan");
        JSArray mArr = new JSArray();
        for (String m : methods) mArr.put(m);
        h.put("discoveryMethods", mArr);

        Collections.sort(openPorts);
        JSArray pArr = new JSArray();
        for (int p : openPorts) pArr.put(p);
        h.put("openPortsHint", pArr);

        JSObject bObj = new JSObject();
        if (banners != null) {
            for (Map.Entry<Integer, String> e : banners.entrySet()) {
                bObj.put(String.valueOf(e.getKey()), e.getValue());
            }
        }
        if (ssdpInfo != null && !ssdpInfo.isEmpty()) {
            bObj.put("1900", "SSDP: " + ssdpInfo);
        }
        h.put("banners", bObj);
        h.put("rttMs", round1(rttMs));
        h.put("firstSeen", firstSeen);
        return h;
    }

    private static class PingResult {
        final boolean alive;
        final double rttMs;
        final int ttl;

        PingResult(boolean alive, double rttMs, int ttl) {
            this.alive = alive;
            this.rttMs = rttMs;
            this.ttl = ttl;
        }
    }

    private PingResult runSystemPing(String ip, int count, int waitSec) {
        int safeCount = Math.max(1, count);
        int safeWait = Math.max(1, waitSec);
        Process proc = null;
        try {
            proc = new ProcessBuilder("/system/bin/ping", "-c", String.valueOf(safeCount), "-W", String.valueOf(safeWait), ip)
                .redirectErrorStream(true)
                .start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    out.append(line).append('\n');
                }
            }
            boolean finished = proc.waitFor((long) safeCount * safeWait + 2, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                return new PingResult(false, -1, 0);
            }
            if (proc.exitValue() == 0) {
                String text = out.toString();
                double ms = 1.0;
                int ttl = 0;
                Matcher tm = PING_TIME_PATTERN.matcher(text);
                if (tm.find()) ms = Double.parseDouble(tm.group(1));
                Matcher ttlm = PING_TTL_PATTERN.matcher(text);
                if (ttlm.find()) ttl = Integer.parseInt(ttlm.group(1));
                return new PingResult(true, ms, ttl);
            }
        } catch (Exception ignored) {
        } finally {
            if (proc != null) proc.destroy();
        }
        return new PingResult(false, -1, 0);
    }

    private String grabBanner(Socket s, int port, String ip) {
        try {
            if (port == 22) {
                InputStream in = s.getInputStream();
                byte[] buf = new byte[256];
                int n = in.read(buf);
                if (n > 0) return new String(buf, 0, n, StandardCharsets.UTF_8).trim().split("\n")[0];
                return "SSH Service";
            }
            if (port == 80 || port == 8000 || port == 8080 || port == 5000) {
                String req = "GET / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: SheldonIT/1.0\r\nConnection: close\r\n\r\n";
                s.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
                s.getOutputStream().flush();
                InputStream in = s.getInputStream();
                byte[] buf = new byte[2048];
                int n = in.read(buf);
                if (n > 0) {
                    String resp = new String(buf, 0, n, StandardCharsets.UTF_8);
                    String server = "";
                    String title = "";
                    Matcher sm = HTTP_SERVER_PATTERN.matcher(resp);
                    if (sm.find()) server = sm.group(1).trim();
                    Matcher tm = HTTP_TITLE_PATTERN.matcher(resp);
                    if (tm.find()) title = tm.group(1).replaceAll("\\s+", " ").trim();
                    if (!title.isEmpty() && !server.isEmpty()) return "HTTP: " + title + " (" + server + ")";
                    if (!title.isEmpty()) return "HTTP: " + title;
                    if (!server.isEmpty()) return "HTTP: " + server;
                }
                return "HTTP Web Service";
            }
            if (port == 443 || port == 8443 || port == 5001) return "HTTPS / TLS";
            if (port == 445) return "SMB / File Sharing";
            if (port == 515) return "LPD / Line Printer";
            if (port == 1883) return "MQTT IoT Broker";
            if (port == 2869) return "UPnP / Windows ICS";
            if (port == 3389) return "RDP Remote Desktop";
            if (port == 5357) return "Windows WSDAPI";
            if (port == 5555) return "Android ADB";
            if (port == 5900) return "VNC Remote";
            if (port == 631) return "IPP Printer";
            if (port == 7000) return "AirPlay / macOS";
            if (port == 7680) return "Windows Delivery Opt.";
            if (port == 8008 || port == 8009) return "Chromecast / Google TV";
            if (port == 9100) return "RAW JetDirect Printer";
            if (port == 32400) return "Plex Media Server";
            if (port == 554) return "RTSP Camera Stream";
            if (port == 11311) return "ROS Master XML-RPC";
            if (port == 62078) return "Apple iOS Lockdown";
            if (port == 5432) return "PostgreSQL Database";
            if (port == 6379) return "Redis Server";
        } catch (Exception ignored) {
        }
        return "";
    }

    private String mergeHints(String a, String b) {
        if (a == null || a.isEmpty()) return b != null ? b : "";
        if (b == null || b.isEmpty()) return a;
        return a + " | " + b;
    }

    private void sendUdpWakeBurst(List<String> targets) {
        try (DatagramSocket ds = new DatagramSocket()) {
            byte[] tiny = new byte[]{0x00};
            for (String ip : targets) {
                if (scanCancelled.get()) break;
                try {
                    InetAddress addr = InetAddress.getByName(ip);
                    ds.send(new DatagramPacket(tiny, tiny.length, addr, 5353));
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void discoverSsdp(Map<String, String> out, int listenMs) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(300);
            String[] searchTargets = {"ssdp:all", "upnp:rootdevice"};
            InetAddress group = InetAddress.getByName("239.255.255.250");
            for (int burst = 0; burst < 2; burst++) {
                for (String st : searchTargets) {
                    String query = "M-SEARCH * HTTP/1.1\r\n"
                        + "HOST: 239.255.255.250:1900\r\n"
                        + "MAN: \"ssdp:discover\"\r\n"
                        + "MX: 1\r\n"
                        + "ST: " + st + "\r\n\r\n";
                    byte[] data = query.getBytes(StandardCharsets.US_ASCII);
                    socket.send(new DatagramPacket(data, data.length, group, 1900));
                }
                try { Thread.sleep(120); } catch (InterruptedException ignored) {}
            }

            long end = System.currentTimeMillis() + listenMs;
            byte[] buf = new byte[2048];
            while (System.currentTimeMillis() < end && !scanCancelled.get()) {
                try {
                    DatagramPacket resp = new DatagramPacket(buf, buf.length);
                    socket.receive(resp);
                    String ip = resp.getAddress().getHostAddress();
                    String text = new String(resp.getData(), 0, resp.getLength(), StandardCharsets.UTF_8);
                    Matcher sm = SSDP_SERVER_PATTERN.matcher(text);
                    Matcher lm = SSDP_LOCATION_PATTERN.matcher(text);
                    String info = sm.find() ? sm.group(1).trim() : (lm.find() ? lm.group(1).trim() : "UPnP Device");
                    if (ip != null) out.put(ip, info);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void discoverWsDiscovery(Map<String, String> out, int listenMs) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(300);
            String uuid = java.util.UUID.randomUUID().toString();
            String probe = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
                + "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
                + "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
                + "<soap:Header>"
                + "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
                + "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
                + "<wsa:MessageID>urn:uuid:" + uuid + "</wsa:MessageID>"
                + "</soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>";
            byte[] data = probe.getBytes(StandardCharsets.UTF_8);
            InetAddress group = InetAddress.getByName("239.255.255.250");
            socket.send(new DatagramPacket(data, data.length, group, 3702));
            socket.send(new DatagramPacket(data, data.length, group, 3702));

            long end = System.currentTimeMillis() + listenMs;
            byte[] buf = new byte[4096];
            while (System.currentTimeMillis() < end && !scanCancelled.get()) {
                try {
                    DatagramPacket resp = new DatagramPacket(buf, buf.length);
                    socket.receive(resp);
                    String ip = resp.getAddress().getHostAddress();
                    String text = new String(resp.getData(), 0, resp.getLength(), StandardCharsets.UTF_8).toLowerCase(Locale.US);
                    String label = text.contains("print") ? "WSD Printer"
                        : (text.contains("networkvideo") || text.contains("onvif") ? "WSD IP Camera"
                        : (text.contains("computer") ? "WSD Windows PC" : "WSD Device"));
                    if (ip != null && !out.containsKey(ip)) out.put(ip, label);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private byte[] buildMdnsPtrQuery(String fqdn) {
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        // Header: 1 question
        byte[] header = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        baos.write(header, 0, header.length);
        for (String label : fqdn.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            baos.write(b.length);
            baos.write(b, 0, b.length);
        }
        baos.write(0x00); // root terminator
        baos.write(0x00); baos.write(0x0C); // PTR
        baos.write(0x00); baos.write(0x01); // IN
        return baos.toByteArray();
    }

    private void discoverMdns(Map<String, String> out, int listenMs) {
        String[] services = {
            "_services._dns-sd._udp.local",
            "_ipp._tcp.local",
            "_ipps._tcp.local",
            "_printer._tcp.local",
            "_pdl-datastream._tcp.local",
            "_googlecast._tcp.local",
            "_airplay._tcp.local",
            "_apple-mobdev2._tcp.local",
            "_companion-link._tcp.local",
            "_adb-tls-connect._tcp.local",
            "_smb._tcp.local",
            "_workstation._tcp.local",
            "_ssh._tcp.local",
            "_http._tcp.local",
            "_device-info._tcp.local"
        };
        try (MulticastSocket socket = new MulticastSocket()) {
            socket.setSoTimeout(300);
            InetAddress group = InetAddress.getByName("224.0.0.251");
            for (int burst = 0; burst < 2; burst++) {
                for (String svc : services) {
                    if (scanCancelled.get()) break;
                    try {
                        byte[] q = buildMdnsPtrQuery(svc);
                        socket.send(new DatagramPacket(q, q.length, group, 5353));
                    } catch (Exception ignored) {
                    }
                }
                try { Thread.sleep(100); } catch (InterruptedException ignored) {}
            }

            long end = System.currentTimeMillis() + listenMs;
            byte[] buf = new byte[2048];
            while (System.currentTimeMillis() < end && !scanCancelled.get()) {
                try {
                    DatagramPacket resp = new DatagramPacket(buf, buf.length);
                    socket.receive(resp);
                    String ip = resp.getAddress().getHostAddress();
                    if (ip != null) {
                        String host = extractLocalName(resp.getData(), resp.getLength());
                        if (!out.containsKey(ip) || (!host.isEmpty() && out.get(ip).equals(ip))) {
                            out.put(ip, host.isEmpty() ? ip : host);
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private void discoverViaNsdManager(Context ctx, Map<String, String> out, int listenMs) {
        NsdManager nsd;
        try {
            nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
        } catch (Exception e) {
            return;
        }
        if (nsd == null) return;
        String[] types = {"_http._tcp.", "_ipp._tcp.", "_printer._tcp.", "_smb._tcp.", "_googlecast._tcp.", "_airplay._tcp.", "_ssh._tcp."};
        List<NsdManager.DiscoveryListener> activeListeners = Collections.synchronizedList(new ArrayList<>());
        java.util.Queue<NsdServiceInfo> resolveQueue = new java.util.concurrent.ConcurrentLinkedQueue<>();
        AtomicBoolean resolving = new AtomicBoolean(false);
        Runnable[] pumpRef = new Runnable[1];
        pumpRef[0] = () -> {
            if (!resolving.compareAndSet(false, true)) return;
            NsdServiceInfo next = resolveQueue.poll();
            if (next == null) {
                resolving.set(false);
                return;
            }
            try {
                nsd.resolveService(next, new NsdManager.ResolveListener() {
                    @Override public void onResolveFailed(NsdServiceInfo s, int err) {
                        resolving.set(false);
                        pumpRef[0].run();
                    }
                    @Override
                    public void onServiceResolved(NsdServiceInfo resolved) {
                        try {
                            InetAddress host = resolved.getHost();
                            if (host instanceof Inet4Address) {
                                String ip = host.getHostAddress();
                                String name = resolved.getServiceName();
                                if (ip != null && name != null && !name.isEmpty()) {
                                    out.put(ip, name);
                                }
                            }
                        } catch (Exception ignored) {
                        } finally {
                            resolving.set(false);
                            pumpRef[0].run();
                        }
                    }
                });
            } catch (Exception ignored) {
                resolving.set(false);
                pumpRef[0].run();
            }
        };
        for (String type : types) {
            NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
                @Override public void onStartDiscoveryFailed(String t, int e) {}
                @Override public void onStopDiscoveryFailed(String t, int e) {}
                @Override public void onDiscoveryStarted(String t) {}
                @Override public void onDiscoveryStopped(String t) {}
                @Override public void onServiceLost(NsdServiceInfo info) {}
                @Override
                public void onServiceFound(NsdServiceInfo serviceInfo) {
                    resolveQueue.offer(serviceInfo);
                    pumpRef[0].run();
                }
            };
            try {
                nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener);
                activeListeners.add(listener);
            } catch (Exception ignored) {
            }
        }
        try {
            Thread.sleep(listenMs);
        } catch (InterruptedException ignored) {
        }
        for (NsdManager.DiscoveryListener l : activeListeners) {
            try {
                nsd.stopServiceDiscovery(l);
            } catch (Exception ignored) {
            }
        }
    }

    private String extractLocalName(byte[] data, int len) {
        try {
            String ascii = new String(data, 0, len, StandardCharsets.ISO_8859_1);
            Matcher m = Pattern.compile("([a-zA-Z0-9\\-_]{2,40})\\x05local").matcher(ascii);
            while (m.find()) {
                String candidate = m.group(1);
                if (!candidate.startsWith("_")) return candidate + ".local";
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    private String queryNetbiosName(String ip, int timeoutMs) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(timeoutMs);
            byte[] pkt = new byte[]{
                (byte) 0x80, (byte) 0x94, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x20, 'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
                'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
                0x00, 0x00, 0x21, 0x00, 0x01
            };
            socket.send(new DatagramPacket(pkt, pkt.length, InetAddress.getByName(ip), 137));
            byte[] buf = new byte[1024];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);
            int length = resp.getLength();
            if (length >= 57) {
                int numNames = buf[56] & 0xFF;
                if (numNames > 0 && length >= 57 + 18) {
                    String name = new String(buf, 57, 15, StandardCharsets.US_ASCII).trim();
                    if (!name.isEmpty()) return name;
                }
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    private Map<String, String> readArpCache() {
        Map<String, String> map = new LinkedHashMap<>();
        File arpFile = new File("/proc/net/arp");
        if (arpFile.canRead()) {
            try (BufferedReader br = new BufferedReader(new FileReader(arpFile))) {
                br.readLine();
                String line;
                while ((line = br.readLine()) != null) {
                    String[] parts = line.trim().split("\\s+");
                    if (parts.length >= 4 && !parts[3].equals("00:00:00:00:00:00")) {
                        map.put(parts[0], parts[3].toUpperCase(Locale.US));
                    }
                }
            } catch (Exception ignored) {
            }
        }
        if (map.isEmpty()) {
            Process proc = null;
            try {
                proc = new ProcessBuilder("/system/bin/ip", "neigh", "show").redirectErrorStream(true).start();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                    String line;
                    Pattern macRe = Pattern.compile("([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})");
                    while ((line = br.readLine()) != null) {
                        String[] parts = line.trim().split("\\s+");
                        if (parts.length >= 4 && parts[0].contains(".")) {
                            Matcher m = macRe.matcher(line);
                            if (m.find()) {
                                String mac = m.group(1).toUpperCase(Locale.US);
                                if (!"00:00:00:00:00:00".equals(mac)) map.put(parts[0], mac);
                            }
                        }
                    }
                }
                proc.waitFor(2, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            } finally {
                if (proc != null) proc.destroy();
            }
        }
        return map;
    }

    private Set<String> getLocalIpv4Addresses() {
        Set<String> set = new LinkedHashSet<>();
        try {
            Enumeration<NetworkInterface> nis = NetworkInterface.getNetworkInterfaces();
            while (nis != null && nis.hasMoreElements()) {
                NetworkInterface ni = nis.nextElement();
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        set.add(a.getHostAddress());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return set;
    }

    private String classifyDevice(
        List<Integer> ports,
        Map<Integer, String> banners,
        String ssdp,
        String hostname,
        boolean isGateway,
        boolean isLocalSelf
    ) {
        if (isLocalSelf) return "Mobile";
        if (isGateway) return "Router";
        String text = (
            (hostname != null ? hostname : "") + " " +
            (ssdp != null ? ssdp : "") + " " +
            (banners != null ? banners.values().toString() : "")
        ).toLowerCase(Locale.US);

        if (ports.contains(631) || ports.contains(9100) || ports.contains(515)
            || text.contains("printer") || text.contains("laserjet") || text.contains("officejet")
            || text.contains("deskjet") || text.contains("epson") || text.contains("canon")
            || text.contains("brother") || text.contains("xerox") || text.contains("ricoh")
            || text.contains("kyocera") || text.contains("lexmark") || text.contains("wsd printer")) {
            return "Printer";
        }
        if (ports.contains(62078) || ports.contains(5555)
            || text.contains("iphone") || text.contains("ipad") || text.contains("android")
            || text.contains("pixel") || text.contains("galaxy") || text.contains("redmi")
            || text.contains("xiaomi") || text.contains("oneplus") || text.contains("oppo")
            || text.contains("vivo") || text.contains("realme") || text.contains("tablet")
            || text.contains("phone")) {
            return "Mobile";
        }
        if (ports.contains(554) || ports.contains(1883) || ports.contains(8008) || ports.contains(8009)
            || ports.contains(11311) || text.contains("camera") || text.contains("chromecast")
            || text.contains("roku") || text.contains("esp32") || text.contains("ros")
            || text.contains("raspberry") || text.contains("jetson") || text.contains("tuya")
            || text.contains("samsung") || text.contains("webos") || text.contains("firetv")) {
            return "IoT";
        }
        if (text.contains("router") || text.contains("gateway") || text.contains("unifi")
            || text.contains("mikrotik") || text.contains("omada") || text.contains("openwrt")
            || text.contains("tp-link") || text.contains("netgear") || text.contains("deco")
            || text.contains("eero") || text.contains("fritz")) {
            return "Router";
        }
        if (ports.contains(3389) || ports.contains(135) || ports.contains(5357) || ports.contains(7680)
            || ports.contains(2869) || ports.contains(5900) || ports.contains(7000)
            || (ports.contains(445) && !text.contains("synology") && !text.contains("nas"))
            || text.contains("macbook") || text.contains("imac") || text.contains("laptop")
            || text.contains("desktop") || text.contains("thinkpad") || text.contains("windows")
            || text.contains("wsd windows pc")) {
            return "Computer";
        }
        if (ports.contains(5432) || ports.contains(6379) || ports.contains(5000) || ports.contains(5001)
            || ports.contains(8000) || ports.contains(32400) || text.contains("nginx")
            || text.contains("ubuntu") || text.contains("nas") || text.contains("synology")) {
            return "Server";
        }
        if (ports.contains(22) || ports.contains(80) || ports.contains(443)) {
            return "Network";
        }
        return "Unknown";
    }

    private String guessOs(int ttl, List<Integer> ports, Map<Integer, String> banners, String ssdp, boolean isLocalSelf) {
        if (isLocalSelf) return "Android " + Build.VERSION.RELEASE;
        String b = ((banners != null ? banners.values().toString() : "") + " " + (ssdp != null ? ssdp : "")).toLowerCase(Locale.US);
        if (b.contains("ubuntu")) return "Ubuntu Linux";
        if (b.contains("debian")) return "Debian Linux";
        if (b.contains("windows") || b.contains("wsd windows") || ports.contains(3389) || ports.contains(135) || ports.contains(5357) || ports.contains(7680)) return "Windows";
        if (ports.contains(62078)) return "Apple iOS / iPadOS";
        if (ports.contains(5555) || b.contains("android")) return "Android";
        if (b.contains("jetdirect") || b.contains("wsd printer") || ports.contains(9100) || ports.contains(515)) return "Printer Firmware";
        if (ttl >= 120 && ttl <= 128) return "Windows (TTL " + ttl + ")";
        if (ttl >= 60 && ttl <= 64) return "Linux / Android / Apple (TTL " + ttl + ")";
        if (ttl >= 240) return "Network Appliance / Cisco (TTL " + ttl + ")";
        return "Unknown";
    }

    private String guessServiceName(int port) {
        switch (port) {
            case 22: return "ssh";
            case 23: return "telnet";
            case 53: return "domain";
            case 80: return "http";
            case 135: return "msrpc";
            case 139: return "netbios-ssn";
            case 161: return "snmp";
            case 443: return "https";
            case 445: return "microsoft-ds";
            case 515: return "printer";
            case 554: return "rtsp";
            case 631: return "ipp";
            case 1883: return "mqtt";
            case 2869: return "icslap";
            case 3389: return "ms-wbt-server";
            case 5000: return "http";
            case 5001: return "https-alt";
            case 5357: return "wsdapi";
            case 5432: return "postgresql";
            case 5555: return "adb";
            case 5900: return "vnc";
            case 6379: return "redis";
            case 7000: return "airplay";
            case 7680: return "wudo";
            case 8000: return "http-alt";
            case 8008: return "chromecast";
            case 8009: return "cast-tls";
            case 8080: return "http-proxy";
            case 8443: return "https-alt";
            case 9100: return "jetdirect";
            case 11311: return "ros-master";
            case 32400: return "plex";
            case 62078: return "iphone-sync";
            default: return "tcp";
        }
    }

    private static String extractCn(String dn) {
        if (dn == null) return "Unknown";
        Matcher m = Pattern.compile("CN=([^,]+)").matcher(dn);
        return m.find() ? m.group(1).trim() : dn;
    }

    private static String formatMac(byte[] hw) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hw.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format(Locale.US, "%02X", hw[i]));
        }
        return sb.toString();
    }

    private static String prefixToNetmask(int prefix) {
        int mask = prefix <= 0 ? 0 : 0xFFFFFFFF << (32 - Math.min(32, prefix));
        return String.format(
            Locale.US,
            "%d.%d.%d.%d",
            (mask >>> 24) & 0xFF,
            (mask >>> 16) & 0xFF,
            (mask >>> 8) & 0xFF,
            mask & 0xFF
        );
    }

    private static String networkCidr(String ip, int prefix) {
        try {
            String[] p = ip.split("\\.");
            if (p.length != 4) return null;
            int addr = (Integer.parseInt(p[0]) << 24)
                | (Integer.parseInt(p[1]) << 16)
                | (Integer.parseInt(p[2]) << 8)
                | Integer.parseInt(p[3]);
            // Cap auto-discovery sweeps at /22 (1022 hosts) so mobile scans stay fast
            int safePrefix = Math.max(22, Math.min(30, prefix));
            int mask = 0xFFFFFFFF << (32 - safePrefix);
            int net = addr & mask;
            return String.format(
                Locale.US,
                "%d.%d.%d.%d/%d",
                (net >>> 24) & 0xFF,
                (net >>> 16) & 0xFF,
                (net >>> 8) & 0xFF,
                net & 0xFF,
                safePrefix
            );
        } catch (Exception e) {
            return null;
        }
    }

    private static int compareIpStrings(String a, String b) {
        String[] pa = a.split("\\.");
        String[] pb = b.split("\\.");
        if (pa.length == 4 && pb.length == 4) {
            try {
                for (int i = 0; i < 4; i++) {
                    int diff = Integer.parseInt(pa[i]) - Integer.parseInt(pb[i]);
                    if (diff != 0) return diff;
                }
                return 0;
            } catch (Exception ignored) {
            }
        }
        return a.compareTo(b);
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }
}
