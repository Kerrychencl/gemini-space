import { lookup } from "node:dns/promises";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import net, { type AddressInfo, type Socket } from "node:net";

export const DEFAULT_BLOCKED_BROWSER_HOSTS = [
  "metadata.google.internal",
  "metadata.goog",
] as const;

export interface BrowserEgressPolicy {
  allowedLoopbackPorts?: readonly number[];
  blockedHosts?: readonly string[];
  /** Server ports owned by gemini-space itself — always blocked to prevent self-SSRF. */
  selfServerPorts?: readonly number[];
}

export interface DnsLookupEntry {
  address: string;
  family: number;
}

export type DnsResolver = (hostname: string) => Promise<readonly DnsLookupEntry[]>;

export type BrowserUrlDecision =
  | {
      allowed: true;
      url: URL;
      hostname: string;
      port: number;
      resolvedIp: string;
      family: 4 | 6;
      isLoopback: boolean;
    }
  | {
      allowed: false;
      reason: string;
    };

type IpClassification =
  | { kind: "public" }
  | { kind: "loopback" }
  | { kind: "blocked"; label: string };

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function classifyIpv4(ip: string): IpClassification {
  const octets = parseIpv4Octets(ip);
  if (!octets) return { kind: "blocked", label: "invalid-ipv4" };
  const [a, b, c] = octets;
  if (a === 127) return { kind: "loopback" };
  if (a === 0) return { kind: "blocked", label: "0.0.0.0/8" };
  if (a === 10) return { kind: "blocked", label: "10.0.0.0/8" };
  if (a === 100 && b >= 64 && b <= 127) return { kind: "blocked", label: "100.64.0.0/10" };
  if (a === 169 && b === 254) return { kind: "blocked", label: "169.254.0.0/16" };
  if (a === 172 && b >= 16 && b <= 31) return { kind: "blocked", label: "172.16.0.0/12" };
  if (a === 192 && b === 0 && c === 0) return { kind: "blocked", label: "192.0.0.0/24" };
  if (a === 192 && b === 0 && c === 2) return { kind: "blocked", label: "192.0.2.0/24" };
  if (a === 192 && b === 168) return { kind: "blocked", label: "192.168.0.0/16" };
  if (a === 198 && (b === 18 || b === 19)) return { kind: "blocked", label: "198.18.0.0/15" };
  if (a === 198 && b === 51 && c === 100) return { kind: "blocked", label: "198.51.100.0/24" };
  if (a === 203 && b === 0 && c === 113) return { kind: "blocked", label: "203.0.113.0/24" };
  if (a >= 224 && a <= 239) return { kind: "blocked", label: "224.0.0.0/4" };
  if (a >= 240) return { kind: "blocked", label: "240.0.0.0/4" };
  return { kind: "public" };
}

function expandIpv6ToWords(rawIp: string): number[] | null {
  const withoutZone = rawIp.split("%")[0]!.toLowerCase();
  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  let normalized = withoutZone;
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(normalized.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const parseGroup = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const words = parseGroup(halves[0]!);
    return words && words.length === 8 ? words : null;
  }

  const left = parseGroup(halves[0]!);
  const right = parseGroup(halves[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

export function classifyIpAddress(rawIp: string): IpClassification {
  const cleaned = rawIp.trim().replace(/^\[/, "").replace(/\]$/, "").split("%")[0]!;
  const family = net.isIP(cleaned);
  if (family === 4) {
    return classifyIpv4(cleaned);
  }
  if (family !== 6) {
    return { kind: "blocked", label: "unrecognized-ip" };
  }

  const words = expandIpv6ToWords(cleaned);
  if (!words) return { kind: "blocked", label: "invalid-ipv6" };

  // :: (unspecified)
  if (words.every((w) => w === 0)) {
    return { kind: "blocked", label: "::" };
  }
  // ::1 (loopback)
  if (words.slice(0, 7).every((w) => w === 0) && words[7] === 1) {
    return { kind: "loopback" };
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) {
    const a = (words[6]! >> 8) & 0xff;
    const b = words[6]! & 0xff;
    const c = (words[7]! >> 8) & 0xff;
    const d = words[7]! & 0xff;
    return classifyIpv4(`${a}.${b}.${c}.${d}`);
  }
  // ::/96 (deprecated IPv4-compatible IPv6, excluding :: and ::1 handled above)
  if (words.slice(0, 6).every((w) => w === 0)) {
    return { kind: "blocked", label: "::/96" };
  }
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    words[0] === 0x0064 &&
    words[1] === 0xff9b &&
    words[2] === 0 &&
    words[3] === 0 &&
    words[4] === 0 &&
    words[5] === 0
  ) {
    return { kind: "blocked", label: "64:ff9b::/96" };
  }
  // 64:ff9b:1::/48 (NAT64 local-use prefix)
  if (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0x0001) {
    return { kind: "blocked", label: "64:ff9b:1::/48" };
  }
  // 2001:0000::/32 (Teredo tunneling)
  if (words[0] === 0x2001 && words[1] === 0x0000) {
    return { kind: "blocked", label: "2001::/32" };
  }
  // 2002::/16 (6to4 tunneling)
  if (words[0] === 0x2002) {
    return { kind: "blocked", label: "2002::/16" };
  }
  // fc00::/7 (unique local)
  if ((words[0]! & 0xfe00) === 0xfc00) {
    return { kind: "blocked", label: "fc00::/7" };
  }
  // fe80::/10 (link-local)
  if ((words[0]! & 0xffc0) === 0xfe80) {
    return { kind: "blocked", label: "fe80::/10" };
  }
  // ff00::/8 (multicast)
  if ((words[0]! & 0xff00) === 0xff00) {
    return { kind: "blocked", label: "ff00::/8" };
  }

  return { kind: "public" };
}

async function defaultDnsResolver(hostname: string): Promise<readonly DnsLookupEntry[]> {
  const results = await lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
}

function normalizeHost(hostname: string): string {
  return hostname.trim().replace(/^\[/, "").replace(/\]$/, "").replace(/\.$/, "").toLowerCase();
}

function isBlockedHostname(host: string, blockedHosts: readonly string[]): string | null {
  for (const raw of blockedHosts) {
    const blocked = normalizeHost(raw);
    if (!blocked) continue;
    if (host === blocked || host.endsWith(`.${blocked}`)) {
      return blocked;
    }
  }
  return null;
}

/**
 * Unified fail-closed URL authorization for headless browser navigation and egress proxy.
 * Resolves DNS and validates every returned IP against private/reserved/metadata ranges,
 * controllable loopback allowlist, and mandatory self-SSRF port exclusion.
 */
export async function evaluateBrowserUrl(
  rawUrl: string,
  policy: BrowserEgressPolicy = {},
  resolver: DnsResolver = defaultDnsResolver,
): Promise<BrowserUrlDecision> {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { allowed: false, reason: "URL must be a non-empty string." };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: `Invalid URL: "${rawUrl}"` };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Blocked URL scheme "${parsed.protocol}". Only http: and https: are allowed.`,
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      allowed: false,
      reason: "Blocked URL containing embedded credentials (user:pass@host).",
    };
  }

  const hostname = normalizeHost(parsed.hostname);
  if (!hostname) {
    return { allowed: false, reason: "URL hostname is empty." };
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    return { allowed: false, reason: `Invalid URL port: "${parsed.port}"` };
  }

  const blockedHosts = policy.blockedHosts ?? DEFAULT_BLOCKED_BROWSER_HOSTS;
  const matchedBlockedHost = isBlockedHostname(hostname, blockedHosts);
  if (matchedBlockedHost) {
    return {
      allowed: false,
      reason: `Blocked host "${hostname}" (matched blockedHosts rule "${matchedBlockedHost}").`,
    };
  }

  const selfPorts = new Set<number>(policy.selfServerPorts ?? []);
  const allowedLoopback = new Set<number>(
    (policy.allowedLoopbackPorts ?? []).filter((p) => !selfPorts.has(p)),
  );

  let entries: readonly DnsLookupEntry[];
  const ipFamily = net.isIP(hostname);
  if (ipFamily === 4 || ipFamily === 6) {
    entries = [{ address: hostname, family: ipFamily }];
  } else {
    try {
      entries = await resolver(hostname);
    } catch (err) {
      return {
        allowed: false,
        reason: `DNS lookup failed for "${hostname}" (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (!Array.isArray(entries) || entries.length === 0) {
      return {
        allowed: false,
        reason: `DNS lookup returned no addresses for "${hostname}" (fail-closed).`,
      };
    }
  }

  let anyLoopback = false;
  let primaryIp = "";
  let primaryFamily: 4 | 6 = 4;

  for (const entry of entries) {
    const addr = entry.address.trim().replace(/^\[/, "").replace(/\]$/, "");
    const cls = classifyIpAddress(addr);
    if (cls.kind === "blocked") {
      return {
        allowed: false,
        reason: `Blocked destination IP ${addr} for "${hostname}" (range ${cls.label}).`,
      };
    }
    if (cls.kind === "loopback") {
      anyLoopback = true;
      if (selfPorts.has(port)) {
        return {
          allowed: false,
          reason: `Blocked self-SSRF access to gemini-space server port ${port} (${addr}).`,
        };
      }
      if (!allowedLoopback.has(port)) {
        return {
          allowed: false,
          reason: `Blocked loopback destination ${addr}:${port} (port ${port} is not in browser.allowedLoopbackPorts).`,
        };
      }
    }
    if (!primaryIp) {
      primaryIp = addr;
      primaryFamily = net.isIP(addr) === 6 ? 6 : 4;
    }
  }

  return {
    allowed: true,
    url: parsed,
    hostname,
    port,
    resolvedIp: primaryIp,
    family: primaryFamily,
    isLoopback: anyLoopback,
  };
}

function parseConnectAuthority(rawAuthority: string): { host: string; port: number } | null {
  const trimmed = rawAuthority.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) return null;
    const host = trimmed.slice(0, closeIdx + 1);
    const rest = trimmed.slice(closeIdx + 1);
    const port = rest.startsWith(":") ? Number(rest.slice(1)) : 443;
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return null;
    return { host, port };
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx === -1) {
    return { host: trimmed, port: 443 };
  }
  const host = trimmed.slice(0, colonIdx);
  const port = Number(trimmed.slice(colonIdx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65_535) return null;
  return { host, port };
}

export interface BrowserEgressProxyOptions {
  policy?: BrowserEgressPolicy;
  getPolicy?: () => BrowserEgressPolicy;
  resolver?: DnsResolver;
  timeoutMs?: number;
  maxConnections?: number;
}

/**
 * Local connection-time HTTP/HTTPS CONNECT egress proxy bound to 127.0.0.1:0.
 * Evaluates every outbound HTTP request, HTTPS CONNECT tunnel, and WebSocket upgrade
 * at connect time and pins the TCP connection to the verified IP address to prevent
 * SSRF, 302 redirects to internal IPs, and DNS rebinding.
 */
export class BrowserEgressProxy {
  private server: Server | undefined;
  private listenUrl: string | undefined;
  private readonly activeSockets = new Set<Socket>();
  private readonly timeoutMs: number;
  private readonly maxConnections: number;
  private readonly resolver: DnsResolver;
  private readonly getPolicy: () => BrowserEgressPolicy;
  private closed = false;

  constructor(options: BrowserEgressProxyOptions = {}) {
    this.getPolicy = options.getPolicy ?? (() => options.policy ?? {});
    this.resolver = options.resolver ?? defaultDnsResolver;
    this.timeoutMs = Math.max(1_000, options.timeoutMs ?? 20_000);
    this.maxConnections = Math.max(4, options.maxConnections ?? 64);
  }

  get url(): string | undefined {
    return this.listenUrl;
  }

  private trackSocket(sock: Socket): void {
    this.activeSockets.add(sock);
    sock.on("close", () => {
      this.activeSockets.delete(sock);
    });
  }

  async start(): Promise<string> {
    if (this.listenUrl && this.server && !this.closed) {
      return this.listenUrl;
    }
    this.closed = false;

    const server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    server.on("connection", (sock) => {
      if (this.activeSockets.size >= this.maxConnections) {
        sock.destroy();
        return;
      }
      this.trackSocket(sock);
      sock.setTimeout(this.timeoutMs);
      sock.on("timeout", () => sock.destroy());
    });

    server.on("connect", (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket as Socket, head);
    });

    server.on("upgrade", (req, clientSocket, head) => {
      void this.handleUpgrade(req, clientSocket as Socket, head);
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });

    const addr = server.address() as AddressInfo;
    this.server = server;
    this.listenUrl = `http://127.0.0.1:${addr.port}`;
    return this.listenUrl;
  }

  private resolveRequestTargetUrl(req: IncomingMessage): string {
    const raw = req.url ?? "";
    if (/^https?:\/\//i.test(raw)) {
      return raw;
    }
    const host = req.headers.host ?? "";
    if (host) {
      return `http://${host}${raw.startsWith("/") ? raw : `/${raw}`}`;
    }
    return raw;
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const targetUrl = this.resolveRequestTargetUrl(req);
    const decision = await evaluateBrowserUrl(targetUrl, this.getPolicy(), this.resolver);
    if (!decision.allowed) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
      res.end(`Browser egress blocked: ${decision.reason}`);
      return;
    }

    const headers: http.OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower === "proxy-connection" || lower === "proxy-authorization" || lower === "keep-alive") {
        continue;
      }
      headers[k] = v;
    }
    headers.host = decision.url.host;

    const upstream = http.request(
      {
        host: decision.resolvedIp,
        family: decision.family,
        port: decision.port,
        method: req.method ?? "GET",
        path: `${decision.url.pathname}${decision.url.search}`,
        headers,
        timeout: this.timeoutMs,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode ?? 502, upRes.headers);
        upRes.pipe(res);
      },
    );

    upstream.on("timeout", () => {
      upstream.destroy(new Error("Upstream HTTP request timed out"));
    });
    upstream.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
        res.end(`Browser egress upstream error: ${err.message}`);
      } else {
        res.destroy();
      }
    });

    req.pipe(upstream);
  }

  private async handleConnect(req: IncomingMessage, clientSocket: Socket, head: Buffer): Promise<void> {
    this.trackSocket(clientSocket);
    const authority = parseConnectAuthority(req.url ?? "");
    if (!authority) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const decision = await evaluateBrowserUrl(
      `https://${authority.host}:${authority.port}/`,
      this.getPolicy(),
      this.resolver,
    );
    if (!decision.allowed) {
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBrowser egress blocked: ${decision.reason}`,
      );
      clientSocket.destroy();
      return;
    }

    const upstream = net.connect({
      host: decision.resolvedIp,
      family: decision.family,
      port: decision.port,
    });
    this.trackSocket(upstream);
    upstream.setTimeout(this.timeoutMs);

    upstream.once("connect", () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) {
        upstream.write(head);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    const teardown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstream.destroyed) upstream.destroy();
    };
    upstream.on("timeout", teardown);
    upstream.on("error", () => {
      if (!clientSocket.destroyed && !clientSocket.writableEnded) {
        try {
          clientSocket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        } catch {
          // ignore
        }
      }
      teardown();
    });
    clientSocket.on("error", teardown);
    clientSocket.on("close", () => {
      if (!upstream.destroyed) upstream.destroy();
    });
  }

  private async handleUpgrade(req: IncomingMessage, clientSocket: Socket, head: Buffer): Promise<void> {
    this.trackSocket(clientSocket);
    const targetUrl = this.resolveRequestTargetUrl(req);
    const decision = await evaluateBrowserUrl(targetUrl, this.getPolicy(), this.resolver);
    if (!decision.allowed) {
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBrowser egress blocked: ${decision.reason}`,
      );
      clientSocket.destroy();
      return;
    }

    const upstream = net.connect({
      host: decision.resolvedIp,
      family: decision.family,
      port: decision.port,
    });
    this.trackSocket(upstream);
    upstream.setTimeout(this.timeoutMs);

    upstream.once("connect", () => {
      const pathAndQuery = `${decision.url.pathname}${decision.url.search}`;
      const headerLines: string[] = [
        `${req.method ?? "GET"} ${pathAndQuery} HTTP/${req.httpVersion}`,
        `Host: ${decision.url.host}`,
      ];
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (lower === "host" || lower === "proxy-connection" || lower === "proxy-authorization") continue;
        if (Array.isArray(v)) {
          for (const item of v) headerLines.push(`${k}: ${item}`);
        } else if (v !== undefined) {
          headerLines.push(`${k}: ${v}`);
        }
      }
      upstream.write(`${headerLines.join("\r\n")}\r\n\r\n`);
      if (head.length > 0) {
        upstream.write(head);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    const teardown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstream.destroyed) upstream.destroy();
    };
    upstream.on("timeout", teardown);
    upstream.on("error", teardown);
    upstream.on("close", teardown);
    clientSocket.on("error", teardown);
    clientSocket.on("close", teardown);
  }

  async close(): Promise<void> {
    this.closed = true;
    for (const sock of [...this.activeSockets]) {
      try {
        sock.destroy();
      } catch {
        // ignore
      }
    }
    this.activeSockets.clear();
    const srv = this.server;
    this.server = undefined;
    this.listenUrl = undefined;
    if (!srv) return;
    await new Promise<void>((resolveClose) => {
      srv.close(() => resolveClose());
    });
  }
}
