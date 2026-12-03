import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import "./App.css";

type Profile = {
  id: string;
  name: string;
  group: string;
  engine: string;
  server: string;
  port: number;
  isDefault: boolean;
  settings: Record<string, unknown>;
  sensitive: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
};

type Dependency = { name: string; available: boolean };
type SingBoxValidation = { errors: string[]; inboundCount: number; outboundCount: number };
type SingBoxRuntimeStatus = { running: boolean; pid: number | null; logs: string[] };
type RuntimeLogEntry = { id: string; timestamp: string; message: string };
type LogLevel = "INFO" | "SUCCESS" | "WARNING" | "ERROR" | "DEBUG";
type ToolProtocol = "dns" | "udp-dns" | "tcp" | "icmp" | "http-connect" | "tls" | "response-check";
type PayloadMethod = "CONNECT" | "GET" | "HEAD" | "OPTIONS";
type DiagnosticLog = {
  id: string;
  timestamp: string;
  level: LogLevel;
  message: string;
  protocol?: ToolProtocol;
  statusCode?: string | null;
  requestTarget?: string;
  response?: HttpResponseCheck;
};
type HttpResponseCheck = {
  requestMethod: string;
  statusLine: string;
  statusCode: number;
  headers: { name: string; value: string }[];
  resolvedAddresses: string[];
  connectedAddress: string;
  sni: string | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
  cdnProvider: string | null;
  elapsedMs: number;
};
type ToolResult = { protocol: ToolProtocol; success: boolean; text: string; statusCode: string | null; timestamp: string; requestTarget?: string; response?: HttpResponseCheck };
type TrafficCounters = { receivedBytes: number; sentBytes: number };
type TrafficSample = { downloadBps: number; uploadBps: number; sampledAt: number };
type StartupPage = "Dashboard" | "HTTP Injector" | "SSH Settings" | "Device ID" | "Profiles" | "sing-box";
type SshAuthMethod = "password" | "private-key";
type AppSettings = {
  requestTimeoutMs: number;
  tcpRepeatSeconds: number;
  maxDiagnosticLogs: number;
  defaultPage: StartupPage;
  defaultToolProtocol: ToolProtocol;
};
type RtShareDialog =
  | { mode: "export"; profile: Profile; secrets: Record<string, unknown> }
  | { mode: "import"; file: File };
type RtProfilePayload = {
  format: "ruxnet-profile";
  version: 1;
  profile: Pick<Profile, "name" | "group" | "engine" | "server" | "port" | "settings">;
  secrets: Record<string, unknown>;
  expiresOn: string | null;
  targetDeviceId: string | null;
};
type InjectorConfig = {
  connectionType: "direct" | "http-proxy";
  server: string;
  port: number;
  proxyHost: string;
  proxyPort: number;
  proxyUsername: string;
  timeoutMs: number;
  customHeaders: string;
};

const initialInjectorConfig: InjectorConfig = {
  connectionType: "http-proxy",
  server: "",
  port: 443,
  proxyHost: "",
  proxyPort: 8080,
  proxyUsername: "",
  timeoutMs: 8000,
  customHeaders: "User-Agent: RustTunnel/0.1",
};

function injectorConfigFor(profile: Profile): InjectorConfig {
  const saved = profile.settings.injector;
  if (!saved || typeof saved !== "object" || Array.isArray(saved)) {
    return { ...initialInjectorConfig, server: profile.server, port: profile.port };
  }
  const config = saved as Record<string, unknown>;
  const validPort = (value: unknown, fallback: number) =>
    typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65535 ? value : fallback;
  return {
    connectionType: config.connectionType === "direct" ? "direct" : "http-proxy",
    server: typeof config.server === "string" ? config.server : profile.server,
    port: validPort(config.port, profile.port || 443),
    proxyHost: typeof config.proxyHost === "string" ? config.proxyHost : "",
    proxyPort: validPort(config.proxyPort, 8080),
    proxyUsername: typeof config.proxyUsername === "string" ? config.proxyUsername : "",
    timeoutMs: typeof config.timeoutMs === "number" && Number.isInteger(config.timeoutMs)
      ? Math.min(60_000, Math.max(100, config.timeoutMs))
      : initialInjectorConfig.timeoutMs,
    customHeaders: typeof config.customHeaders === "string" ? config.customHeaders : "",
  };
}

const pages = [
  "Dashboard", "HTTP Injector", "sing-box", "Profiles", "SSH Settings", "Payload Generator", "Device ID",
  "SSL/TLS", "Logs", "SSH Tunnel", "Proxy Manager", "V2Ray / Xray", "WireGuard", "VPN / TUN", "Settings", "About",
];
const mobilePrimaryPages = ["Dashboard", "HTTP Injector", "sing-box", "Profiles"];
const mobileMorePages = pages.filter((item) => !mobilePrimaryPages.includes(item));

const navIcons: Record<string, string> = {
  Dashboard: "⌂", "SSH Settings": "⌘", "HTTP Injector": "⇄", "Device ID": "▣", "Payload Generator": "⚡", "sing-box": "◎", "SSH Tunnel": "⌘", "SSL/TLS": "◇",
  "Proxy Manager": "◉", "V2Ray / Xray": "◎", WireGuard: "⌁", "VPN / TUN": "≋",
  Profiles: "▣", Logs: "☷", Settings: "⚙", About: "ⓘ",
};

function emptyProfile(): Profile {
  const now = new Date().toISOString();
  return {
    id: "", name: "", group: "General", engine: "proxy", server: "", port: 443,
    isDefault: false, settings: {}, sensitive: {}, createdAt: now, updatedAt: now,
  };
}

const initialSingBoxConfig = {
  log: { level: "info" },
  inbounds: [],
  outbounds: [{ type: "direct", tag: "direct" }],
  route: { final: "direct" },
};
const stoppedSingBoxStatus: SingBoxRuntimeStatus = { running: false, pid: null, logs: [] };

const defaultAppSettings: AppSettings = {
  requestTimeoutMs: 8_000,
  tcpRepeatSeconds: 10,
  maxDiagnosticLogs: 1_000,
  defaultPage: "Dashboard",
  defaultToolProtocol: "dns",
};
const safeResponseMethods = ["GET", "HEAD", "OPTIONS"] as const;

function httpStatusClass(statusCode?: string | null): string {
  const code = Number(statusCode);
  if (!Number.isInteger(code)) return "";
  if (code >= 200 && code < 300) return "http-status-2xx";
  if (code >= 300 && code < 400) return "http-status-3xx";
  if (code >= 400 && code < 500) return "http-status-4xx";
  if (code >= 500 && code < 600) return "http-status-5xx";
  return "";
}

function httpStatusLevel(statusCode?: string | null): LogLevel | null {
  const code = Number(statusCode);
  if (!Number.isInteger(code)) return null;
  if (code >= 200 && code < 300) return "SUCCESS";
  if (code >= 300 && code < 400) return "WARNING";
  if (code >= 400 && code < 600) return "ERROR";
  return "WARNING";
}

function ResponseDetails({ response, requestTarget, defaultOpen = false }: { response: HttpResponseCheck; requestTarget?: string; defaultOpen?: boolean }) {
  return (
    <details className="response-log-details" open={defaultOpen}>
      <summary>Full HTTP response details</summary>
      <div className="response-check-details">
        <div className="response-check-summary">
          <div><span>Request</span><b>{response.requestMethod} {requestTarget ?? "Target not recorded"}</b></div>
          <div><span>HTTP status</span><b>{response.statusLine}</b></div>
          <div><span>Resolved IPs</span><b>{response.resolvedAddresses.join(", ") || "None"}</b></div>
          <div><span>Connected IP</span><b>{response.connectedAddress}</b></div>
          <div><span>Elapsed</span><b>{response.elapsedMs} ms</b></div>
          <div><span>CDN / edge</span><b>{response.cdnProvider ?? "No known header signature"}</b></div>
          <div><span>TLS SNI</span><b>{response.sni ?? "Not used (HTTP)"}</b></div>
          <div><span>TLS details</span><b>{response.tlsVersion
            ? `${response.tlsVersion} · ${response.tlsCipher ?? "cipher unknown"}`
            : "Not used (HTTP)"}</b></div>
        </div>
        <div className="response-header-table">
          <div className="response-header-title">Response headers <span>{response.headers.length}</span></div>
          {response.headers.map((header, index) => (
            <div className="response-header-row" key={`${index}-${header.name}`}>
              <b>{header.name}</b><span>{header.value}</span>
            </div>
          ))}
          {response.headers.length === 0 && <p className="muted">No response headers returned.</p>}
        </div>
      </div>
    </details>
  );
}

const settingsStorageKey = "ruxnet.settings.v1";
const installationIdStorageKey = "ruxnet.installationId.v1";
const rtShareFormat = "ruxnet-profile-share";
const rtShareVersion = 1;
const rtKdfIterations = 310_000;
const rtMaxPayloadBytes = 5_000_000;
const rtMaxFileBytes = 8_000_000;

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function localDateString(date = new Date()): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function isValidDateOnly(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00`);
  return !Number.isNaN(date.getTime()) && localDateString(date) === value;
}

function isInstallationId(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function safeRtFilename(value: string): string {
  const base = value.trim()
    .replace(/\.rt$/i, "")
    .replace(/[\\/:*?"<>|\u0000-\u001f]/g, "-")
    .replace(/[. ]+$/g, "");
  return `${base || "rusttunnel-profile"}.rt`;
}

function formatBytes(bytes: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = Math.max(0, bytes);
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${unitIndex === 0 ? Math.round(value) : value.toFixed(1)} ${units[unitIndex]}`;
}

function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

type ParsedConnectPayload = { targetHost: string; targetPort: number; customHeaders: string };

function parseConnectAuthority(authority: string, defaultPort?: number) {
  const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(authority);
  const regular = bracketed ? null : /^([^:[\]\s/?#@\\]+)(?::(\d{1,5}))?$/.exec(authority);
  const host = bracketed?.[1] ?? regular?.[1];
  const portText = bracketed?.[2] ?? regular?.[2];
  if (!host || (!bracketed && /[\\/?#@]/.test(host))) {
    throw new Error(`Invalid CONNECT authority: ${authority}`);
  }
  if (bracketed) {
    try {
      new URL(`http://[${host}]/`);
    } catch {
      throw new Error(`Invalid IPv6 CONNECT authority: ${authority}`);
    }
  }
  const port = portText ? Number(portText) : defaultPort;
  if (!Number.isInteger(port) || !port || port < 1 || port > 65535) {
    throw new Error("CONNECT target must include a port between 1 and 65535.");
  }
  return { host, port };
}

function parseConnectPayload(payload: string): ParsedConnectPayload {
  if (!payload.trim()) throw new Error("Paste an HTTP CONNECT request payload.");
  if (new TextEncoder().encode(payload).length > 8 * 1024) {
    throw new Error("Payload cannot exceed 8 KiB.");
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(payload)) {
    throw new Error("Payload contains unsupported control characters.");
  }

  const lines = payload.replace(/\r\n/g, "\n").split("\n");
  if (lines.some((line) => line.includes("\r"))) {
    throw new Error("Use CRLF or LF line endings in the payload.");
  }
  const requestLine = lines.shift()?.trim() ?? "";
  const request = /^CONNECT\s+(\S+)\s+HTTP\/1\.[01]$/i.exec(requestLine);
  if (!request) {
    throw new Error("Only a standard CONNECT host:port HTTP/1.0 or HTTP/1.1 request is supported.");
  }

  const target = parseConnectAuthority(request[1] ?? "");
  const headers: string[] = [];
  let hostHeader: string | null = null;
  let bodyStarted = false;
  for (const [index, line] of lines.entries()) {
    if (!line.trim()) {
      bodyStarted = true;
      continue;
    }
    if (bodyStarted) throw new Error("CONNECT payloads cannot include a request body.");
    if (/^\s/.test(line)) throw new Error(`Invalid folded header on payload line ${index + 2}.`);
    const separator = line.indexOf(":");
    if (separator <= 0) throw new Error(`Invalid HTTP header on payload line ${index + 2}.`);
    const name = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
      throw new Error(`Invalid HTTP header name on payload line ${index + 2}.`);
    }
    if (name.toLowerCase() === "host") {
      if (hostHeader !== null) throw new Error("The payload may contain only one Host header.");
      hostHeader = value;
    } else {
      headers.push(`${name}: ${value}`);
    }
  }

  if (hostHeader !== null) {
    const parsedHost = parseConnectAuthority(hostHeader, target.port);
    if (parsedHost.host.toLowerCase() !== target.host.toLowerCase() || parsedHost.port !== target.port) {
      throw new Error("The Host header must match the CONNECT target.");
    }
  }
  return { targetHost: target.host, targetPort: target.port, customHeaders: headers.join("\r\n") };
}

function connectionLogTone(message: string): "error" | "warning" | "success" | "output" {
  if (/\b(error|fatal|failed|failure|rejected|timeout)\b/i.test(message)) return "error";
  if (/\b(warn|warning)\b/i.test(message)) return "warning";
  if (/\b(succeeded|accepted|200 Connection Established)\b/i.test(message)) return "success";
  return "output";
}

function drawTrafficSeries(
  context: CanvasRenderingContext2D,
  points: { x: number; y: number }[],
  color: string,
  fill: string,
  height: number,
) {
  if (points.length < 2) return;
  const trace = (closeArea: boolean) => {
    context.beginPath();
    if (closeArea) context.moveTo(points[0].x, height);
    context.lineTo(points[0].x, points[0].y);
    for (let index = 0; index < points.length - 1; index += 1) {
      const previous = points[Math.max(0, index - 1)];
      const start = points[index];
      const end = points[index + 1];
      const next = points[Math.min(points.length - 1, index + 2)];
      const control1Y = start.y + (end.y - previous.y) / 6;
      const control2Y = end.y - (next.y - start.y) / 6;
      context.bezierCurveTo(
        start.x + (end.x - previous.x) / 6,
        Math.max(0, Math.min(height, control1Y)),
        end.x - (next.x - start.x) / 6,
        Math.max(0, Math.min(height, control2Y)),
        end.x,
        end.y,
      );
    }
    if (closeArea) {
      context.lineTo(points[points.length - 1].x, height);
      context.closePath();
    }
  };

  trace(true);
  context.fillStyle = fill;
  context.fill();
  trace(false);
  context.strokeStyle = color;
  context.lineWidth = 2;
  context.lineJoin = "round";
  context.lineCap = "round";
  context.stroke();
}

function TrafficGraph({ samples, scale }: { samples: TrafficSample[]; scale: number }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext("2d");
    if (!canvas || !context) return;

    let frameId = 0;
    let width = 0;
    let height = 0;
    let pixelRatio = 1;
    const resizeObserver = new ResizeObserver(() => {
      width = 0;
    });
    resizeObserver.observe(canvas);

    const draw = (now: number) => {
      const bounds = canvas.getBoundingClientRect();
      const nextPixelRatio = Math.max(1, window.devicePixelRatio || 1);
      if (bounds.width !== width || bounds.height !== height || nextPixelRatio !== pixelRatio) {
        width = bounds.width;
        height = bounds.height;
        pixelRatio = nextPixelRatio;
        canvas.width = Math.round(width * pixelRatio);
        canvas.height = Math.round(height * pixelRatio);
      }
      context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
      context.clearRect(0, 0, width, height);

      if (samples.length > 0 && width > 0 && height > 0) {
        const windowStart = now - 60_000;
        const latest = samples[samples.length - 1];
        const previous = samples[Math.max(0, samples.length - 2)];
        const sampleDuration = Math.max(1, latest.sampledAt - previous.sampledAt);
        const progress = Math.max(0, Math.min(1, (now - latest.sampledAt) / sampleDuration));
        const liveDownload = previous.downloadBps + (latest.downloadBps - previous.downloadBps) * progress;
        const liveUpload = previous.uploadBps + (latest.uploadBps - previous.uploadBps) * progress;
        const firstVisibleIndex = samples.findIndex((sample) => sample.sampledAt >= windowStart);
        const visible = firstVisibleIndex === -1 ? [] : samples.slice(firstVisibleIndex);
        const leftSample = firstVisibleIndex > 0 ? samples[firstVisibleIndex - 1] : undefined;
        const xInset = 2;
        const plotWidth = Math.max(0, width - xInset * 2);
        const pointsFor = (direction: "downloadBps" | "uploadBps", liveValue: number) => {
          const valueToY = (value: number) =>
            height - (Math.min(value, scale) / scale) * height * 0.88 - height * 0.06;
          const points = visible.map((sample, index) => {
            const value = index === visible.length - 1 ? liveValue : sample[direction];
            return {
              x: xInset + Math.max(0, Math.min(1, (sample.sampledAt - windowStart) / 60_000)) * plotWidth,
              y: valueToY(value),
            };
          });
          const firstVisible = visible[0];
          if (leftSample && firstVisible) {
            const interval = firstVisible.sampledAt - leftSample.sampledAt;
            const progressToStart = interval > 0 ? (windowStart - leftSample.sampledAt) / interval : 1;
            const valueAtStart = leftSample[direction] + (firstVisible[direction] - leftSample[direction]) * progressToStart;
            points.unshift({ x: xInset, y: valueToY(valueAtStart) });
          }
          const lastPoint = points[points.length - 1];
          if (lastPoint && lastPoint.x < width - xInset) {
            points.push({ x: width - xInset, y: lastPoint.y });
          }
          return points;
        };
        drawTrafficSeries(context, pointsFor("downloadBps", liveDownload), "#54d690", "rgba(75, 210, 138, 0.09)", height);
        drawTrafficSeries(context, pointsFor("uploadBps", liveUpload), "#50a8ff", "rgba(69, 157, 255, 0.08)", height);
      }
      frameId = window.requestAnimationFrame(draw);
    };

    frameId = window.requestAnimationFrame(draw);
    return () => {
      window.cancelAnimationFrame(frameId);
      resizeObserver.disconnect();
    };
  }, [samples, scale]);

  return <canvas ref={canvasRef} className="traffic-canvas" aria-hidden="true" />;
}

function bytesToBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 0x8000)));
  }
  return btoa(chunks.join(""));
}

function base64ToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length > 11_000_000) {
    throw new Error("The .rt file contains invalid encoded data.");
  }
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

async function deriveRtShareKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    "raw",
    bytesToArrayBuffer(new TextEncoder().encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: bytesToArrayBuffer(salt), iterations: rtKdfIterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function validateRtProfilePayload(value: unknown): RtProfilePayload {
  if (!isObjectRecord(value) || value.format !== "ruxnet-profile" || value.version !== 1) {
    throw new Error("This is not a supported RustTunnel .rt profile.");
  }
  const profile = value.profile;
  const settings = isObjectRecord(profile) ? profile.settings : undefined;
  const secrets = value.secrets;
  const expiresOn = value.expiresOn ?? null;
  const targetDeviceId = value.targetDeviceId ?? null;
  if (!isObjectRecord(profile) || !isObjectRecord(settings) || !isObjectRecord(secrets)) {
    throw new Error("This is not a supported RustTunnel .rt profile.");
  }
  if (typeof profile.name !== "string" || !profile.name.trim() || profile.name.length > 100
    || typeof profile.group !== "string" || profile.group.length > 100
    || typeof profile.engine !== "string" || !profile.engine.trim() || profile.engine.length > 40
    || typeof profile.server !== "string" || profile.server.length > 2048
    || typeof profile.port !== "number" || !Number.isInteger(profile.port) || profile.port < 1 || profile.port > 65535) {
    throw new Error("The .rt profile has invalid name, engine, server, or port fields.");
  }
  if (secrets.injectorProxyPassword !== undefined
    && typeof secrets.injectorProxyPassword !== "string") {
    throw new Error("The .rt profile contains an invalid Injector password value.");
  }
  if (expiresOn !== null && (typeof expiresOn !== "string" || !isValidDateOnly(expiresOn))) {
    throw new Error("The .rt profile contains an invalid expiration date.");
  }
  if (targetDeviceId !== null
    && (typeof targetDeviceId !== "string" || !isInstallationId(targetDeviceId))) {
    throw new Error("The .rt profile contains an invalid target installation ID.");
  }
  return {
    format: "ruxnet-profile",
    version: 1,
    profile: {
      name: profile.name,
      group: profile.group,
      engine: profile.engine,
      server: profile.server,
      port: profile.port,
      settings,
    },
    secrets,
    expiresOn,
    targetDeviceId,
  };
}

async function encryptRtProfile(
  profile: Profile,
  secrets: Record<string, unknown>,
  passphrase: string,
  options: { expiresOn: string | null; targetDeviceId: string | null },
): Promise<string> {
  const payload = validateRtProfilePayload({
    format: "ruxnet-profile",
    version: 1,
    profile: {
      name: profile.name,
      group: profile.group,
      engine: profile.engine,
      server: profile.server,
      port: profile.port,
      settings: profile.settings,
    },
    secrets,
    expiresOn: options.expiresOn,
    targetDeviceId: options.targetDeviceId,
  });
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  if (plaintext.length > rtMaxPayloadBytes) throw new Error("Profile is too large to share as an .rt file.");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveRtShareKey(passphrase, salt);
  const aad = new TextEncoder().encode(`${rtShareFormat}:${rtShareVersion}`);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bytesToArrayBuffer(iv), additionalData: bytesToArrayBuffer(aad) },
    key,
    bytesToArrayBuffer(plaintext),
  );
  return `${JSON.stringify({
    format: rtShareFormat,
    version: rtShareVersion,
    cipher: "AES-256-GCM",
    kdf: "PBKDF2-SHA-256",
    iterations: rtKdfIterations,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  }, null, 2)}\n`;
}

async function decryptRtProfile(text: string, passphrase: string): Promise<RtProfilePayload> {
  const envelope: unknown = JSON.parse(text);
  if (!isObjectRecord(envelope)
    || envelope.format !== rtShareFormat
    || envelope.version !== rtShareVersion
    || envelope.cipher !== "AES-256-GCM"
    || envelope.kdf !== "PBKDF2-SHA-256"
    || envelope.iterations !== rtKdfIterations
    || typeof envelope.salt !== "string"
    || typeof envelope.iv !== "string"
    || typeof envelope.ciphertext !== "string") {
    throw new Error("This is not a supported encrypted RustTunnel .rt file.");
  }
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > rtMaxPayloadBytes + 16) {
    throw new Error("The .rt file has invalid or oversized encryption data.");
  }
  const key = await deriveRtShareKey(passphrase, salt);
  const aad = new TextEncoder().encode(`${rtShareFormat}:${rtShareVersion}`);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytesToArrayBuffer(iv), additionalData: bytesToArrayBuffer(aad) },
      key,
      bytesToArrayBuffer(ciphertext),
    );
  } catch {
    throw new Error("Could not decrypt the .rt file. Check the passphrase or file integrity.");
  }
  return validateRtProfilePayload(JSON.parse(new TextDecoder().decode(plaintext)));
}

function parseAppSettings(text: string): AppSettings {
  const parsed: unknown = JSON.parse(text);
  if (!isObjectRecord(parsed)) throw new Error("Saved preferences must be a JSON object.");
  const pages: StartupPage[] = ["Dashboard", "HTTP Injector", "SSH Settings", "Device ID", "Profiles", "sing-box"];
  const protocols: ToolProtocol[] = ["dns", "udp-dns", "tcp", "icmp", "http-connect", "tls", "response-check"];
  const requestTimeoutMs = parsed.requestTimeoutMs;
  const tcpRepeatSeconds = parsed.tcpRepeatSeconds;
  const maxDiagnosticLogs = parsed.maxDiagnosticLogs;
  const defaultPage = pages.find((page) => page === parsed.defaultPage);
  const defaultToolProtocol = protocols.find((protocol) => protocol === parsed.defaultToolProtocol);
  const isIntegerInRange = (value: unknown, min: number, max: number): value is number =>
    typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
  if (!isIntegerInRange(requestTimeoutMs, 100, 60_000)
    || !isIntegerInRange(tcpRepeatSeconds, 5, 300)
    || !isIntegerInRange(maxDiagnosticLogs, 100, 10_000)
    || !defaultPage
    || !defaultToolProtocol) {
    throw new Error("Saved preferences contain invalid values.");
  }
  return {
    requestTimeoutMs,
    tcpRepeatSeconds,
    maxDiagnosticLogs,
    defaultPage,
    defaultToolProtocol,
  };
}

function validateSingBoxConfigText(text: string): SingBoxValidation {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    return { errors: [`Invalid JSON: ${String(error)}`], inboundCount: 0, outboundCount: 0 };
  }
  if (!isObjectRecord(parsed)) {
    return { errors: ["The configuration root must be a JSON object."], inboundCount: 0, outboundCount: 0 };
  }

  const errors: string[] = [];
  const inbounds = parsed.inbounds;
  const outbounds = parsed.outbounds;
  if (inbounds !== undefined && !Array.isArray(inbounds)) {
    errors.push("inbounds must be an array.");
  }
  if (!Array.isArray(outbounds) || outbounds.length === 0) {
    errors.push("outbounds must be a non-empty array.");
  }
  for (const [section, entries] of [["inbounds", inbounds], ["outbounds", outbounds]] as const) {
    if (!Array.isArray(entries)) continue;
    entries.forEach((entry, index) => {
      if (!isObjectRecord(entry) || typeof entry.type !== "string" || !entry.type.trim()) {
        errors.push(`${section}[${index}] must be an object with a non-empty type.`);
      } else if (section === "inbounds" && entry.type === "tun") {
        errors.push("TUN inbounds are excluded from this implementation scope.");
      }
    });
  }
  for (const section of ["log", "dns", "route", "experimental"]) {
    if (parsed[section] !== undefined && !isObjectRecord(parsed[section])) {
      errors.push(`${section} must be an object when provided.`);
    }
  }
  return {
    errors,
    inboundCount: Array.isArray(inbounds) ? inbounds.length : 0,
    outboundCount: Array.isArray(outbounds) ? outbounds.length : 0,
  };
}

function App() {
  const [page, setPage] = useState("Dashboard");
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [sessionProfileSecrets, setSessionProfileSecrets] = useState<Record<string, Record<string, unknown>>>({});
  const [deps, setDeps] = useState<Dependency[]>([]);
  const [trafficStats, setTrafficStats] = useState({ downloadBps: 0, uploadBps: 0, receivedBytes: 0, sentBytes: 0 });
  const [trafficHistory, setTrafficHistory] = useState<TrafficSample[]>([]);
  const [trafficError, setTrafficError] = useState("");
  const [appSettings, setAppSettings] = useState<AppSettings>(defaultAppSettings);
  const [editor, setEditor] = useState<Profile | null>(null);
  const [search, setSearch] = useState("");
  const [message, setMessage] = useState("");
  const [installationId, setInstallationId] = useState("");
  const [shareDialog, setShareDialog] = useState<RtShareDialog | null>(null);
  const [sharePassphrase, setSharePassphrase] = useState("");
  const [sharePassphraseConfirm, setSharePassphraseConfirm] = useState("");
  const [shareFileName, setShareFileName] = useState("");
  const [shareExpiresOn, setShareExpiresOn] = useState("");
  const [shareTargetDeviceId, setShareTargetDeviceId] = useState("");
  const [shareError, setShareError] = useState("");
  const [shareBusy, setShareBusy] = useState(false);
  const [singBoxProfileId, setSingBoxProfileId] = useState("");
  const [singBoxProfileName, setSingBoxProfileName] = useState("sing-box profile");
  const [singBoxDraft, setSingBoxDraft] = useState(false);
  const [singBoxConfigText, setSingBoxConfigText] = useState(() => JSON.stringify(initialSingBoxConfig, null, 2));
  const [singBoxValidation, setSingBoxValidation] = useState<SingBoxValidation | null>(null);
  const [singBoxRuntimeStatus, setSingBoxRuntimeStatus] = useState(stoppedSingBoxStatus);
  const [singBoxRuntimeBusy, setSingBoxRuntimeBusy] = useState(false);
  const [singBoxRuntimeError, setSingBoxRuntimeError] = useState("");
  const [dashboardProxyHost, setDashboardProxyHost] = useState("");
  const [dashboardProxyPort, setDashboardProxyPort] = useState("8080");
  const [dashboardPayload, setDashboardPayload] = useState("");
  const [dashboardConnectionBusy, setDashboardConnectionBusy] = useState(false);
  const [dashboardConnectionStatus, setDashboardConnectionStatus] = useState<"idle" | "checking" | "success" | "error">("idle");
  const [dashboardSettingsExpanded, setDashboardSettingsExpanded] = useState(false);
  const [dashboardConnectionLogsVisible, setDashboardConnectionLogsVisible] = useState(false);
  const [dashboardConnectionLogs, setDashboardConnectionLogs] = useState<RuntimeLogEntry[]>([]);
  const dashboardConnectionLogRef = useRef<HTMLDivElement>(null);
  const dashboardConnectionCardRef = useRef<HTMLDivElement>(null);
  const [sshProfileId, setSshProfileId] = useState("");
  const [sshDraft, setSshDraft] = useState(false);
  const [sshProfileName, setSshProfileName] = useState("SSH profile");
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshUsername, setSshUsername] = useState("");
  const [sshAuthMethod, setSshAuthMethod] = useState<SshAuthMethod>("password");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPrivateKey, setSshPrivateKey] = useState("");
  const [injectorProfileId, setInjectorProfileId] = useState("");
  const [injectorName, setInjectorName] = useState("Injector profile");
  const [injectorConfig, setInjectorConfig] = useState<InjectorConfig>(initialInjectorConfig);
  const [proxyPassword, setProxyPassword] = useState("");
  const [injectorResult, setInjectorResult] = useState<{ success: boolean; text: string } | null>(null);
  const [liveCheck, setLiveCheck] = useState(false);
  const [toolProtocol, setToolProtocol] = useState<ToolProtocol>("dns");
  const [toolHost, setToolHost] = useState("");
  const [toolPort, setToolPort] = useState("443");
  const [udpResolverHost, setUdpResolverHost] = useState("1.1.1.1");
  const [udpResolverPort, setUdpResolverPort] = useState("53");
  const [toolProxyHost, setToolProxyHost] = useState("");
  const [toolProxyPort, setToolProxyPort] = useState("8080");
  const [toolProxyUsername, setToolProxyUsername] = useState("");
  const [toolProxyPassword, setToolProxyPassword] = useState("");
  const [toolResult, setToolResult] = useState<ToolResult | null>(null);
  const [responseMethod, setResponseMethod] = useState<(typeof safeResponseMethods)[number]>("GET");
  const [responsePath, setResponsePath] = useState("/");
  const [responseUseTls, setResponseUseTls] = useState(true);
  const [payloadTargetHost, setPayloadTargetHost] = useState("");
  const [payloadTargetPort, setPayloadTargetPort] = useState("443");
  const [payloadMethod, setPayloadMethod] = useState<PayloadMethod>("CONNECT");
  const [payloadPath, setPayloadPath] = useState("/");
  const [injectorTab, setInjectorTab] = useState<"Home" | "Log" | "Tools" | "Help">("Home");
  const [diagnosticLogs, setDiagnosticLogs] = useState<DiagnosticLog[]>([]);
  const [logSearch, setLogSearch] = useState("");
  const [logFilter, setLogFilter] = useState<"ALL" | LogLevel>("ALL");

  function recordInjectorResult(
    success: boolean,
    text: string,
    metadata?: Pick<DiagnosticLog, "protocol" | "statusCode" | "requestTarget" | "response">,
  ) {
    const level = metadata?.protocol === "response-check"
      ? httpStatusLevel(metadata.statusCode) ?? (success ? "SUCCESS" : "ERROR")
      : success ? "SUCCESS" : "ERROR";
    setInjectorResult({ success, text });
    setDiagnosticLogs((current) => [{
      id: `${Date.now()}-${current.length}`,
      timestamp: new Date().toISOString(),
      level,
      message: text,
      ...metadata,
    }, ...current].slice(0, appSettings.maxDiagnosticLogs));
  }

  function recordToolResult(
    success: boolean,
    text: string,
    response?: HttpResponseCheck,
    requestTarget?: string,
  ) {
    const statusCode = response
      ? String(response.statusCode)
      : text.match(/\bHTTP(?:\/\d(?:\.\d)?)?\s+(\d{3})\b/i)?.[1] ?? null;
    setToolResult({ protocol: toolProtocol, success, text, statusCode, timestamp: new Date().toISOString(), requestTarget, response });
    recordInjectorResult(success, text, { protocol: toolProtocol, statusCode, requestTarget, response });
  }

  function recordDashboardConnectionLog(message: string) {
    const timestamp = new Date();
    setDashboardConnectionLogs((current) => [...current, {
      id: `${timestamp.getTime()}-${current.length}`,
      timestamp: timestamp.toISOString(),
      message,
    }].slice(-300));
  }

  async function refreshProfiles() {
    setProfiles(await invoke<Profile[]>("list_profiles"));
  }

  useEffect(() => {
    refreshProfiles();
    invoke<Dependency[]>("check_dependencies").then(setDeps);
  }, []);

  useEffect(() => {
    try {
      const savedId = window.localStorage.getItem(installationIdStorageKey);
      if (savedId && isInstallationId(savedId)) {
        setInstallationId(savedId);
        return;
      }
      const id = crypto.randomUUID();
      window.localStorage.setItem(installationIdStorageKey, id);
      setInstallationId(id);
    } catch (error) {
      setMessage(`Could not load this installation ID: ${String(error)}`);
    }
  }, []);

  useEffect(() => {
    if (!message) return;
    const timer = window.setTimeout(() => setMessage(""), 5_000);
    return () => window.clearTimeout(timer);
  }, [message]);

  function saveAppSettings(next: AppSettings) {
    if (!Number.isInteger(next.requestTimeoutMs) || next.requestTimeoutMs < 100 || next.requestTimeoutMs > 60_000) {
      setMessage("Request timeout must be between 100 and 60,000 milliseconds.");
      return;
    }
    if (!Number.isInteger(next.tcpRepeatSeconds) || next.tcpRepeatSeconds < 5 || next.tcpRepeatSeconds > 300) {
      setMessage("TCP repeat interval must be between 5 and 300 seconds.");
      return;
    }
    if (!Number.isInteger(next.maxDiagnosticLogs) || next.maxDiagnosticLogs < 100 || next.maxDiagnosticLogs > 10_000) {
      setMessage("Diagnostic log limit must be between 100 and 10,000 entries.");
      return;
    }
    try {
      window.localStorage.setItem(settingsStorageKey, JSON.stringify(next));
    } catch (error) {
      setMessage(`Could not save preferences: ${String(error)}`);
      return;
    }
    setAppSettings(next);
    setToolProtocol(next.defaultToolProtocol);
    setDiagnosticLogs((current) => current.slice(0, next.maxDiagnosticLogs));
    setMessage("Preferences saved. The startup page applies next time RustTunnel opens.");
  }

  useEffect(() => {
    let raw: string | null;
    try {
      raw = window.localStorage.getItem(settingsStorageKey);
    } catch (error) {
      setMessage(`Could not read preferences: ${String(error)}`);
      return;
    }
    if (raw === null) return;
    try {
      const saved = parseAppSettings(raw);
      setAppSettings(saved);
      setToolProtocol(saved.defaultToolProtocol);
      setPage(saved.defaultPage);
    } catch (error) {
      setMessage(`Saved preferences were ignored: ${String(error)}`);
    }
  }, []);

  const injectorProfile = profiles.find((profile) => profile.id === injectorProfileId);
  const singBoxProfiles = useMemo(
    () => profiles.filter((profile) => profile.engine.toLowerCase().replace(/[-_]/g, "") === "singbox"),
    [profiles],
  );
  const selectedSingBoxProfile = singBoxProfiles.find((profile) => profile.id === singBoxProfileId);
  const singBoxAvailable = deps.some((dependency) => dependency.name === "sing-box" && dependency.available);
  const sshProfiles = useMemo(
    () => profiles.filter((profile) => profile.engine.toLowerCase() === "ssh"),
    [profiles],
  );
  const selectedSshProfile = sshProfiles.find((profile) => profile.id === sshProfileId);

  useEffect(() => {
    if (sshDraft || sshProfiles.length === 0) return;
    if (!sshProfiles.some((profile) => profile.id === sshProfileId)) {
      const selected = sshProfiles.find((profile) => profile.isDefault) ?? sshProfiles[0];
      setSshProfileId(selected.id);
    }
  }, [sshDraft, sshProfileId, sshProfiles]);

  useEffect(() => {
    if (!selectedSshProfile) return;
    setSshProfileName(selectedSshProfile.name);
    setSshHost(selectedSshProfile.server);
    setSshPort(String(selectedSshProfile.port || 22));
    const config = isObjectRecord(selectedSshProfile.settings.ssh)
      ? selectedSshProfile.settings.ssh
      : {};
    setSshUsername(typeof config.username === "string" ? config.username : "");
    setSshAuthMethod(config.authMethod === "private-key" ? "private-key" : "password");
    const secrets = sessionProfileSecrets[selectedSshProfile.id];
    setSshPassword(typeof secrets?.sshPassword === "string" ? secrets.sshPassword : "");
    setSshPrivateKey(typeof secrets?.sshPrivateKey === "string" ? secrets.sshPrivateKey : "");
  }, [
    selectedSshProfile?.id,
    selectedSshProfile?.name,
    selectedSshProfile?.server,
    selectedSshProfile?.port,
    selectedSshProfile?.settings.ssh,
    sessionProfileSecrets[sshProfileId]?.sshPassword,
    sessionProfileSecrets[sshProfileId]?.sshPrivateKey,
  ]);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    const refreshSingBoxStatus = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const status = await invoke<SingBoxRuntimeStatus>("sing_box_status");
        if (active) {
          setSingBoxRuntimeStatus(status);
        }
      } catch (error) {
        if (active) setSingBoxRuntimeError(`Could not read sing-box runtime status: ${String(error)}`);
      } finally {
        inFlight = false;
      }
    };
    void refreshSingBoxStatus();
    const timer = window.setInterval(() => void refreshSingBoxStatus(), 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const logList = dashboardConnectionLogRef.current;
    if (logList) logList.scrollTop = logList.scrollHeight;
  }, [dashboardConnectionLogs]);

  useEffect(() => {
    if (dashboardConnectionLogsVisible && dashboardConnectionLogs.length === 1) {
      dashboardConnectionCardRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [dashboardConnectionLogs.length, dashboardConnectionLogsVisible]);

  useEffect(() => {
    if (singBoxProfiles.length === 0) {
      setSingBoxProfileId("");
      return;
    }
    if (singBoxDraft) return;
    if (!singBoxProfiles.some((profile) => profile.id === singBoxProfileId)) {
      const selected = singBoxProfiles.find((profile) => profile.isDefault) ?? singBoxProfiles[0];
      setSingBoxProfileId(selected.id);
    }
  }, [singBoxDraft, singBoxProfileId, singBoxProfiles]);

  useEffect(() => {
    if (!selectedSingBoxProfile) return;
    setSingBoxProfileName(selectedSingBoxProfile.name);
    const savedConfig = isObjectRecord(selectedSingBoxProfile.settings)
      ? selectedSingBoxProfile.settings.singBoxConfig
      : undefined;
    setSingBoxConfigText(typeof savedConfig === "string"
      ? savedConfig
      : JSON.stringify(savedConfig ?? initialSingBoxConfig, null, 2));
    setSingBoxValidation(null);
  }, [selectedSingBoxProfile?.id]);

  useEffect(() => {
    if (!injectorProfileId && profiles.length > 0) {
      const selected = profiles.find((profile) => profile.isDefault) ?? profiles[0];
      setInjectorProfileId(selected.id);
    }
  }, [injectorProfileId, profiles]);

  useEffect(() => {
    if (page !== "Dashboard") return;
    setTrafficHistory([]);
    setTrafficStats((current) => ({ ...current, downloadBps: 0, uploadBps: 0 }));
    setTrafficError("");
    let active = true;
    let inFlight = false;
    let previous: { counters: TrafficCounters; sampledAt: number } | null = null;
    const sampleTraffic = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const counters = await invoke<TrafficCounters>("system_traffic_counters");
        const sampledAt = performance.now();
        if (!active) return;
        const elapsedSeconds = previous ? (sampledAt - previous.sampledAt) / 1_000 : 0;
        const downloadBps = previous && elapsedSeconds > 0
          ? Math.max(0, counters.receivedBytes - previous.counters.receivedBytes) / elapsedSeconds
          : 0;
        const uploadBps = previous && elapsedSeconds > 0
          ? Math.max(0, counters.sentBytes - previous.counters.sentBytes) / elapsedSeconds
          : 0;
        previous = { counters, sampledAt };
        setTrafficStats({
          downloadBps,
          uploadBps,
          receivedBytes: counters.receivedBytes,
          sentBytes: counters.sentBytes,
        });
        setTrafficHistory((current) => [...current, { downloadBps, uploadBps, sampledAt }].slice(-61));
        setTrafficError("");
      } catch (error) {
        previous = null;
        if (active) setTrafficError(String(error));
      } finally {
        inFlight = false;
      }
    };

    void sampleTraffic();
    const interval = window.setInterval(() => void sampleTraffic(), 1_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [page]);

  useEffect(() => {
    if (injectorProfile) {
      setInjectorConfig(injectorConfigFor(injectorProfile));
      setInjectorName(injectorProfile.name);
      const savedPassword = sessionProfileSecrets[injectorProfile.id]?.injectorProxyPassword
        ?? injectorProfile.sensitive.injectorProxyPassword;
      setProxyPassword(typeof savedPassword === "string" ? savedPassword : "");
    }
  }, [injectorProfile?.id]);

  useEffect(() => {
    if (!liveCheck || page !== "HTTP Injector" || injectorTab !== "Tools" || toolProtocol !== "tcp") return;
    let checking = false;
    const host = toolHost.trim();
    const port = Number(toolPort);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      setToolResult({
        protocol: "tcp",
        success: false,
        text: "Enter a valid host and port to start live checks.",
        statusCode: null,
        timestamp: new Date().toISOString(),
      });
      return;
    }
    const check = async () => {
      if (checking) return;
      checking = true;
      const started = performance.now();
      try {
        await invoke<string>("test_tcp", { host, port, timeoutMs: appSettings.requestTimeoutMs });
        const text = `TCP reachable · ${Math.round(performance.now() - started)} ms`;
        recordToolResult(true, text);
      } catch (error) {
        const text = String(error);
        recordToolResult(false, text);
      } finally {
        checking = false;
      }
    };
    let interval: number | undefined;
    const initialTimer = window.setTimeout(() => {
      void check();
      interval = window.setInterval(check, appSettings.tcpRepeatSeconds * 1_000);
    }, 500);
    return () => {
      window.clearTimeout(initialTimer);
      if (interval !== undefined) window.clearInterval(interval);
    };
  }, [appSettings.requestTimeoutMs, appSettings.tcpRepeatSeconds, injectorTab, liveCheck, page, toolHost, toolPort, toolProtocol]);

  const filteredProfiles = useMemo(
    () => profiles.filter((p) => `${p.name} ${p.group} ${p.engine}`.toLowerCase().includes(search.toLowerCase())),
    [profiles, search],
  );
  const filteredLogs = useMemo(
    () => diagnosticLogs.filter((entry) =>
      (logFilter === "ALL" || entry.level === logFilter)
      && [
        entry.level,
        entry.protocol,
        entry.statusCode,
        entry.message,
        entry.requestTarget,
        entry.response?.statusLine,
        entry.response?.resolvedAddresses.join(" "),
        entry.response?.connectedAddress,
        entry.response?.cdnProvider,
        entry.response?.sni,
        entry.response?.tlsVersion,
        entry.response?.tlsCipher,
        entry.response?.headers.map((header) => `${header.name}: ${header.value}`).join(" "),
      ].filter(Boolean).join(" ").toLowerCase().includes(logSearch.toLowerCase()),
    ),
    [diagnosticLogs, logFilter, logSearch],
  );
  const recentToolLogs = useMemo(
    () => diagnosticLogs.filter((entry) => entry.protocol).slice(0, 10),
    [diagnosticLogs],
  );

  async function saveProfile(profile: Profile) {
    if (!profile.name.trim()) {
      setMessage("Profile name is required.");
      return;
    }
    const saved = await invoke<Profile>("save_profile", { profile });
    setProfiles((current) => {
      const index = current.findIndex((item) => item.id === saved.id);
      return index >= 0
        ? current.map((item) => item.id === saved.id ? saved : item)
        : [...current, saved];
    });
    setEditor(null);
    setMessage("Profile saved.");
  }

  async function deleteProfile(id: string) {
    await invoke("delete_profile", { id });
    setSessionProfileSecrets((current) => {
      const next = { ...current };
      delete next[id];
      return next;
    });
    await refreshProfiles();
  }

  async function duplicateProfile(id: string) {
    await invoke("duplicate_profile", { id });
    await refreshProfiles();
  }

  async function exportProfiles() {
    const json = await invoke<string>("export_profiles");
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "rusttunnel-profiles.json";
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function copyInstallationId() {
    if (!installationId) {
      setMessage("RustTunnel installation ID is unavailable.");
      return;
    }
    try {
      await navigator.clipboard.writeText(installationId);
      setMessage("Installation ID copied.");
    } catch (error) {
      setMessage(`Could not copy installation ID: ${String(error)}`);
    }
  }

  function exportDiagnosticLogs() {
    const text = diagnosticLogs
      .map((entry) => [
        `[${entry.timestamp}] [${entry.level}] ${entry.protocol?.toUpperCase() ?? "APP"}${entry.statusCode ? ` [${entry.response?.statusLine ?? `HTTP ${entry.statusCode}`}]` : ""}`,
        entry.requestTarget ? `Request: ${entry.requestTarget}` : "",
        entry.message,
        entry.response
          ? [
            `Status: ${entry.response.statusLine}`,
            `Resolved IPs: ${entry.response.resolvedAddresses.join(", ") || "None"}`,
            `Connected IP: ${entry.response.connectedAddress}`,
            `Elapsed: ${entry.response.elapsedMs} ms`,
            `CDN / edge: ${entry.response.cdnProvider ?? "No known header signature"}`,
            `TLS SNI: ${entry.response.sni ?? "Not used (HTTP)"}`,
            `TLS: ${entry.response.tlsVersion ?? "Not used (HTTP)"}${entry.response.tlsCipher ? ` · ${entry.response.tlsCipher}` : ""}`,
            "Response headers:",
            ...entry.response.headers.map((header) => `  ${header.name}: ${header.value}`),
          ].join("\n")
          : "",
      ].filter(Boolean).join("\n"))
      .join("\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "ruxnet-diagnostics.log";
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function importProfiles(file: File) {
    const json = await file.text();
    await invoke("import_profiles", { json });
    await refreshProfiles();
    setMessage("Profiles imported.");
  }

  function importProfileFile(file: File) {
    if (file.name.toLowerCase().endsWith(".rt")) {
      openRtImport(file);
      return;
    }
    void importProfiles(file).catch((error: unknown) => {
      setMessage(`Could not import profile backup: ${String(error)}`);
    });
  }

  function openRtExport(profile: Profile, additionalSecrets: Record<string, unknown> = {}) {
    const secrets = {
      ...profile.sensitive,
      ...sessionProfileSecrets[profile.id],
      ...additionalSecrets,
    };
    if (profile.id === injectorProfileId) {
      if (proxyPassword) secrets.injectorProxyPassword = proxyPassword;
      else delete secrets.injectorProxyPassword;
    }
    setSharePassphrase("");
    setSharePassphraseConfirm("");
    setShareFileName(safeRtFilename(profile.name));
    setShareExpiresOn("");
    setShareTargetDeviceId("");
    setShareError("");
    setShareDialog({ mode: "export", profile, secrets });
  }

  function openInjectorRtExport() {
    const base = injectorProfile ?? emptyProfile();
    const profile: Profile = {
      ...base,
      name: injectorName.trim() || "Injector profile",
      engine: "http-injector",
      server: injectorConfig.server.trim(),
      port: injectorConfig.port,
      settings: { ...base.settings, injector: injectorConfig },
    };
    openRtExport(profile, { injectorProxyPassword: proxyPassword });
  }

  function openRtImport(file: File) {
    if (file.size > rtMaxFileBytes) {
      setMessage(".rt files must be smaller than 8 MB.");
      return;
    }
    setSharePassphrase("");
    setSharePassphraseConfirm("");
    setShareFileName("");
    setShareExpiresOn("");
    setShareTargetDeviceId("");
    setShareError("");
    setShareDialog({ mode: "import", file });
  }

  function closeRtDialog() {
    if (shareBusy) return;
    setShareDialog(null);
    setSharePassphrase("");
    setSharePassphraseConfirm("");
    setShareFileName("");
    setShareExpiresOn("");
    setShareTargetDeviceId("");
    setShareError("");
  }

  async function submitRtDialog() {
    if (!shareDialog) return;
    if (sharePassphrase.trim().length < 12) {
      setShareError("Use a passphrase with at least 12 characters.");
      return;
    }
    if (sharePassphrase.length > 256) {
      setShareError("Passphrases cannot exceed 256 characters.");
      return;
    }
    if (shareDialog.mode === "export" && sharePassphrase !== sharePassphraseConfirm) {
      setShareError("The passphrases do not match.");
      return;
    }
    if (shareDialog.mode === "export" && shareExpiresOn
      && (!isValidDateOnly(shareExpiresOn) || shareExpiresOn < localDateString())) {
      setShareError("Choose an expiration date that is today or later.");
      return;
    }
    if (shareDialog.mode === "export" && shareTargetDeviceId.trim()
      && !isInstallationId(shareTargetDeviceId.trim())) {
      setShareError("Enter a RustTunnel installation ID copied from the recipient's Settings.");
      return;
    }

    setShareBusy(true);
    setShareError("");
    try {
      if (shareDialog.mode === "export") {
        const content = await encryptRtProfile(shareDialog.profile, shareDialog.secrets, sharePassphrase, {
          expiresOn: shareExpiresOn || null,
          targetDeviceId: shareTargetDeviceId.trim().toLowerCase() || null,
        });
        const url = URL.createObjectURL(new Blob([content], { type: "application/vnd.rusttunnel.profile" }));
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = safeRtFilename(shareFileName);
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
        setMessage(".rt profile exported. Share the passphrase separately.");
      } else {
        const payload = await decryptRtProfile(await shareDialog.file.text(), sharePassphrase);
        if (payload.expiresOn && localDateString() > payload.expiresOn) {
          throw new Error(`This profile expired on ${payload.expiresOn}.`);
        }
        if (payload.targetDeviceId && !installationId) {
          throw new Error("Cannot verify the target installation ID because this app's ID is unavailable.");
        }
        if (payload.targetDeviceId && payload.targetDeviceId.toLowerCase() !== installationId.toLowerCase()) {
          throw new Error("This profile is restricted to a different RustTunnel installation.");
        }
        const imported = {
          ...emptyProfile(),
          ...payload.profile,
          id: "",
          isDefault: false,
          sensitive: {},
        };
        const saved = await invoke<Profile>("save_profile", { profile: imported });
        setProfiles((current) => [...current, saved]);
        setSessionProfileSecrets((current) => ({ ...current, [saved.id]: payload.secrets }));
        if (saved.engine === "http-injector" || saved.engine === "proxy") {
          setInjectorProfileId(saved.id);
          const savedPassword = payload.secrets.injectorProxyPassword;
          setProxyPassword(typeof savedPassword === "string" ? savedPassword : "");
        }
        setMessage("Encrypted .rt profile imported. Secret fields remain in memory for this session; keep the passphrase private.");
      }
      setShareDialog(null);
      setSharePassphrase("");
      setSharePassphraseConfirm("");
      setShareFileName("");
      setShareExpiresOn("");
      setShareTargetDeviceId("");
    } catch (error) {
      setShareError(`Could not ${shareDialog.mode === "export" ? "export" : "import"} .rt profile: ${String(error)}`);
    } finally {
      setShareBusy(false);
    }
  }

  function validateSingBoxDraft() {
    const validation = validateSingBoxConfigText(singBoxConfigText);
    setSingBoxValidation(validation);
    return validation;
  }

  async function startSingBoxRuntime() {
    const validation = validateSingBoxDraft();
    if (validation.errors.length > 0) {
      setSingBoxRuntimeError("Fix structural configuration errors before starting sing-box.");
      return;
    }
    setSingBoxRuntimeBusy(true);
    setSingBoxRuntimeError("");
    try {
      const status = await invoke<SingBoxRuntimeStatus>("start_sing_box", { config: singBoxConfigText });
      setSingBoxRuntimeStatus(status);
      if (status.running) {
        setMessage(`sing-box started${status.pid ? ` (PID ${status.pid})` : ""}.`);
      } else {
        setSingBoxRuntimeError(status.logs.slice(-3).join("\n") || "sing-box exited immediately after launch.");
        setMessage("sing-box did not remain running. Review the runtime output.");
      }
    } catch (error) {
      setSingBoxRuntimeError(String(error));
      setMessage(`Could not start sing-box: ${String(error)}`);
    } finally {
      setSingBoxRuntimeBusy(false);
    }
  }

  async function stopSingBoxRuntime() {
    setSingBoxRuntimeBusy(true);
    setSingBoxRuntimeError("");
    try {
      setSingBoxRuntimeStatus(await invoke<SingBoxRuntimeStatus>("stop_sing_box"));
      setMessage("sing-box stopped.");
    } catch (error) {
      setSingBoxRuntimeError(String(error));
      setMessage(`Could not stop sing-box: ${String(error)}`);
    } finally {
      setSingBoxRuntimeBusy(false);
    }
  }

  function startSingBoxDraft() {
    setSingBoxProfileId("");
    setSingBoxDraft(true);
    setSingBoxProfileName("sing-box profile");
    setSingBoxConfigText(JSON.stringify(initialSingBoxConfig, null, 2));
    setSingBoxValidation(null);
  }

  async function saveSingBoxConfig() {
    if (!singBoxProfileName.trim()) {
      setMessage("Enter a name for this sing-box profile.");
      return;
    }
    const validation = validateSingBoxDraft();
    if (validation.errors.length > 0) {
      setMessage("Fix the sing-box configuration errors before saving.");
      return;
    }
    try {
      const existing = selectedSingBoxProfile ?? emptyProfile();
      const existingSettings = isObjectRecord(existing.settings) ? existing.settings : {};
      const saved = await invoke<Profile>("save_profile", {
        profile: {
          ...existing,
          name: singBoxProfileName.trim(),
          engine: "singbox",
          settings: {
            ...existingSettings,
            singBoxConfig: JSON.parse(singBoxConfigText),
          },
        },
      });
      setProfiles((current) => {
        const found = current.some((profile) => profile.id === saved.id);
        return found
          ? current.map((profile) => profile.id === saved.id ? saved : profile)
          : [...current, saved];
      });
      setSingBoxProfileId(saved.id);
      setSingBoxDraft(false);
      setMessage("sing-box configuration saved to the local profile.");
    } catch (error) {
      setMessage(`Could not save sing-box configuration: ${String(error)}`);
    }
  }

  function startSshDraft() {
    setSshProfileId("");
    setSshDraft(true);
    setSshProfileName("SSH profile");
    setSshHost("");
    setSshPort("22");
    setSshUsername("");
    setSshAuthMethod("password");
    setSshPassword("");
    setSshPrivateKey("");
  }

  async function saveSshProfile() {
    const port = Number(sshPort);
    if (!sshProfileName.trim() || !sshHost.trim() || !sshUsername.trim()) {
      setMessage("Enter an SSH profile name, host, and username.");
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      setMessage("SSH port must be between 1 and 65535.");
      return;
    }
    if (sshAuthMethod === "password" && !sshPassword) {
      setMessage("Enter the SSH account password.");
      return;
    }
    if (sshAuthMethod === "private-key" && !sshPrivateKey.trim()) {
      setMessage("Paste or import an SSH private key.");
      return;
    }
    try {
      const base = selectedSshProfile ?? emptyProfile();
      const saved = await invoke<Profile>("save_profile", {
        profile: {
          ...base,
          name: sshProfileName.trim(),
          engine: "ssh",
          server: sshHost.trim(),
          port,
          settings: {
            ...base.settings,
            ssh: { username: sshUsername.trim(), authMethod: sshAuthMethod },
          },
          sensitive: {},
        },
      });
      setProfiles((current) => {
        const found = current.some((profile) => profile.id === saved.id);
        return found
          ? current.map((profile) => profile.id === saved.id ? saved : profile)
          : [...current, saved];
      });
      setSessionProfileSecrets((current) => {
        const secrets = { ...current[saved.id] };
        delete secrets.sshPassword;
        delete secrets.sshPrivateKey;
        if (sshAuthMethod === "password") secrets.sshPassword = sshPassword;
        else secrets.sshPrivateKey = sshPrivateKey;
        return { ...current, [saved.id]: secrets };
      });
      setSshProfileId(saved.id);
      setSshDraft(false);
      setMessage("SSH settings saved. Credentials remain in memory for this session.");
    } catch (error) {
      setMessage(`Could not save SSH settings: ${String(error)}`);
    }
  }

  async function importSshPrivateKey(file: File) {
    if (file.size > 1_000_000) {
      setMessage("SSH private key files must be smaller than 1 MB.");
      return;
    }
    try {
      setSshPrivateKey(await file.text());
      setSshAuthMethod("private-key");
      setMessage(`Loaded private key from ${file.name}.`);
    } catch (error) {
      setMessage(`Could not read SSH private key: ${String(error)}`);
    }
  }

  async function importSingBoxConfig(file: File) {
    if (file.size > 2_000_000) {
      setMessage("sing-box config files must be smaller than 2 MB.");
      return;
    }
    try {
      const text = await file.text();
      setSingBoxConfigText(text);
      setSingBoxValidation(validateSingBoxConfigText(text));
      setMessage(`Loaded ${file.name}. Review validation before saving.`);
    } catch (error) {
      setMessage(`Could not read sing-box config: ${String(error)}`);
    }
  }

  function exportSingBoxConfig() {
    const validation = validateSingBoxDraft();
    if (validation.errors.length > 0) {
      setMessage("Fix the sing-box configuration errors before exporting.");
      return;
    }
    const filename = `${singBoxProfileName.trim() || "sing-box-config"}`
      .replace(/[^a-z0-9._-]+/gi, "-");
    const content = `${JSON.stringify(JSON.parse(singBoxConfigText), null, 2)}\n`;
    const url = URL.createObjectURL(new Blob([content], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${filename || "sing-box-config"}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
    setMessage("sing-box configuration exported.");
  }

  async function createInjectorProfile() {
    try {
      const profile = { ...emptyProfile(), name: "Injector profile", engine: "http-injector" };
      const saved = await invoke<Profile>("save_profile", { profile });
      setProfiles((current) => [...current, saved]);
      setInjectorProfileId(saved.id);
      setInjectorName(saved.name);
      setInjectorConfig({ ...initialInjectorConfig });
      setProxyPassword("");
      recordInjectorResult(true, "New injector profile created. Configure it and save your changes.");
    } catch (error) {
      recordInjectorResult(false, `Could not create profile: ${String(error)}`);
    }
  }

  async function saveInjectorProfile() {
    if (!injectorName.trim()) {
      recordInjectorResult(false, "Profile name is required.");
      return;
    }
    if (!Number.isInteger(injectorConfig.port) || injectorConfig.port < 1 || injectorConfig.port > 65535) {
      recordInjectorResult(false, "Destination port must be between 1 and 65535.");
      return;
    }
    if (injectorConfig.connectionType === "http-proxy" &&
        (!Number.isInteger(injectorConfig.proxyPort) || injectorConfig.proxyPort < 1 || injectorConfig.proxyPort > 65535)) {
      recordInjectorResult(false, "Proxy port must be between 1 and 65535.");
      return;
    }
    if (!Number.isInteger(injectorConfig.timeoutMs) || injectorConfig.timeoutMs < 100 || injectorConfig.timeoutMs > 60_000) {
      recordInjectorResult(false, "Timeout must be between 100 and 60,000 milliseconds.");
      return;
    }
    try {
      const profile = injectorProfile ?? { ...emptyProfile(), name: "Injector profile", engine: "http-injector" };
      const saved = await invoke<Profile>("save_profile", {
        profile: {
          ...profile,
          name: injectorName.trim(),
          engine: "http-injector",
          server: injectorConfig.server.trim(),
          port: injectorConfig.port,
          settings: { ...profile.settings, injector: injectorConfig },
        },
      });
      setProfiles((current) => {
        const exists = current.some((item) => item.id === saved.id);
        return exists ? current.map((item) => item.id === saved.id ? saved : item) : [...current, saved];
      });
      setInjectorProfileId(saved.id);
      setMessage("Injector profile saved.");
      recordInjectorResult(true, "Configuration saved. Proxy passwords are never saved in profile JSON.");
    } catch (error) {
      recordInjectorResult(false, `Could not save profile: ${String(error)}`);
    }
  }

  async function testInjectorTcp() {
    const isProxy = injectorConfig.connectionType === "http-proxy";
    const host = (isProxy ? injectorConfig.proxyHost : injectorConfig.server).trim();
    const port = isProxy ? injectorConfig.proxyPort : injectorConfig.port;
    try {
      const result = await invoke<string>("test_tcp", { host, port, timeoutMs: injectorConfig.timeoutMs });
      recordInjectorResult(true, result);
    } catch (error) {
      recordInjectorResult(false, String(error));
    }
  }

  async function testInjectorConnect() {
    if (injectorConfig.connectionType !== "http-proxy") {
      recordInjectorResult(false, "HTTP CONNECT testing requires an HTTP proxy profile.");
      return;
    }
    try {
      const result = await invoke<string>("test_http_connect", {
        proxyHost: injectorConfig.proxyHost.trim(),
        proxyPort: injectorConfig.proxyPort,
        targetHost: injectorConfig.server.trim(),
        targetPort: injectorConfig.port,
        username: injectorConfig.proxyUsername.trim() || null,
        password: proxyPassword || null,
        customHeaders: injectorConfig.customHeaders,
        timeoutMs: injectorConfig.timeoutMs,
      });
      recordInjectorResult(true, result);
    } catch (error) {
      recordInjectorResult(false, String(error));
    }
  }

  async function runDiagnosticTool() {
    const host = toolHost.trim();
    if (!host) {
      recordToolResult(false, "Enter a host to test.");
      return;
    }

    const parsePort = (value: string, label: string) => {
      const port = Number(value);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`${label} must be between 1 and 65535.`);
      }
      return port;
    };

    try {
      if (toolProtocol === "dns") {
        const addresses = await invoke<string[]>("test_dns", { host, timeoutMs: appSettings.requestTimeoutMs });
        recordToolResult(true, `${host} resolved to ${addresses.join(", ")}`);
      } else if (toolProtocol === "udp-dns") {
        const result = await invoke<string>("test_udp_dns", {
          host,
          resolverHost: udpResolverHost.trim(),
          resolverPort: parsePort(udpResolverPort, "Resolver port"),
          timeoutMs: appSettings.requestTimeoutMs,
        });
        recordToolResult(true, result);
      } else if (toolProtocol === "tcp") {
        const port = parsePort(toolPort, "Port");
        recordToolResult(true, await invoke<string>("test_tcp", { host, port, timeoutMs: appSettings.requestTimeoutMs }));
      } else if (toolProtocol === "icmp") {
        recordToolResult(true, await invoke<string>("ping_host", { host, timeoutMs: appSettings.requestTimeoutMs }));
      } else if (toolProtocol === "tls") {
        recordToolResult(true, await invoke<string>("test_tls", {
          host,
          port: parsePort(toolPort, "TLS port"),
          timeoutMs: appSettings.requestTimeoutMs,
        }));
      } else if (toolProtocol === "http-connect") {
        const proxyHost = toolProxyHost.trim();
        if (!proxyHost) throw new Error("Enter an HTTP proxy host.");
        const username = toolProxyUsername.trim();
        const password = toolProxyPassword;
        if (Boolean(username) !== Boolean(password)) {
          throw new Error("Provide both a proxy username and password, or leave both blank.");
        }
        const result = await invoke<string>("test_http_connect", {
          proxyHost,
          proxyPort: parsePort(toolProxyPort, "Proxy port"),
          targetHost: host,
          targetPort: parsePort(toolPort, "Destination port"),
          username: username || null,
          password: password || null,
          customHeaders: "",
          timeoutMs: appSettings.requestTimeoutMs,
        });
        recordToolResult(true, result);
      } else if (toolProtocol === "response-check") {
        const port = parsePort(toolPort, "Port");
        const result = await invoke<HttpResponseCheck>("check_http_response", {
          host,
          port,
          useTls: responseUseTls,
          method: responseMethod,
          path: responsePath,
          timeoutMs: appSettings.requestTimeoutMs,
        });
        const cdn = result.cdnProvider ? ` · ${result.cdnProvider}` : "";
        recordToolResult(
          true,
          `${result.statusLine} · ${result.connectedAddress} · ${result.elapsedMs} ms${cdn}`,
          result,
          `${responseMethod} ${responseUseTls ? "https" : "http"}://${host}:${port}${responsePath}`,
        );
      }
    } catch (error) {
      recordToolResult(false, String(error));
    }
  }

  async function connect() {
    setDashboardConnectionLogsVisible(true);
    setDashboardConnectionLogs([]);
    setDashboardConnectionStatus("checking");
    setDashboardConnectionBusy(true);
    recordDashboardConnectionLog("Connection check started.");
    try {
      const proxyHost = dashboardProxyHost.trim();
      const proxyPort = Number(dashboardProxyPort);
      if (!proxyHost) throw new Error("Enter a proxy host.");
      if (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) {
        throw new Error("Proxy port must be between 1 and 65535.");
      }
      const payload = parseConnectPayload(dashboardPayload);

      recordDashboardConnectionLog(`Proxy: ${proxyHost}:${proxyPort}`);
      recordDashboardConnectionLog(`Request: CONNECT ${payload.targetHost}:${payload.targetPort} HTTP/1.1`);
      const result = await invoke<string>("test_http_connect", {
        proxyHost,
        proxyPort,
        targetHost: payload.targetHost,
        targetPort: payload.targetPort,
        username: null,
        password: null,
        customHeaders: payload.customHeaders || null,
        timeoutMs: appSettings.requestTimeoutMs,
      });
      recordDashboardConnectionLog(result);
      setDashboardConnectionStatus("success");
      setMessage("HTTP CONNECT check succeeded. No persistent tunnel was started.");
    } catch (error) {
      const message = String(error);
      recordDashboardConnectionLog(`Connection check failed: ${message}`);
      setDashboardConnectionStatus("error");
      setMessage(`HTTP CONNECT check failed: ${message}`);
    } finally {
      setDashboardConnectionBusy(false);
    }
  }

  const missingDeps = deps.filter((dep) => !dep.available);
  const trafficPeak = trafficHistory.reduce(
    (peak, sample) => Math.max(peak, sample.downloadBps, sample.uploadBps),
    0,
  );
  const trafficScale = Math.max(1_024, 2 ** Math.ceil(Math.log2(trafficPeak || 1)));
  const previewHost = injectorConfig.server.trim();
  const previewAuthority = previewHost.includes(":") && !previewHost.startsWith("[")
    ? `[${previewHost}]:${injectorConfig.port}`
    : `${previewHost}:${injectorConfig.port}`;
  const payloadPreview = [
    `CONNECT ${previewAuthority} HTTP/1.1`,
    `Host: ${previewAuthority}`,
    "Proxy-Connection: Keep-Alive",
    injectorConfig.proxyUsername.trim() ? "Proxy-Authorization: Basic [redacted]" : "",
    injectorConfig.customHeaders.trim(),
    "",
    "",
  ].filter((line, index) => line || index > 2).join("\r\n");
  const payloadHost = payloadTargetHost.trim();
  const payloadPort = Number(payloadTargetPort);
  const unbracketedPayloadHost = payloadHost.startsWith("[") && payloadHost.endsWith("]")
    ? payloadHost.slice(1, -1)
    : payloadHost;
  const payloadAuthorityHost = payloadHost.includes(":") && !payloadHost.startsWith("[")
    ? `[${payloadHost}]`
    : payloadHost;
  const payloadAuthority = `${payloadAuthorityHost}:${payloadPort}`;
  let isIpv6Literal = false;
  if (unbracketedPayloadHost.includes(":") && /^[0-9a-f:.]+$/i.test(unbracketedPayloadHost)) {
    try {
      new URL(`http://[${unbracketedPayloadHost}]/`);
      isIpv6Literal = true;
    } catch {
      isIpv6Literal = false;
    }
  }
  const isDnsName = unbracketedPayloadHost.split(".").every((label) =>
    label.length > 0
    && label.length <= 63
    && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
  );
  const safePayloadHost = payloadHost.length <= 253
    && (isIpv6Literal || (isDnsName && !payloadHost.startsWith("[")));
  const safePayloadPath = payloadPath.startsWith("/")
    && payloadPath.length <= 2048
    && !/[\s\u0000-\u001f#]/.test(payloadPath)
    && !/%0[ad]/i.test(payloadPath);
  const payloadRequestLine = payloadMethod === "CONNECT"
    ? `CONNECT ${payloadAuthority} HTTP/1.1`
    : `${payloadMethod} ${payloadPath} HTTP/1.1`;
  const payloadHeaders = payloadMethod === "CONNECT"
    ? ["Proxy-Connection: Keep-Alive"]
    : ["User-Agent: RustTunnel/0.1", "Connection: close"];
  const toolPayloadPreview = safePayloadHost
    && Number.isInteger(payloadPort)
    && payloadPort >= 1
    && payloadPort <= 65535
    && (payloadMethod === "CONNECT" || safePayloadPath)
    ? [payloadRequestLine, `Host: ${payloadAuthority}`, ...payloadHeaders, "", ""].join("\r\n")
    : "";
  async function copyToolPayload() {
    try {
      await navigator.clipboard.writeText(toolPayloadPreview);
      setMessage("Request preview copied.");
    } catch (error) {
      setMessage(`Could not copy request: ${String(error)}`);
    }
  }
  const diagnosticLogPanel = (
    <div className="diagnostic-log-panel">
      <div className="log-toolbar">
        <input aria-label="Search diagnostics" value={logSearch} onChange={(event) => setLogSearch(event.target.value)} placeholder="Filter log messages..." />
        <select aria-label="Filter by severity" value={logFilter} onChange={(event) => setLogFilter(event.target.value as "ALL" | LogLevel)}>
          <option value="ALL">All levels</option>
          {(["INFO", "SUCCESS", "WARNING", "ERROR", "DEBUG"] as const).map((level) => <option key={level} value={level}>{level}</option>)}
        </select>
        <button className="secondary" onClick={exportDiagnosticLogs}>Export</button>
        <button className="secondary" onClick={() => { setDiagnosticLogs([]); setInjectorResult(null); setToolResult(null); }}>Clear</button>
      </div>
      <div className="diagnostic-log-list">
        {filteredLogs.map((entry) => (
          <div key={entry.id} className="diagnostic-log-entry">
            <div className="diagnostic-log-row">
              <time>{new Date(entry.timestamp).toLocaleTimeString()}</time>
              <b className={`log-level ${entry.level.toLowerCase()}`}>{entry.level}</b>
              <span className="log-protocol">{entry.protocol?.replace("-", " ").toUpperCase() ?? ""}</span>
              <b className={`log-status ${httpStatusClass(entry.statusCode)}`} title={entry.response?.statusLine}>
                {entry.protocol ? (entry.statusCode ? `HTTP ${entry.statusCode}` : entry.level === "SUCCESS" ? "PASS" : "FAIL") : ""}
              </b>
              <span className="log-message">{entry.message}</span>
            </div>
            {entry.response && <ResponseDetails response={entry.response} requestTarget={entry.requestTarget} />}
          </div>
        ))}
        {filteredLogs.length === 0 && <div className="empty-state"><span>☷</span><h2>No diagnostic entries</h2><p>Run a check from Tools to populate this view.</p></div>}
      </div>
    </div>
  );

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-panel">
          <div className="brand"><div className="brand-mark">R</div><div><strong>RustTunnel</strong><span>Linux Network Suite</span></div></div>
          <nav aria-label="Workspace">
            {pages.map((item) => {
              const targetPage = item;
              return (
                <button key={item} title={item} aria-current={page === targetPage ? "page" : undefined} className={page === targetPage ? "nav-item active" : "nav-item"} onClick={() => setPage(targetPage)}>
                  <span className="nav-icon">{navIcons[item]}</span>{item}
                </button>
              );
            })}
          </nav>
          <div className="sidebar-footer"><span className="status-dot" /> Network checks <b>Available</b></div>
        </div>
      </aside>
      {mobileMoreOpen && (
        <nav className="mobile-more-menu" id="mobile-more-menu" aria-label="More pages">
          {mobileMorePages.map((item) => {
            const targetPage = item;
            return (
              <button key={item} title={item} aria-current={page === targetPage ? "page" : undefined} className={page === targetPage ? "mobile-nav-item active" : "mobile-nav-item"} onClick={() => {
                setPage(targetPage);
                setMobileMoreOpen(false);
              }}>
                <span>{navIcons[item]}</span><small>{item}</small>
              </button>
            );
          })}
        </nav>
      )}
      <nav className="mobile-nav" aria-label="Main navigation">
        {mobilePrimaryPages.map((item) => {
          const targetPage = item;
          return (
            <button key={item} title={item} aria-label={item} aria-current={page === targetPage ? "page" : undefined} className={page === targetPage ? "mobile-nav-item active" : "mobile-nav-item"} onClick={() => {
              setPage(targetPage);
              setMobileMoreOpen(false);
            }}>
              <span>{navIcons[item]}</span><small>{item === "HTTP Injector" ? "Tools" : item}</small>
            </button>
          );
        })}
        <button type="button" className={`mobile-nav-item${mobileMorePages.some((item) => item === page) ? " active" : ""}`} aria-label="More pages" aria-expanded={mobileMoreOpen} aria-controls={mobileMoreOpen ? "mobile-more-menu" : undefined} onClick={() => setMobileMoreOpen((open) => !open)}>
          <span>⋯</span><small>More</small>
        </button>
      </nav>

      <main className="main">
        <header className="topbar">
          <div className="window-title"><span>RustTunnel</span><span className="title-separator">/</span><h1>{page}</h1></div>
          <div className="top-actions">
            <label className="secondary file-button" title="Import a JSON backup or encrypted .rt profile">
              Import
              <input type="file" accept=".json,.rt,application/json,application/vnd.rusttunnel.profile" onChange={(event) => {
                const input = event.currentTarget;
                const file = input.files?.[0];
                if (file) importProfileFile(file);
                input.value = "";
              }} />
            </label>
            <button className="primary" title="Export all profiles as an unencrypted JSON backup" onClick={() => {
              void exportProfiles().catch((error: unknown) => {
                setMessage(`Could not export profile backup: ${String(error)}`);
              });
            }}>Export</button>
          </div>
        </header>

        {page === "Dashboard" && (
          <section className="content dashboard-content">
            <div className={`dashboard-grid${dashboardSettingsExpanded ? " dashboard-grid-expanded" : ""}`}>
              <div className="card status-card">
                <div className="card-heading">
                  <h2>Connection</h2>
                  <span className={`live-indicator ${dashboardConnectionStatus === "error" ? "error" : dashboardConnectionStatus === "idle" ? "idle" : ""}`}>
                    <i />{dashboardConnectionStatus === "checking" ? "Checking" : dashboardConnectionStatus === "success" ? "Reachable" : dashboardConnectionStatus === "error" ? "Failed" : "Not connected"}
                  </span>
                </div>
                <div className="connection-summary">
                  <span className={`status-dot ${dashboardConnectionStatus === "checking" ? "checking" : dashboardConnectionStatus === "success" ? "" : "offline"}`} />
                  {dashboardConnectionStatus === "checking"
                    ? "Sending one HTTP CONNECT request to the configured proxy."
                    : dashboardConnectionStatus === "success"
                      ? "Proxy accepted the request. This check does not keep a tunnel open."
                      : dashboardConnectionStatus === "error"
                        ? "The check failed. Review the connection log for details."
                        : "Start runs a one-off HTTP CONNECT check; no persistent tunnel is created."}
                </div>
                <div className="detail-row">
                  <span>Proxy</span>
                  <b>{dashboardProxyHost.trim() ? `${dashboardProxyHost.trim()}:${dashboardProxyPort || "—"}` : "Not configured"}</b>
                </div>
                <div className="detail-row">
                  <span>Request</span>
                  <b>HTTP CONNECT · one-off check</b>
                </div>
                <button className="connect-wide" disabled={dashboardConnectionBusy} onClick={connect}>
                  <span aria-hidden="true">{dashboardConnectionBusy ? "…" : "▶"}</span>{dashboardConnectionBusy ? "Checking…" : "Start"}
                </button>
                <details className="dashboard-connect-settings" onToggle={(event) => setDashboardSettingsExpanded(event.currentTarget.open)}>
                  <summary>Proxy and payload settings</summary>
                  <div className="dashboard-connect-fields">
                    <label>Proxy host
                      <input autoCapitalize="none" autoCorrect="off" spellCheck={false} value={dashboardProxyHost} onChange={(event) => setDashboardProxyHost(event.target.value)} placeholder="proxy.example.com" />
                    </label>
                    <label>Proxy port
                      <input type="number" min="1" max="65535" step="1" value={dashboardProxyPort} onChange={(event) => setDashboardProxyPort(event.target.value)} />
                    </label>
                    <label className="dashboard-payload-field">HTTP CONNECT payload
                      <textarea rows={5} value={dashboardPayload} onChange={(event) => setDashboardPayload(event.target.value)} spellCheck={false} placeholder={"CONNECT example.com:443 HTTP/1.1\nHost: example.com:443\nUser-Agent: RustTunnel/0.1"} />
                    </label>
                    <p className="dashboard-connect-note">Standard HTTP CONNECT only. The destination comes from the request line; custom headers are validated. Arbitrary raw payloads and request bodies are not sent.</p>
                  </div>
                </details>
              </div>

              <div className="card metrics-card">
                <div className="card-heading">
                  <h2>Network activity</h2>
                  <span className={`live-indicator ${trafficError ? "error" : trafficHistory.length ? "" : "idle"}`}>
                    <i />{trafficError ? "Unavailable" : trafficHistory.length ? "Live" : "Starting"}
                  </span>
                </div>
                <div className="metrics">
                  <Metric label="Download" value={formatRate(trafficStats.downloadBps)} direction="down" />
                  <Metric label="Upload" value={formatRate(trafficStats.uploadBps)} direction="up" />
                  <Metric label="Downloaded" value={formatBytes(trafficStats.receivedBytes)} />
                  <Metric label="Uploaded" value={formatBytes(trafficStats.sentBytes)} />
                </div>
                <div className="traffic-chart" aria-label="Live system network traffic">
                  <div className="chart-labels">
                    <span>All non-loopback interfaces</span>
                    <span>{trafficHistory.length >= 60 ? "Last 60 sec" : "Sampling"} · peak {formatRate(trafficPeak)}</span>
                  </div>
                  <div className="traffic-graph">
                    <div className="traffic-y-axis" aria-hidden="true">
                      <span>{formatRate(trafficScale)}</span><span>{formatRate(trafficScale / 2)}</span><span>0 B/s</span>
                    </div>
                    <svg className="traffic-svg" viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-label={trafficHistory.length >= 60 ? "Download and upload rates over the last 60 seconds" : "Download and upload rates since monitoring started"}>
                      <path className="traffic-grid" d="M0 10 H600 M0 43 H600 M0 77 H600 M0 110 H600" />
                    </svg>
                    <TrafficGraph
                      samples={trafficHistory}
                      scale={trafficScale}
                    />
                  </div>
                  <div className="traffic-legend">
                    <span className="download"><i />↓ Download</span>
                    <span className="upload"><i />↑ Upload</span>
                    {trafficError && <span className="traffic-error" title={trafficError}>Counter read failed</span>}
                  </div>
                </div>
              </div>

              <div className="card dependency-card">
                <div className="card-heading"><h2>Dependencies</h2><span className="system-count">{deps.length === 0 ? "Checking" : `${deps.length - missingDeps.length}/${deps.length} ready`}</span></div>
                <div className="dependency-list">
                  {deps.map((dep) => <div key={dep.name}><span className="dependency-name"><i className={dep.available ? "ok-dot" : "warn-dot"} />{dep.name}</span><b className={dep.available ? "ok" : "warn"}>{dep.available ? "Available" : "Missing"}</b></div>)}
                </div>
                {missingDeps.length > 0 && <p className="muted">Missing engines are reported here. Related features remain unavailable until installed.</p>}
                {deps.length === 0 && <p className="muted">Checking installed network engines…</p>}
              </div>

              {dashboardConnectionLogsVisible && <div className="card active-profile-card tunnel-log-card" ref={dashboardConnectionCardRef}>
                <div className="card-heading">
                  <h2>Connection logs</h2>
                  <span className={`live-indicator ${dashboardConnectionStatus === "error" ? "error" : dashboardConnectionStatus === "idle" ? "idle" : ""}`}>
                    <i />{dashboardConnectionStatus === "checking" ? "Checking" : dashboardConnectionStatus === "success" ? "Complete" : "Failed"}
                  </span>
                </div>
                <p className="tunnel-log-caption">Logs appear after Start is pressed · {dashboardConnectionLogs.length} entries</p>
                <div className="dashboard-connection-log-list" ref={dashboardConnectionLogRef} role="log" aria-live="polite">
                  {dashboardConnectionLogs.map((entry) => (
                    <div className={`dashboard-connection-log-line ${connectionLogTone(entry.message)}`} key={entry.id} title={entry.message}>
                      <time>{new Date(entry.timestamp).toLocaleTimeString()}</time><span>{entry.message}</span>
                    </div>
                  ))}
                </div>
              </div>}
            </div>
          </section>
        )}

        {page === "Profiles" && (
          <section className="content">
            <div className="toolbar">
              <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search profiles..." />
              <label className="secondary file-button">Import JSON<input type="file" accept=".json,application/json" onChange={(e) => e.target.files?.[0] && importProfiles(e.target.files[0])} /></label>
              <label className="secondary file-button">Import .rt<input type="file" accept=".rt,application/vnd.rusttunnel.profile,application/json" onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) openRtImport(file);
                event.target.value = "";
              }} /></label>
              <button className="secondary" title="Unencrypted backup of all saved profile data" onClick={exportProfiles}>Export JSON backup</button>
              <button className="primary" onClick={() => setEditor(emptyProfile())}>New Profile</button>
            </div>
            <p className="profile-share-note">Share one profile with encrypted .rt files. JSON backups are unencrypted and may contain sensitive profile data.</p>
            <div className="profile-grid">
              {filteredProfiles.map((profile) => (
                <article className="profile-card" key={profile.id}>
                  <div className="profile-top"><span className="engine-badge">{profile.engine.toUpperCase()}</span>{profile.isDefault && <b className="default-tag">DEFAULT</b>}</div>
                  <h2>{profile.name}</h2><p>{profile.server || "No server"}{profile.port ? `:${profile.port}` : ""}</p>
                  <span className="muted">{profile.group}</span>
                  <div className="profile-actions">
                    <button onClick={() => setEditor(profile)}>Edit</button>
                    <button onClick={() => duplicateProfile(profile.id)}>Duplicate</button>
                    <button className="danger" onClick={() => deleteProfile(profile.id)}>Delete</button>
                  </div>
                  <button className="secondary share-profile-button" onClick={() => openRtExport(profile)}>Share encrypted .rt</button>
                </article>
              ))}
              {filteredProfiles.length === 0 && <div className="empty-state"><span>▣</span><h2>No profiles found</h2><p>Create a profile, import a JSON backup, or open an encrypted .rt share.</p></div>}
            </div>
          </section>
        )}

        {page === "SSH Settings" && (
          <section className="content ssh-settings-page">
            <div className="dashboard-intro">
              <div><h2>SSH settings</h2><p>Save connection details for an authorized SSH server. This page stores settings only; it does not start an SSH tunnel.</p></div>
              <span className="module-state">SETTINGS ONLY</span>
            </div>
            <div className="ssh-settings-grid">
              <div className="card">
                <div className="card-heading">
                  <div><h2>Connection details</h2></div>
                  <span className="profile-symbol" aria-hidden="true">⌘</span>
                </div>
                <div className="ssh-profile-toolbar">
                  <label>Saved SSH profile
                    <select aria-label="Saved SSH profile" value={sshDraft ? "" : sshProfileId} onChange={(event) => {
                      const selected = sshProfiles.find((profile) => profile.id === event.target.value);
                      if (selected) {
                        setSshDraft(false);
                        setSshProfileId(selected.id);
                      }
                    }}>
                      <option value="" disabled>{sshDraft ? "Unsaved draft" : "Select SSH profile"}</option>
                      {sshProfiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
                    </select>
                  </label>
                  <button className="secondary" onClick={startSshDraft}>New SSH profile</button>
                </div>
                <div className="ssh-settings-fields">
                  <label>Profile name
                    <input value={sshProfileName} onChange={(event) => setSshProfileName(event.target.value)} maxLength={100} placeholder="Work SSH" />
                  </label>
                  <div className="form-row">
                    <label>SSH host
                      <input value={sshHost} onChange={(event) => setSshHost(event.target.value)} placeholder="ssh.example.com" autoComplete="url" />
                    </label>
                    <label>SSH port
                      <input type="number" min="1" max="65535" value={sshPort} onChange={(event) => setSshPort(event.target.value)} />
                    </label>
                  </div>
                  <label>Username
                    <input value={sshUsername} onChange={(event) => setSshUsername(event.target.value)} placeholder="account name" autoComplete="username" />
                  </label>
                  <label>Authentication method
                    <select value={sshAuthMethod} onChange={(event) => setSshAuthMethod(event.target.value as SshAuthMethod)}>
                      <option value="password">Password</option>
                      <option value="private-key">Private key</option>
                    </select>
                  </label>
                  {sshAuthMethod === "password" ? (
                    <label>Password <span className="field-note">kept in memory only; not written to profile files</span>
                      <input type="password" autoComplete="new-password" value={sshPassword} onChange={(event) => setSshPassword(event.target.value)} />
                    </label>
                  ) : (
                    <>
                      <label>Private key <span className="field-note">kept in memory only; max 1 MB</span>
                        <textarea className="ssh-private-key" rows={9} maxLength={1_000_000} spellCheck={false} autoComplete="off" value={sshPrivateKey} onChange={(event) => setSshPrivateKey(event.target.value)} placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----\nPaste your private key"} />
                      </label>
                      <label className="secondary file-button ssh-key-import">Import private key file
                        <input type="file" accept=".key,.pem,application/octet-stream,text/plain" onChange={(event) => {
                          const file = event.currentTarget.files?.[0];
                          if (file) void importSshPrivateKey(file);
                          event.currentTarget.value = "";
                        }} />
                      </label>
                    </>
                  )}
                  <button className="primary ssh-save-button" onClick={() => void saveSshProfile()}>Save SSH settings</button>
                </div>
              </div>
              <aside className="ssh-settings-aside">
                <div className="card">
                  <div className="card-heading"><div><h2>Session-only secrets</h2></div></div>
                  <p className="muted">SSH passwords and private keys remain in app memory for this session and are omitted from local profile files. Use encrypted .rt sharing if you intentionally need to share a profile with its credential.</p>
                </div>
                <div className="card">
                  <div className="card-heading"><div><h2>Summary</h2></div></div>
                  <div className="detail-row"><span>Host</span><b>{sshHost ? `${sshHost}:${sshPort || "—"}` : "Not configured"}</b></div>
                  <div className="detail-row"><span>Account</span><b>{sshUsername || "Not configured"}</b></div>
                  <div className="detail-row"><span>Authentication</span><b>{sshAuthMethod === "password" ? "Password" : "Private key"}</b></div>
                </div>
              </aside>
            </div>
          </section>
        )}

        {page === "Device ID" && (
          <section className="content device-id-page">
            <div className="dashboard-intro">
              <div><h2>Device ID</h2><p>Use this RustTunnel installation ID in device-restricted share configurations.</p></div>
              <span className="module-state settings-theme-badge">THIS INSTALL</span>
            </div>
            <div className="card device-id-card">
              <span className="device-id-label">Installation ID</span>
              <code>{installationId || "Creating installation ID…"}</code>
              <div className="device-id-actions">
                <button className="primary" disabled={!installationId} onClick={() => void copyInstallationId()}>Copy device ID</button>
                <button className="secondary" onClick={() => setPage("SSH Settings")}>Open SSH settings</button>
              </div>
              <p className="muted">This app-generated ID is stable for this RustTunnel installation. It is not a hardware serial number. When exporting an encrypted .rt profile, enter this ID to restrict import to this install; the recipient can copy it here.</p>
            </div>
          </section>
        )}

        {page === "sing-box" && (
          <section className="content singbox-page">
            <div className="dashboard-intro">
              <div><h2>Config workspace</h2><p>Edit, validate, and run sing-box locally. TUN and system routing remain disabled.</p></div>
              <span className={`module-state ${singBoxRuntimeStatus.running ? "is-running" : ""}`}>
                {singBoxRuntimeStatus.running ? "RUNNING" : "STOPPED"} · NO TUN
              </span>
            </div>

            <div className="card singbox-toolbar">
              <div className="singbox-profile-fields">
                <label>Profile
                  <select aria-label="sing-box profile" value={singBoxDraft ? "" : singBoxProfileId} onChange={(event) => {
                    const selected = singBoxProfiles.find((profile) => profile.id === event.target.value);
                    if (selected) {
                      setSingBoxDraft(false);
                      setSingBoxProfileId(selected.id);
                    }
                  }}>
                    <option value="" disabled>{singBoxDraft ? "Unsaved draft" : "Select profile"}</option>
                    {singBoxProfiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
                  </select>
                </label>
                <label>Profile name
                  <input value={singBoxProfileName} onChange={(event) => setSingBoxProfileName(event.target.value)} maxLength={100} placeholder="My sing-box profile" />
                </label>
              </div>
              <div className="singbox-actions">
                <button className="secondary" onClick={startSingBoxDraft}>New draft</button>
                <label className="secondary file-button">Import JSON
                  <input type="file" accept=".json,application/json" onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (file) void importSingBoxConfig(file);
                    event.target.value = "";
                  }} />
                </label>
                <button className="secondary" onClick={() => { validateSingBoxDraft(); }}>Validate</button>
                <button className="secondary" onClick={exportSingBoxConfig}>Export JSON</button>
                <button className="primary" onClick={saveSingBoxConfig}>Save profile</button>
                <button className="primary singbox-run-button" disabled={!singBoxAvailable || singBoxRuntimeBusy || singBoxRuntimeStatus.running} onClick={startSingBoxRuntime}>
                  {singBoxRuntimeBusy && !singBoxRuntimeStatus.running ? "Starting…" : deps.length === 0 ? "Checking engine…" : singBoxAvailable ? "Start sing-box" : "Engine missing"}
                </button>
                <button className="secondary" disabled={singBoxRuntimeBusy || !singBoxRuntimeStatus.running} onClick={stopSingBoxRuntime}>
                  {singBoxRuntimeBusy && singBoxRuntimeStatus.running ? "Stopping…" : "Stop"}
                </button>
              </div>
            </div>

            <div className="singbox-grid">
              <div className="card singbox-editor-card">
                <div className="card-heading">
                  <div><h2>sing-box configuration</h2></div>
                  <span className={`singbox-validation-badge ${singBoxValidation ? (singBoxValidation.errors.length ? "invalid" : "valid") : ""}`}>
                    {singBoxValidation ? (singBoxValidation.errors.length ? "INVALID" : "STRUCTURE OK") : "NOT CHECKED"}
                  </span>
                </div>
                <textarea
                  className="singbox-editor"
                  aria-label="sing-box JSON configuration"
                  spellCheck={false}
                  maxLength={2_000_000}
                  value={singBoxConfigText}
                  onChange={(event) => {
                    setSingBoxConfigText(event.target.value);
                    setSingBoxValidation(null);
                  }}
                />
                <div className="singbox-editor-footer">
                  <span>{singBoxConfigText.length.toLocaleString()} / 2,000,000 characters</span>
                  <span>{singBoxValidation ? `${singBoxValidation.inboundCount} inbounds · ${singBoxValidation.outboundCount} outbounds` : "JSON · sing-box"}</span>
                </div>
              </div>

              <aside className="singbox-side">
                <div className="card">
                  <div className="card-heading"><div><h2>Validation</h2></div></div>
                  {!singBoxValidation && <p className="muted">Run Validate to check JSON structure, inbound/outbound entries, and unsupported TUN inbounds. This is not the sing-box engine's schema checker.</p>}
                  {singBoxValidation && singBoxValidation.errors.length === 0 && <p className="singbox-valid-note">No structural issues found. Review the configuration before exporting or saving.</p>}
                  {singBoxValidation && singBoxValidation.errors.length > 0 && (
                    <ul className="singbox-errors">{singBoxValidation.errors.map((error, index) => <li key={`${index}-${error}`}>{error}</li>)}</ul>
                  )}
                  {singBoxValidation && <div className="detail-row"><span>Inbounds / outbounds</span><b>{singBoxValidation.inboundCount} / {singBoxValidation.outboundCount}</b></div>}
                </div>
                <div className="card singbox-warning">
                  <div className="card-heading"><div><h2>Credential notice</h2></div></div>
                  <p className="muted">Profile settings are stored as local JSON and are not encrypted. Configurations containing passwords, keys, or tokens may be readable by other users with access to your account files.</p>
                </div>
                <div className="card singbox-runtime-card">
                  <div className="card-heading">
                    <div><h2>Runtime status</h2></div>
                    <span className={`singbox-runtime-badge ${singBoxRuntimeStatus.running ? "running" : "stopped"}`}>
                      {singBoxRuntimeStatus.running ? "RUNNING" : "STOPPED"}
                    </span>
                  </div>
                  <div className="detail-row"><span>Process ID</span><b>{singBoxRuntimeStatus.pid ?? "—"}</b></div>
                  {!singBoxAvailable && <p className="muted">Install sing-box and restart RustTunnel to enable the runtime. No engine binary was detected.</p>}
                  {singBoxRuntimeStatus.running && <p className="muted">The process uses the configuration from when it started. Stop and start again to apply editor changes.</p>}
                  {singBoxRuntimeError && <p className="singbox-runtime-error" role="alert">{singBoxRuntimeError}</p>}
                  <div className="singbox-runtime-log" aria-label="sing-box live process logs" aria-live="polite">
                    {singBoxRuntimeStatus.logs.length > 0
                      ? singBoxRuntimeStatus.logs.slice(-80).join("\n")
                      : "Runtime output will appear here."}
                  </div>
                </div>
              </aside>
            </div>
          </section>
        )}

        {page === "HTTP Injector" && (
          <section className="content injector-content">
            <div className="dashboard-intro">
              <div><h2>HTTP Injector</h2><p>Configure and verify standard HTTP CONNECT proxy profiles.</p></div>
              <div className="injector-profile-actions">
                <select aria-label="Injector profile" value={injectorProfileId} onChange={(event) => {
                  const selected = profiles.find((profile) => profile.id === event.target.value);
                  if (selected) {
                    setInjectorProfileId(selected.id);
                    setInjectorConfig(injectorConfigFor(selected));
                    setInjectorName(selected.name);
                    const savedPassword = sessionProfileSecrets[selected.id]?.injectorProxyPassword
                      ?? selected.sensitive.injectorProxyPassword;
                    setProxyPassword(typeof savedPassword === "string" ? savedPassword : "");
                    setInjectorResult(null);
                  }
                }}>
                  {profiles.length === 0 && <option value="">No injector profiles</option>}
                  {profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
                </select>
                <button className="secondary" onClick={createInjectorProfile}>New profile</button>
                <button className="secondary" onClick={openInjectorRtExport}>Share .rt</button>
                <button className="primary" onClick={saveInjectorProfile}>Save profile</button>
              </div>
            </div>

            <div className="injector-tabs" role="tablist" aria-label="Injector views">
              {(["Home", "Log", "Tools", "Help"] as const).map((tab) => (
                <button key={tab} role="tab" aria-selected={injectorTab === tab} className={injectorTab === tab ? "injector-tab active" : "injector-tab"} onClick={() => setInjectorTab(tab)}>{tab}</button>
              ))}
            </div>

            {injectorTab === "Home" && <div className="injector-grid">
              <div className="card injector-form">
                <div className="card-heading"><div><h2>{injectorProfile?.name ?? "New profile"}</h2></div><span className="live-indicator"><i /> Profile editor</span></div>
                <div className="injector-fields">
                  <label>Profile name<input value={injectorName} onChange={(event) => setInjectorName(event.target.value)} placeholder="My proxy profile" /></label>
                  <label>Connection type
                    <select value={injectorConfig.connectionType} onChange={(event) => setInjectorConfig({ ...injectorConfig, connectionType: event.target.value as InjectorConfig["connectionType"] })}>
                      <option value="http-proxy">HTTP Proxy · CONNECT</option>
                      <option value="direct">Direct TCP</option>
                    </select>
                  </label>
                  <div className="form-row">
                    <label>Destination host<input value={injectorConfig.server} onChange={(event) => setInjectorConfig({ ...injectorConfig, server: event.target.value })} placeholder="host.example.com" /></label>
                    <label>Destination port<input type="number" min="1" max="65535" value={injectorConfig.port} onChange={(event) => setInjectorConfig({ ...injectorConfig, port: Number(event.target.value) })} /></label>
                  </div>
                  {injectorConfig.connectionType === "http-proxy" && (
                    <>
                      <div className="form-row">
                        <label>HTTP proxy host<input value={injectorConfig.proxyHost} onChange={(event) => setInjectorConfig({ ...injectorConfig, proxyHost: event.target.value })} placeholder="proxy.example.com" /></label>
                        <label>Proxy port<input type="number" min="1" max="65535" value={injectorConfig.proxyPort} onChange={(event) => setInjectorConfig({ ...injectorConfig, proxyPort: Number(event.target.value) })} /></label>
                      </div>
                      <div className="form-row">
                        <label>Proxy username<input autoComplete="username" value={injectorConfig.proxyUsername} onChange={(event) => setInjectorConfig({ ...injectorConfig, proxyUsername: event.target.value })} /></label>
                        <label>Proxy password <span className="field-note">session only</span><input type="password" autoComplete="new-password" value={proxyPassword} onChange={(event) => setProxyPassword(event.target.value)} /></label>
                      </div>
                      <label>Additional HTTP headers <span className="field-note">One per line · Host and authentication headers cannot be overridden</span>
                        <textarea rows={4} value={injectorConfig.customHeaders} onChange={(event) => setInjectorConfig({ ...injectorConfig, customHeaders: event.target.value })} placeholder={"User-Agent: RustTunnel/0.1\nX-Client: desktop"} />
                      </label>
                    </>
                  )}
                  <label>Connection timeout <span className="field-note">100–60,000 ms</span>
                    <input type="number" min="100" max="60000" value={injectorConfig.timeoutMs} onChange={(event) => setInjectorConfig({ ...injectorConfig, timeoutMs: Number(event.target.value) })} />
                  </label>
                </div>
                {injectorConfig.connectionType === "http-proxy" && <p className="muted credential-note">Passwords stay in memory and are not written to profile files. Basic authentication over plain HTTP is not encrypted; use only a trusted proxy and network.</p>}
              </div>

              <div className="injector-side">
                {injectorConfig.connectionType === "http-proxy" ? (
                  <div className="card">
                    <div className="card-heading"><div><h2>Generated HTTP CONNECT</h2></div></div>
                    <pre className="payload-preview">{payloadPreview}</pre>
                    <p className="muted">Only a standards-based CONNECT request is sent. Imported or custom text is never run as a command.</p>
                  </div>
                ) : (
                  <div className="card">
                    <div className="card-heading"><div><h2>TCP endpoint</h2></div></div>
                    <p className="muted">{injectorConfig.server || "Enter a destination host"}:{injectorConfig.port}. No HTTP payload is sent in direct mode.</p>
                  </div>
                )}

                <div className="card">
                  <div className="card-heading"><div><h2>Ready to verify</h2></div><span className="disconnect-badge"><span /> NOT CONNECTED</span></div>
                  <div className="detail-row"><span>Destination</span><b>{injectorConfig.server ? `${injectorConfig.server}:${injectorConfig.port}` : "Not configured"}</b></div>
                  {injectorConfig.connectionType === "http-proxy" && <div className="detail-row"><span>Proxy</span><b>{injectorConfig.proxyHost ? `${injectorConfig.proxyHost}:${injectorConfig.proxyPort}` : "Not configured"}</b></div>}
                  <button className="connect-wide" onClick={injectorConfig.connectionType === "http-proxy" ? testInjectorConnect : testInjectorTcp}>
                    {injectorConfig.connectionType === "http-proxy" ? "Test HTTP CONNECT" : "Test TCP connection"}
                  </button>
                  {injectorResult && <div className={injectorResult.success ? "diagnostic-result success" : "diagnostic-result failure"}>{injectorResult.text}</div>}
                  <p className="muted">A successful check verifies reachability only. This build does not create a persistent tunnel or route device traffic.</p>
                </div>
              </div>
            </div>}

            {injectorTab === "Tools" && <section className="injector-tools">
              <div className="card tool-check-card">
                <div className="card-heading"><div><h2>Manual endpoint check</h2></div></div>
                <p className="muted">Enter an endpoint you are authorized to test and choose a protocol for a one-off check. These inputs are independent of saved profiles.</p>
                <div className="tool-form-grid">
                  <label>Protocol
                    <select value={toolProtocol} onChange={(event) => {
                      const protocol = event.target.value as ToolProtocol;
                      setToolProtocol(protocol);
                      if (protocol !== "tcp") setLiveCheck(false);
                    }}>
                      <option value="dns">System DNS lookup</option>
                      <option value="udp-dns">DNS over UDP</option>
                      <option value="tcp">TCP connection</option>
                      <option value="icmp">ICMP ping</option>
                      <option value="tls">TLS handshake</option>
                      <option value="http-connect">HTTP CONNECT</option>
                      <option value="response-check">ResponseChecker · HTTP</option>
                    </select>
                  </label>
                  <label>{toolProtocol === "icmp" ? "Host to ping" : toolProtocol === "http-connect" ? "Destination host" : toolProtocol === "udp-dns" ? "Domain to resolve" : toolProtocol === "tls" ? "TLS hostname" : toolProtocol === "response-check" ? "HTTP host" : "Hostname"}
                    <input value={toolHost} onChange={(event) => setToolHost(event.target.value)} placeholder="example.com or IP address" />
                  </label>
                  {(toolProtocol === "tcp" || toolProtocol === "http-connect" || toolProtocol === "tls" || toolProtocol === "response-check") && (
                    <label>{toolProtocol === "http-connect" ? "Destination port" : toolProtocol === "tls" ? "TLS port" : "Port"}
                      <input type="number" min="1" max="65535" value={toolPort} onChange={(event) => setToolPort(event.target.value)} />
                    </label>
                  )}
                  {toolProtocol === "response-check" && (
                    <>
                      <label>Read-only HTTP method
                        <select value={responseMethod} onChange={(event) => {
                          const selected = safeResponseMethods.find((method) => method === event.target.value);
                          if (selected) setResponseMethod(selected);
                        }}>
                          {safeResponseMethods.map((method) => <option key={method} value={method}>{method}</option>)}
                        </select>
                      </label>
                      <label>Path
                        <input value={responsePath} onChange={(event) => setResponsePath(event.target.value)} placeholder="/" maxLength={2048} />
                      </label>
                      <label className="response-tls-toggle">
                        <input type="checkbox" checked={responseUseTls} onChange={(event) => setResponseUseTls(event.target.checked)} />
                        Use HTTPS and verify TLS certificate/SNI
                      </label>
                    </>
                  )}
                  {toolProtocol === "udp-dns" && (
                    <>
                      <label>DNS resolver IP
                        <input value={udpResolverHost} onChange={(event) => setUdpResolverHost(event.target.value)} placeholder="1.1.1.1 or 2606:4700:4700::1111" />
                      </label>
                      <label>Resolver port
                        <input type="number" min="1" max="65535" value={udpResolverPort} onChange={(event) => setUdpResolverPort(event.target.value)} />
                      </label>
                    </>
                  )}
                  {toolProtocol === "http-connect" && (
                    <>
                      <label>HTTP proxy host
                        <input value={toolProxyHost} onChange={(event) => setToolProxyHost(event.target.value)} placeholder="proxy.example.com" />
                      </label>
                      <label>Proxy port
                        <input type="number" min="1" max="65535" value={toolProxyPort} onChange={(event) => setToolProxyPort(event.target.value)} />
                      </label>
                      <label>Proxy username <span className="field-note">optional</span>
                        <input autoComplete="username" value={toolProxyUsername} onChange={(event) => setToolProxyUsername(event.target.value)} />
                      </label>
                      <label>Proxy password <span className="field-note">session only</span>
                        <input type="password" autoComplete="new-password" value={toolProxyPassword} onChange={(event) => setToolProxyPassword(event.target.value)} />
                      </label>
                    </>
                  )}
                </div>
                <div className="tool-run-row">
                  <button className="primary" onClick={runDiagnosticTool}>{toolProtocol === "response-check" ? "Run ResponseChecker" : "Run check"}</button>
                  {toolProtocol === "tcp" && <label className="live-check-toggle"><input type="checkbox" checked={liveCheck} onChange={(event) => setLiveCheck(event.target.checked)} /> Repeat TCP check every {appSettings.tcpRepeatSeconds} seconds</label>}
                </div>
                {toolProtocol === "response-check" ? (
                  <div className="response-check-safety">
                    <p className="muted">ResponseChecker sends one GET, HEAD, or OPTIONS request to one host and reads response headers only. It reports DNS/IP, status, TLS/SNI, and heuristic CDN indicators. OPTIONS may show the server's advertised methods.</p>
                    <div><span>Not sent:</span> POST · PUT · PATCH · DELETE · TRACE · CONNECT · PROPFIND · PURGE · other methods</div>
                  </div>
                ) : (
                  <p className="muted">UDP checks send a single DNS A query to the specified resolver. TLS checks verify the server handshake and certificate chain. ICMP requires the system ping utility. HTTP Basic authentication over plain HTTP is unencrypted; use only a trusted proxy. Checks do not establish a tunnel.</p>
                )}
              </div>
              <div className="tool-output-grid">
                <div className="card tool-result-card">
                  <div className="card-heading"><div><h2>Result</h2></div></div>
                  {toolResult ? (
                    <>
                      <div className="tool-result-meta">
                        <span>{toolResult.protocol.replace("-", " ").toUpperCase()}</span>
                        <b className={toolResult.response
                          ? httpStatusClass(toolResult.statusCode)
                          : toolResult.success ? "tool-status-success" : "tool-status-failure"}>
                          {toolResult.statusCode ? `HTTP ${toolResult.statusCode}` : toolResult.success ? "PASS" : "FAILED"}
                        </b>
                        <time>{new Date(toolResult.timestamp).toLocaleTimeString()}</time>
                      </div>
                      <p className="tool-result-message">{toolResult.text}</p>
                      {toolResult.response && <ResponseDetails
                        response={toolResult.response}
                        requestTarget={toolResult.requestTarget}
                        defaultOpen
                      />}
                    </>
                  ) : <p className="muted">Run a check to see its result and any HTTP status code here.</p>}
                </div>
                <div className="card tool-log-card">
                  <div className="card-heading"><div><h2>Recent test activity</h2></div><span className="system-count">{recentToolLogs.length} entries</span></div>
                  <div className="tool-live-log-list">
                    {recentToolLogs.map((entry) => (
                      <div className="tool-live-log-row" key={entry.id}>
                        <time>{new Date(entry.timestamp).toLocaleTimeString()}</time>
                        <span className="tool-live-protocol">{entry.protocol?.replace("-", " ").toUpperCase()}</span>
                        <b
                          className={entry.response
                            ? httpStatusClass(entry.statusCode)
                            : entry.level === "SUCCESS" ? "tool-status-success" : "tool-status-failure"}
                          title={entry.response?.statusLine}
                        >
                          {entry.statusCode ? `HTTP ${entry.statusCode}` : entry.level === "SUCCESS" ? "PASS" : "FAIL"}
                        </b>
                        <span className="tool-live-message">{entry.message}</span>
                        {entry.response && <ResponseDetails response={entry.response} requestTarget={entry.requestTarget} />}
                      </div>
                    ))}
                    {recentToolLogs.length === 0 && <p className="muted">Checks will appear here automatically with their result and status code.</p>}
                  </div>
                </div>
              </div>
            </section>}

            {injectorTab === "Log" && <section className="injector-log-view">{diagnosticLogPanel}</section>}

            {injectorTab === "Help" && <section className="injector-help">
              <div className="card">
                <h2>Using HTTP Injector</h2>
                <ol>
                  <li>Select or create a profile and enter the destination and proxy endpoints you are authorized to use.</li>
                  <li>Use Tools for system DNS, UDP DNS A queries, TCP reachability, ICMP ping, TLS certificate checks, or an HTTP CONNECT response.</li>
                  <li>Use Payload Generator for fixed CONNECT, GET, HEAD, and OPTIONS previews. Only CONNECT can be checked in Tools; additional profile headers are validated and never run as shell commands.</li>
                </ol>
                <p className="muted">CONNECT and TLS checks close after verification. These diagnostics do not create persistent forwarding or route device traffic.</p>
              </div>
            </section>}
          </section>
        )}

        {page === "Payload Generator" && <section className="content payload-page">
          <div className="payload-page-grid">
            <div className="card">
              <div className="card-heading"><div><h2>Standard HTTP request</h2></div></div>
              <p className="muted">Choose a standard method and enter an authorized destination. The generated request uses fixed headers and does not support arbitrary payload text.</p>
              <div className="tool-form-grid payload-generator-fields">
                <label>Method
                  <select value={payloadMethod} onChange={(event) => setPayloadMethod(event.target.value as PayloadMethod)}>
                    <option value="CONNECT">CONNECT</option>
                    <option value="GET">GET</option>
                    <option value="HEAD">HEAD</option>
                    <option value="OPTIONS">OPTIONS</option>
                  </select>
                </label>
                <label>Destination host<input value={payloadTargetHost} onChange={(event) => setPayloadTargetHost(event.target.value)} placeholder="example.com" /></label>
                <label>Destination port<input type="number" min="1" max="65535" value={payloadTargetPort} onChange={(event) => setPayloadTargetPort(event.target.value)} /></label>
                {payloadMethod !== "CONNECT" && <label>Path and query<input value={payloadPath} onChange={(event) => setPayloadPath(event.target.value)} placeholder="/" /></label>}
              </div>
            </div>
            <div className="card payload-preview-card">
              <div className="card-heading"><div><h2>{payloadMethod} preview</h2></div></div>
              <pre className="tool-payload-output">{toolPayloadPreview || "Enter a valid host and port to generate the request."}</pre>
              <p className="muted">{payloadMethod === "CONNECT"
                ? "Preview only. CONNECT checks are available in HTTP Injector Tools."
                : "Preview only. GET, HEAD, and OPTIONS requests are not sent by this build."}</p>
              <div className="tool-run-row">
                <button className="primary" disabled={!toolPayloadPreview} onClick={copyToolPayload}>Copy request</button>
                {payloadMethod === "CONNECT" && <button className="secondary" disabled={!toolPayloadPreview} onClick={() => { setToolHost(payloadTargetHost.trim()); setToolPort(payloadTargetPort); setToolProtocol("http-connect"); setLiveCheck(false); setInjectorTab("Tools"); setPage("HTTP Injector"); }}>Use in HTTP CONNECT check</button>}
              </div>
            </div>
          </div>
        </section>}

        {page === "Logs" && <section className="content logs-page">{diagnosticLogPanel}</section>}

        {page === "SSL/TLS" && (
          <section className="content tls-page">
            <div className="dashboard-intro">
              <div><h2>TLS diagnostics</h2><p>Verify a server's TLS handshake and certificate chain without sending application data.</p></div>
              <span className="module-state settings-theme-badge">AVAILABLE IN TOOLS</span>
            </div>
            <div className="tls-page-grid">
              <div className="card">
                <div className="card-heading"><div><h2>One-off TLS handshake</h2></div><span className="profile-symbol">◇</span></div>
                <p className="muted">Checks the selected hostname against bundled public certificate roots, then reports the negotiated TLS version and cipher. The connection is closed immediately after the handshake. No HTTP request or persistent tunnel is created.</p>
                <div className="module-actions">
                  <button className="primary" onClick={() => { setToolProtocol("tls"); setInjectorTab("Tools"); setPage("HTTP Injector"); }}>Open TLS check</button>
                  <button className="secondary" onClick={() => setPage("Logs")}>View diagnostic logs</button>
                </div>
              </div>
              <div className="card">
                <div className="card-heading"><div><h2>Activity</h2></div><span className="system-count">{diagnosticLogs.filter((entry) => entry.protocol === "tls").length} entries</span></div>
                {diagnosticLogs.filter((entry) => entry.protocol === "tls").slice(0, 6).map((entry) => (
                  <div className="detail-row" key={entry.id}><span>{entry.message}</span><b className={`log-level ${entry.level.toLowerCase()}`}>{entry.level}</b></div>
                ))}
                {diagnosticLogs.every((entry) => entry.protocol !== "tls") && <p className="muted">TLS results will appear here after you run a check.</p>}
              </div>
            </div>
          </section>
        )}

        {page === "Settings" && (
          <section className="content settings-page">
            <div className="dashboard-intro">
              <div><h2>Settings</h2><p>Configure diagnostic behavior and local app defaults.</p></div>
              <span className="module-state settings-theme-badge">DARK · BLUE</span>
            </div>
            <div className="settings-grid">
              <div className="card settings-card">
                <div className="card-heading"><div><h2>Diagnostics</h2></div></div>
                <div className="settings-fields">
                  <label>Tools request timeout <span className="field-note">100–60,000 ms</span>
                    <input type="number" min="100" max="60000" step="100" value={appSettings.requestTimeoutMs} onChange={(event) => setAppSettings({ ...appSettings, requestTimeoutMs: Number(event.target.value) })} />
                  </label>
                  <label>Repeat TCP check interval <span className="field-note">5–300 seconds</span>
                    <input type="number" min="5" max="300" value={appSettings.tcpRepeatSeconds} onChange={(event) => setAppSettings({ ...appSettings, tcpRepeatSeconds: Number(event.target.value) })} />
                  </label>
                  <label>Maximum diagnostic log entries <span className="field-note">100–10,000</span>
                    <input type="number" min="100" max="10000" step="100" value={appSettings.maxDiagnosticLogs} onChange={(event) => setAppSettings({ ...appSettings, maxDiagnosticLogs: Number(event.target.value) })} />
                  </label>
                  <label>Default Tools protocol
                    <select value={appSettings.defaultToolProtocol} onChange={(event) => setAppSettings({ ...appSettings, defaultToolProtocol: event.target.value as ToolProtocol })}>
                      <option value="dns">System DNS lookup</option>
                      <option value="udp-dns">DNS over UDP</option>
                      <option value="tcp">TCP connection</option>
                      <option value="icmp">ICMP ping</option>
                      <option value="tls">TLS handshake</option>
                      <option value="http-connect">HTTP CONNECT</option>
                      <option value="response-check">ResponseChecker · HTTP</option>
                    </select>
                  </label>
                  <label>Page on application launch
                    <select value={appSettings.defaultPage} onChange={(event) => setAppSettings({ ...appSettings, defaultPage: event.target.value as StartupPage })}>
                      <option value="Dashboard">Dashboard</option>
                      <option value="HTTP Injector">HTTP Injector</option>
                      <option value="SSH Settings">SSH Settings</option>
                      <option value="Device ID">Device ID</option>
                      <option value="Profiles">Profiles</option>
                      <option value="sing-box">sing-box</option>
                    </select>
                  </label>
                </div>
                <div className="settings-actions">
                  <button className="secondary" onClick={() => saveAppSettings(defaultAppSettings)}>Restore defaults</button>
                  <button className="primary" onClick={() => saveAppSettings(appSettings)}>Save preferences</button>
                </div>
              </div>
              <aside className="settings-side">
                <div className="card">
                  <div className="card-heading"><div><h2>Linux dark theme</h2></div><span className="profile-symbol">◐</span></div>
                  <p className="muted">RustTunnel uses a consistent dark workbench with restrained blue accents. Theme switching is intentionally omitted so pages remain visually consistent.</p>
                </div>
                <div className="card">
                  <div className="card-heading"><div><h2>Local preferences</h2></div><span className="system-count">THIS DEVICE</span></div>
                  <p className="muted">Settings are stored in this app's local webview storage. They are not synced. Profile configuration files may contain plaintext credentials.</p>
                  <div className="installation-id-row">
                    <code title={installationId}>{installationId || "Creating installation ID…"}</code>
                    <button className="secondary" disabled={!installationId} onClick={() => void copyInstallationId()}>Copy ID</button>
                  </div>
                  <p className="field-note">App-generated ID, not a hardware serial. Share it only when restricting an encrypted profile to this install.</p>
                </div>
                <div className="card">
                  <div className="card-heading"><div><h2>Available diagnostics</h2></div></div>
                  <div className="settings-protocol-list">
                    <span>System DNS</span><span>UDP DNS</span><span>TCP</span><span>ICMP</span><span>TLS</span><span>HTTP CONNECT</span><span>ResponseChecker</span>
                  </div>
                </div>
              </aside>
            </div>
          </section>
        )}

        {page === "About" && (
          <section className="content about-page">
            <div className="about-hero card">
              <div className="about-brand-block">
                <div className="brand-mark">R</div>
                <div><h2>RustTunnel</h2><p>A focused workspace for local profiles and network diagnostics.</p></div>
              </div>
              <div className="about-version"><span>VERSION</span><b>0.1.0</b><small>Desktop · Tauri 2</small></div>
            </div>
            <div className="about-stats">
              <div className="card"><span>Saved profiles</span><b>{profiles.length}</b></div>
              <div className="card"><span>Installed dependencies</span><b>{deps.filter((dependency) => dependency.available).length} / {deps.length}</b></div>
              <div className="card"><span>Checks recorded</span><b>{diagnosticLogs.length}</b></div>
              <div className="card"><span>Connection state</span><b className="about-idle">{singBoxRuntimeStatus.running ? "sing-box running" : "No system tunnel"}</b></div>
            </div>
            <div className="about-grid">
              <article className="card">
                <h2>One-off checks</h2>
                <p className="muted">System DNS, DNS over UDP, TCP, ICMP ping, TLS handshake/certificate verification, and temporary HTTP CONNECT checks.</p>
                <button className="secondary" onClick={() => { setInjectorTab("Tools"); setPage("HTTP Injector"); }}>Open network tools</button>
              </article>
              <article className="card">
                <h2>Manage endpoints</h2>
                <p className="muted">Create, search, import, export, and organize local connection profiles. Credentials in profile settings are not encrypted.</p>
                <button className="secondary" onClick={() => setPage("Profiles")}>Open profiles</button>
              </article>
              <article className="card">
                <h2>User-space service</h2>
                <p className="muted">Validate configurations with the engine, then start or stop sing-box and view live process logs. TUN and system routing remain disabled.</p>
                <button className="secondary" onClick={() => setPage("sing-box")}>Open sing-box page</button>
              </article>
              <article className="card about-scope-card">
                <h2>No system tunnel</h2>
                <p className="muted">Network checks are one-off. sing-box can run user-space proxy services, but TUN, system routing, and system network changes are not enabled.</p>
                <button className="secondary" onClick={() => setPage("Logs")}>View diagnostic logs</button>
              </article>
            </div>
          </section>
        )}

        {page !== "Dashboard" && page !== "Profiles" && page !== "HTTP Injector" && page !== "SSH Settings" && page !== "Device ID" && page !== "Payload Generator" && page !== "sing-box" && page !== "Logs" && page !== "Settings" && page !== "About" && page !== "SSL/TLS" && (
          <section className="content module-content">
            <div className="module-grid">
              <div className="card module-summary">
                <div className="card-heading">
                  <div><h2>{page}</h2></div>
                  <span className="module-state">NOT ACTIVE</span>
                </div>
                <p>This connection module is not connected to a runtime yet. RustTunnel will only report it as active after a real connection lifecycle is implemented and verified.</p>
                <div className="module-actions">
                  <button className="primary" onClick={() => setPage("Profiles")}>Manage profiles</button>
                  <button className="secondary" onClick={() => setPage("HTTP Injector")}>Open HTTP Injector</button>
                </div>
              </div>
              <div className="card module-profiles">
                <div className="card-heading"><div><h2>Saved profiles</h2></div><span className="system-count">{profiles.length} total</span></div>
                {profiles.length > 0
                  ? profiles.slice(0, 5).map((profile) => <div className="detail-row" key={profile.id}><span>{profile.name}</span><b>{profile.engine}</b></div>)
                  : <p className="muted">No profiles saved yet.</p>}
              </div>
              <div className="card module-dependencies">
                <div className="card-heading"><div><h2>Dependencies</h2></div><span className="system-count">{deps.length - missingDeps.length}/{deps.length} ready</span></div>
                {deps.slice(0, 6).map((dependency) => (
                  <div className="detail-row" key={dependency.name}><span>{dependency.name}</span><b className={dependency.available ? "ok" : "warn"}>{dependency.available ? "Available" : "Missing"}</b></div>
                ))}
                {deps.length === 0 && <p className="muted">Checking installed dependencies…</p>}
              </div>
            </div>
          </section>
        )}
      </main>

      {message && (
        <div className="app-toast" role="status" aria-live="polite" aria-atomic="true">
          <span className="toast-indicator" aria-hidden="true" />
          <span className="app-toast-text">{message}</span>
          <button type="button" className="toast-dismiss" aria-label="Dismiss notification" onClick={() => setMessage("")}>×</button>
        </div>
      )}

      {editor && (
        <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && setEditor(null)}>
          <form className="modal" onSubmit={(e) => { e.preventDefault(); saveProfile(editor); }}>
            <div className="card-heading"><div><h2>{editor.id ? "Edit profile" : "New profile"}</h2></div><button type="button" className="icon-button" onClick={() => setEditor(null)}>×</button></div>
            <label>Name<input value={editor.name} onChange={(e) => setEditor({ ...editor, name: e.target.value })} /></label>
            <div className="form-row">
              <label>Engine<select value={editor.engine} onChange={(e) => setEditor({ ...editor, engine: e.target.value })}><option value="proxy">HTTP/SOCKS Proxy</option><option value="ssh">SSH</option><option value="tls">TLS</option><option value="singbox">sing-box</option><option value="xray">Xray</option><option value="wireguard">WireGuard</option><option value="tun">TUN/VPN</option></select></label>
              <label>Group<input value={editor.group} onChange={(e) => setEditor({ ...editor, group: e.target.value })} /></label>
            </div>
            <div className="form-row">
              <label>Server<input value={editor.server} onChange={(e) => setEditor({ ...editor, server: e.target.value })} placeholder="server.example.com" /></label>
              <label>Port<input type="number" min="1" max="65535" value={editor.port} onChange={(e) => setEditor({ ...editor, port: Number(e.target.value) })} /></label>
            </div>
            <label className="checkbox"><input type="checkbox" checked={editor.isDefault} onChange={(e) => setEditor({ ...editor, isDefault: e.target.checked })} /> Set as default profile</label>
            <div className="modal-actions"><button type="button" className="secondary" onClick={() => setEditor(null)}>Cancel</button><button type="submit" className="primary">Save Profile</button></div>
          </form>
        </div>
      )}

      {shareDialog && (
        <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && closeRtDialog()}>
          <form className="modal rt-share-modal" onSubmit={(event) => { event.preventDefault(); void submitRtDialog(); }}>
            <div className="card-heading">
              <div><h2>{shareDialog.mode === "export" ? "Create .rt file" : "Import .rt file"}</h2></div>
              <button type="button" className="icon-button" disabled={shareBusy} onClick={closeRtDialog}>×</button>
            </div>
            <p className="muted">
              {shareDialog.mode === "export"
                ? `Encrypt "${shareDialog.profile.name}" as a portable RustTunnel profile. Injector settings and any password are included inside the encrypted file. Share the passphrase separately.`
                : `Decrypt "${shareDialog.file.name}" and add it as a new profile. A fresh profile ID will be generated.`}
            </p>
            {shareDialog.mode === "export" && (
              <div className="rt-export-fields">
                <label>File name <span className="field-note">.rt is added automatically</span>
                  <input value={shareFileName} maxLength={128} onChange={(event) => setShareFileName(event.target.value)} required />
                </label>
                <label>Expiration date <span className="field-note">Optional · valid through this date</span>
                  <input type="date" min={localDateString()} value={shareExpiresOn} onChange={(event) => setShareExpiresOn(event.target.value)} />
                </label>
                <label className="rt-device-field">Restrict to installation ID <span className="field-note">Optional</span>
                  <input value={shareTargetDeviceId} maxLength={36} placeholder="Paste the recipient's ID from Settings" autoComplete="off" onChange={(event) => setShareTargetDeviceId(event.target.value)} />
                </label>
              </div>
            )}
            <label>Passphrase<input type="password" autoComplete="new-password" minLength={12} maxLength={256} value={sharePassphrase} onChange={(event) => { setSharePassphrase(event.target.value); setShareError(""); }} required /></label>
            {shareDialog.mode === "export" && <label>Confirm passphrase<input type="password" autoComplete="new-password" minLength={12} maxLength={256} value={sharePassphraseConfirm} onChange={(event) => { setSharePassphraseConfirm(event.target.value); setShareError(""); }} required /></label>}
            <div className="rt-share-note">
              {shareDialog.mode === "export"
                ? "Uses AES-256-GCM encryption. Expiry and installation-ID checks use this app's local clock and storage, so they are not tamper-proof. Installation IDs are app-generated, not hardware IDs."
                : "Expired or device-restricted files are rejected. Injector passwords remain in memory for this session; other settings are saved locally as JSON and may contain credentials."}
            </div>
            {shareError && <p className="rt-share-error" role="alert">{shareError}</p>}
            <div className="modal-actions">
              <button type="button" className="secondary" disabled={shareBusy} onClick={closeRtDialog}>Cancel</button>
              <button type="submit" className="primary" disabled={shareBusy}>{shareBusy ? "Working…" : shareDialog.mode === "export" ? "Encrypt and export" : "Decrypt and import"}</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

function Metric({ label, value, direction }: { label: string; value: string; direction?: "down" | "up" }) {
  return (
    <div className={`metric${direction ? ` metric-${direction}` : ""}`}>
      <span>{direction && <i aria-hidden="true">{direction === "down" ? "↓" : "↑"}</i>}{label}</span>
      <b>{value}</b>
    </div>
  );
}

export default App;
