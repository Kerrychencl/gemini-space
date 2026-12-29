import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { userInfo } from "node:os";
import { basename, extname } from "node:path";
import { inflateSync } from "node:zlib";
import { redactSecrets } from "./security.js";

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_PNG_DECOMPRESSED_BYTES = 32 * 1024 * 1024;
const MAX_SAMPLE_COLS = 160;
const MAX_SAMPLE_ROWS = 90;
const DEFAULT_TTL_SECONDS = 1800;
const DEFAULT_MAX_ITEMS = 64;

const TOKEN_RE = /^([0-9a-f]{32})\.([0-9a-f]{64})$/;
const WINDOWS_USER_PATH_RE = /[a-z]:\\users\\[^\s"'<>]+/i;
const UNIX_HOME_PATH_RE = /(?:^|[\s"'(=])\/(?:home|Users)\/[^\s"'<>]+/;
const REDACTED_MARKER_PREFIX = `${"["}REDACTED:`;

export interface PreviewVisualAudit {
  width: number;
  height: number;
  avgLuminance: number | null;
  darkPixelRatio: number | null;
  lightPixelRatio: number | null;
  layoutWarnings: string[];
  privacyWarnings: string[];
  summary: string;
}

export interface PreviewDomAudit {
  scrollWidth: number;
  clientWidth: number;
  scrollHeight: number;
  clientHeight: number;
  horizontalOverflowPx: number;
  brokenImages: number;
  clippedInteractiveCount: number;
  warnings: string[];
}

export interface PreviewMediaItem {
  id: string;
  filePath: string;
  fileName: string;
  mimeType: string;
  bytes: number;
  width?: number;
  height?: number;
  title: string;
  createdAt: string;
  expiresAt: number;
  visualAudit?: PreviewVisualAudit;
  domAudit?: PreviewDomAudit;
}

export interface PreviewMediaStoreOptions {
  signingSecret: string;
  ttlSeconds?: number;
  maxItems?: number;
}

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

export function analyzePngLuminance(
  pngBuffer: Buffer,
): {
  width: number;
  height: number;
  avgLuminance: number;
  darkPixelRatio: number;
  lightPixelRatio: number;
} | null {
  try {
    if (!Buffer.isBuffer(pngBuffer) || pngBuffer.length < 33) return null;
    if (!pngBuffer.subarray(0, 8).equals(PNG_SIGNATURE)) return null;

    let offset = 8;
    let width = 0;
    let height = 0;
    let bitDepth = 0;
    let colorType = -1;
    let compression = -1;
    let filterMethod = -1;
    let interlace = -1;
    let sawIhdr = false;
    const idatChunks: Buffer[] = [];

    while (offset + 12 <= pngBuffer.length) {
      const length = pngBuffer.readUInt32BE(offset);
      const type = pngBuffer.toString("ascii", offset + 4, offset + 8);
      const dataStart = offset + 8;
      const dataEnd = dataStart + length;
      if (dataEnd + 4 > pngBuffer.length) return null;

      if (type === "IHDR") {
        if (length < 13) return null;
        width = pngBuffer.readUInt32BE(dataStart);
        height = pngBuffer.readUInt32BE(dataStart + 4);
        bitDepth = pngBuffer[dataStart + 8]!;
        colorType = pngBuffer[dataStart + 9]!;
        compression = pngBuffer[dataStart + 10]!;
        filterMethod = pngBuffer[dataStart + 11]!;
        interlace = pngBuffer[dataStart + 12]!;
        sawIhdr = true;
      } else if (type === "IDAT") {
        idatChunks.push(pngBuffer.subarray(dataStart, dataEnd));
      } else if (type === "IEND") {
        break;
      }

      offset = dataEnd + 4;
    }

    if (!sawIhdr || idatChunks.length === 0) return null;
    if (width <= 0 || height <= 0) return null;
    if (bitDepth !== 8 || compression !== 0 || filterMethod !== 0 || interlace !== 0) {
      return null;
    }

    let bpp: number;
    switch (colorType) {
      case 0:
        bpp = 1; // Gray
        break;
      case 2:
        bpp = 3; // RGB
        break;
      case 4:
        bpp = 2; // GrayA
        break;
      case 6:
        bpp = 4; // RGBA
        break;
      default:
        return null;
    }

    const stride = width * bpp;
    const expectedRawBytes = height * (1 + stride);
    if (!Number.isSafeInteger(expectedRawBytes) || expectedRawBytes > MAX_PNG_DECOMPRESSED_BYTES) {
      return null;
    }

    const compressed = idatChunks.length === 1 ? idatChunks[0]! : Buffer.concat(idatChunks);
    const raw = inflateSync(compressed, { maxOutputLength: MAX_PNG_DECOMPRESSED_BYTES });
    if (raw.length < expectedRawBytes) return null;

    let prevRow = new Uint8Array(stride);
    let currRow = new Uint8Array(stride);

    const stepX = Math.max(1, Math.ceil(width / MAX_SAMPLE_COLS));
    const stepY = Math.max(1, Math.ceil(height / MAX_SAMPLE_ROWS));

    let lumSum = 0;
    let darkCount = 0;
    let lightCount = 0;
    let sampleCount = 0;

    for (let y = 0; y < height; y++) {
      const rowOffset = y * (1 + stride);
      const filterType = raw[rowOffset]!;
      const srcOffset = rowOffset + 1;

      switch (filterType) {
        case 0: {
          for (let i = 0; i < stride; i++) {
            currRow[i] = raw[srcOffset + i]!;
          }
          break;
        }
        case 1: {
          for (let i = 0; i < stride; i++) {
            const a = i >= bpp ? currRow[i - bpp]! : 0;
            currRow[i] = (raw[srcOffset + i]! + a) & 0xff;
          }
          break;
        }
        case 2: {
          for (let i = 0; i < stride; i++) {
            const b = prevRow[i]!;
            currRow[i] = (raw[srcOffset + i]! + b) & 0xff;
          }
          break;
        }
        case 3: {
          for (let i = 0; i < stride; i++) {
            const a = i >= bpp ? currRow[i - bpp]! : 0;
            const b = prevRow[i]!;
            currRow[i] = (raw[srcOffset + i]! + ((a + b) >> 1)) & 0xff;
          }
          break;
        }
        case 4: {
          for (let i = 0; i < stride; i++) {
            const a = i >= bpp ? currRow[i - bpp]! : 0;
            const b = prevRow[i]!;
            const c = i >= bpp ? prevRow[i - bpp]! : 0;
            currRow[i] = (raw[srcOffset + i]! + paethPredictor(a, b, c)) & 0xff;
          }
          break;
        }
        default:
          return null;
      }

      if (y % stepY === 0) {
        for (let x = 0; x < width; x += stepX) {
          const px = x * bpp;
          let lum: number;
          if (colorType === 0 || colorType === 4) {
            lum = currRow[px]!;
          } else {
            const r = currRow[px]!;
            const g = currRow[px + 1]!;
            const b = currRow[px + 2]!;
            lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
          }
          lumSum += lum;
          if (lum < 36) darkCount++;
          if (lum > 220) lightCount++;
          sampleCount++;
        }
      }

      const swap = prevRow;
      prevRow = currRow;
      currRow = swap;
    }

    if (sampleCount === 0) return null;

    return {
      width,
      height,
      avgLuminance: lumSum / sampleCount,
      darkPixelRatio: darkCount / sampleCount,
      lightPixelRatio: lightCount / sampleCount,
    };
  } catch {
    return null;
  }
}

function getSafeUsername(): string {
  try {
    return userInfo().username ?? "";
  } catch {
    return "";
  }
}

export function auditPreviewVisual(input: {
  pngBuffer?: Buffer;
  visibleText?: string;
  domAudit?: PreviewDomAudit;
  username?: string;
}): PreviewVisualAudit {
  const lum = input.pngBuffer ? analyzePngLuminance(input.pngBuffer) : null;
  const layoutWarnings: string[] = [];
  const privacyWarnings: string[] = [];

  if (lum) {
    if (lum.darkPixelRatio >= 0.88) {
      layoutWarnings.push("mostly_dark_screen");
    }
    if (lum.lightPixelRatio >= 0.985) {
      layoutWarnings.push("mostly_blank_white_screen");
    }
  }

  if (input.domAudit) {
    if (input.domAudit.horizontalOverflowPx > 0) {
      layoutWarnings.push(`horizontal_overflow (${input.domAudit.horizontalOverflowPx}px)`);
    }
    if (input.domAudit.brokenImages > 0) {
      layoutWarnings.push(`broken_images (${input.domAudit.brokenImages})`);
    }
    if (input.domAudit.clippedInteractiveCount > 0) {
      layoutWarnings.push(`clipped_interactive_elements (${input.domAudit.clippedInteractiveCount})`);
    }
  }

  if (typeof input.visibleText === "string" && input.visibleText.length > 0) {
    const text = input.visibleText;
    const username = (input.username ?? getSafeUsername()).trim();
    if (username.length >= 4 && text.toLowerCase().includes(username.toLowerCase())) {
      privacyWarnings.push("local_username_leak: visible text contains local username");
    }
    if (WINDOWS_USER_PATH_RE.test(text)) {
      privacyWarnings.push("windows_user_path_leak: visible text contains Windows user profile path");
    }
    if (UNIX_HOME_PATH_RE.test(text)) {
      privacyWarnings.push("unix_home_path_leak: visible text contains Unix home path");
    }
    const redactedText = redactSecrets(text, "output");
    if (text.includes(REDACTED_MARKER_PREFIX) || redactedText !== text) {
      privacyWarnings.push("secret_or_redacted_marker_detected: visible text contains sensitive or redacted marker");
    }
  }

  const safeLayoutWarnings = layoutWarnings.map((w) => redactSecrets(w, "output"));
  const safePrivacyWarnings = privacyWarnings.map((w) => redactSecrets(w, "output"));

  const width = lum?.width ?? input.domAudit?.clientWidth ?? 0;
  const height = lum?.height ?? input.domAudit?.clientHeight ?? 0;

  const summaryParts: string[] = [];
  if (width > 0 && height > 0) {
    summaryParts.push(`${width}x${height}`);
  }
  if (lum) {
    summaryParts.push(`avgLum=${lum.avgLuminance.toFixed(1)}`);
  }
  if (safeLayoutWarnings.length > 0) {
    summaryParts.push(`layout=${safeLayoutWarnings.join(", ")}`);
  }
  if (safePrivacyWarnings.length > 0) {
    summaryParts.push(`privacy=${safePrivacyWarnings.join(", ")}`);
  }
  if (safeLayoutWarnings.length === 0 && safePrivacyWarnings.length === 0) {
    summaryParts.push("ok");
  }

  return {
    width,
    height,
    avgLuminance: lum ? lum.avgLuminance : null,
    darkPixelRatio: lum ? lum.darkPixelRatio : null,
    lightPixelRatio: lum ? lum.lightPixelRatio : null,
    layoutWarnings: safeLayoutWarnings,
    privacyWarnings: safePrivacyWarnings,
    summary: redactSecrets(summaryParts.join(" | "), "output"),
  };
}

function guessMimeType(filePath: string): string {
  switch (extname(filePath).toLowerCase()) {
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".webp":
      return "image/webp";
    case ".gif":
      return "image/gif";
    case ".svg":
      return "image/svg+xml";
    default:
      return "application/octet-stream";
  }
}

function cloneVisualAudit(audit: PreviewVisualAudit): PreviewVisualAudit {
  return {
    ...audit,
    layoutWarnings: [...audit.layoutWarnings],
    privacyWarnings: [...audit.privacyWarnings],
  };
}

function cloneDomAudit(audit: PreviewDomAudit): PreviewDomAudit {
  return {
    ...audit,
    warnings: [...audit.warnings],
  };
}

function cloneMediaItem(item: PreviewMediaItem): PreviewMediaItem {
  const cloned: PreviewMediaItem = {
    id: item.id,
    filePath: item.filePath,
    fileName: item.fileName,
    mimeType: item.mimeType,
    bytes: item.bytes,
    title: item.title,
    createdAt: item.createdAt,
    expiresAt: item.expiresAt,
  };
  if (item.width !== undefined) cloned.width = item.width;
  if (item.height !== undefined) cloned.height = item.height;
  if (item.visualAudit !== undefined) cloned.visualAudit = cloneVisualAudit(item.visualAudit);
  if (item.domAudit !== undefined) cloned.domAudit = cloneDomAudit(item.domAudit);
  return cloned;
}

export class PreviewMediaStore {
  private readonly signingSecret: string;
  private readonly ttlSeconds: number;
  private readonly maxItems: number;
  private readonly items = new Map<string, { item: PreviewMediaItem; signedToken: string }>();

  constructor(options: PreviewMediaStoreOptions) {
    if (!options.signingSecret) {
      throw new Error("PreviewMediaStore requires a non-empty signingSecret.");
    }
    this.signingSecret = options.signingSecret;
    this.ttlSeconds =
      options.ttlSeconds !== undefined && Number.isFinite(options.ttlSeconds) && options.ttlSeconds > 0
        ? options.ttlSeconds
        : DEFAULT_TTL_SECONDS;
    this.maxItems =
      options.maxItems !== undefined && Number.isFinite(options.maxItems) && options.maxItems >= 1
        ? Math.floor(options.maxItems)
        : DEFAULT_MAX_ITEMS;
  }

  private signId(id: string): string {
    return createHmac("sha256", this.signingSecret).update(id).digest("hex");
  }

  private pruneExpired(now = Date.now()): void {
    for (const [id, entry] of this.items) {
      if (entry.item.expiresAt <= now) {
        this.items.delete(id);
      }
    }
  }

  register(input: {
    filePath: string;
    title?: string;
    width?: number;
    height?: number;
    visualAudit?: PreviewVisualAudit;
    domAudit?: PreviewDomAudit;
  }): { item: PreviewMediaItem; signedToken: string } {
    const now = Date.now();
    this.pruneExpired(now);

    const id = randomBytes(16).toString("hex");
    const sig = this.signId(id);
    const signedToken = `${id}.${sig}`;
    const fileName = basename(input.filePath);

    let bytes = 0;
    try {
      bytes = statSync(input.filePath).size;
    } catch {
      bytes = 0;
    }

    const item: PreviewMediaItem = {
      id,
      filePath: input.filePath,
      fileName,
      mimeType: guessMimeType(input.filePath),
      bytes,
      title: redactSecrets((input.title ?? fileName).trim() || fileName, "output"),
      createdAt: new Date(now).toISOString(),
      expiresAt: now + Math.round(this.ttlSeconds * 1000),
    };
    if (input.width !== undefined) item.width = input.width;
    if (input.height !== undefined) item.height = input.height;
    if (input.visualAudit !== undefined) item.visualAudit = cloneVisualAudit(input.visualAudit);
    if (input.domAudit !== undefined) item.domAudit = cloneDomAudit(input.domAudit);

    this.items.set(id, { item, signedToken });

    while (this.items.size > this.maxItems) {
      const oldestKey = this.items.keys().next().value;
      if (oldestKey === undefined) break;
      this.items.delete(oldestKey);
    }

    return { item: cloneMediaItem(item), signedToken };
  }

  verifyAndResolve(signedToken: string): PreviewMediaItem | null {
    if (typeof signedToken !== "string") return null;
    const match = TOKEN_RE.exec(signedToken);
    if (!match) return null;

    const id = match[1]!;
    const providedSig = match[2]!;
    const expectedSig = this.signId(id);

    const providedBuf = Buffer.from(providedSig, "hex");
    const expectedBuf = Buffer.from(expectedSig, "hex");
    if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
      return null;
    }

    const entry = this.items.get(id);
    if (!entry) return null;

    if (entry.item.expiresAt <= Date.now()) {
      this.items.delete(id);
      return null;
    }

    if (!existsSync(entry.item.filePath)) {
      this.items.delete(id);
      return null;
    }

    return cloneMediaItem(entry.item);
  }

  listActive(limit = this.maxItems): Array<PreviewMediaItem & { signedToken: string }> {
    this.pruneExpired();
    const max = Math.max(0, Math.floor(limit));
    if (max === 0) return [];
    const entries = [...this.items.values()].slice(-max).reverse();
    return entries.map((entry) => ({
      ...cloneMediaItem(entry.item),
      signedToken: entry.signedToken,
    }));
  }

  delete(id: string): boolean {
    return this.items.delete(id);
  }

  clear(): void {
    this.items.clear();
  }
}
