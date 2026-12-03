import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { promisify } from "node:util";
import { inflateRawSync } from "node:zlib";
import type { MultimodalConfig } from "./config.js";
import { redactSecrets } from "./security.js";

const execFileAsync = promisify(execFile);

export const ALLOWED_PREVIEW_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);

const MAX_ZIP_ENTRIES = 1_000;
const MAX_ZIP_ENTRY_BYTES = 10 * 1024 * 1024; // 10 MB per entry
const MAX_ZIP_TOTAL_BYTES = 20 * 1024 * 1024; // 20 MB total uncompressed
const CLI_TIMEOUT_MS = 20_000;
const CLI_MAX_BUFFER = 10 * 1024 * 1024;
const VISION_TIMEOUT_MS = 30_000;
const MAX_VISION_IMAGE_BYTES = 10 * 1024 * 1024;
const MAX_PREVIEW_ENTRIES = 50;

export interface ImagePreviewEntry {
  path: string;
  mimeType: string;
  expiresAt: number;
}

export class ImagePreviewStore {
  private readonly entries = new Map<string, ImagePreviewEntry>();

  register(filePath: string, mimeType: string, ttlSeconds = 300): string | null {
    if (!ALLOWED_PREVIEW_MIMES.has(mimeType)) {
      return null;
    }
    const now = Date.now();
    this.pruneExpired(now);
    while (this.entries.size >= MAX_PREVIEW_ENTRIES) {
      const oldestKey = this.entries.keys().next().value;
      if (!oldestKey) break;
      this.entries.delete(oldestKey);
    }
    const token = randomBytes(24).toString("base64url");
    this.entries.set(token, {
      path: filePath,
      mimeType,
      expiresAt: now + Math.max(30, ttlSeconds) * 1000,
    });
    return token;
  }

  resolve(token: string): ImagePreviewEntry | null {
    const entry = this.entries.get(token);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(token);
      return null;
    }
    if (!ALLOWED_PREVIEW_MIMES.has(entry.mimeType)) {
      this.entries.delete(token);
      return null;
    }
    return entry;
  }

  private pruneExpired(now: number): void {
    for (const [k, v] of this.entries) {
      if (v.expiresAt <= now) {
        this.entries.delete(k);
      }
    }
  }
}

interface ZipEntryHeader {
  name: string;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

/**
 * Parses ZIP entries from the End of Central Directory (EOCD) to support
 * Data Descriptor (bit 3) and enforce strict anti-ZIP-bomb limits.
 */
export function extractZipEntries(zipBuf: Buffer, wantedNames?: ReadonlySet<string>): Map<string, Buffer> {
  const minEocdOffset = Math.max(0, zipBuf.length - 65_557);
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= minEocdOffset; i -= 1) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Invalid ZIP archive: End of Central Directory (EOCD) not found");
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP archive rejected: entry count (${totalEntries}) exceeds limit (${MAX_ZIP_ENTRIES})`);
  }
  if (cdOffset + cdSize > zipBuf.length) {
    throw new Error("Invalid ZIP archive: Central Directory out of bounds");
  }

  const headers: ZipEntryHeader[] = [];
  let ptr = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (ptr + 46 > zipBuf.length || zipBuf.readUInt32LE(ptr) !== 0x02014b50) {
      throw new Error("Invalid ZIP archive: corrupt Central Directory header");
    }
    const method = zipBuf.readUInt16LE(ptr + 10);
    const compressedSize = zipBuf.readUInt32LE(ptr + 20);
    const uncompressedSize = zipBuf.readUInt32LE(ptr + 24);
    const nameLen = zipBuf.readUInt16LE(ptr + 28);
    const extraLen = zipBuf.readUInt16LE(ptr + 30);
    const commentLen = zipBuf.readUInt16LE(ptr + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(ptr + 42);
    const name = zipBuf.subarray(ptr + 46, ptr + 46 + nameLen).toString("utf8");

    ptr += 46 + nameLen + extraLen + commentLen;
    if (wantedNames && !wantedNames.has(name)) continue;

    if (uncompressedSize > MAX_ZIP_ENTRY_BYTES) {
      throw new Error(`ZIP bomb guard: entry "${name}" declares ${uncompressedSize} bytes (> 10 MB limit)`);
    }
    headers.push({ name, method, compressedSize, uncompressedSize, localHeaderOffset });
  }

  const out = new Map<string, Buffer>();
  let totalInflated = 0;

  for (const h of headers) {
    const loc = h.localHeaderOffset;
    if (loc + 30 > zipBuf.length || zipBuf.readUInt32LE(loc) !== 0x04034b50) {
      throw new Error(`Invalid ZIP archive: bad local header for "${h.name}"`);
    }
    const localNameLen = zipBuf.readUInt16LE(loc + 26);
    const localExtraLen = zipBuf.readUInt16LE(loc + 28);
    const dataStart = loc + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + h.compressedSize;
    if (dataEnd > zipBuf.length) {
      throw new Error(`Invalid ZIP archive: entry "${h.name}" data out of bounds`);
    }
    const slice = zipBuf.subarray(dataStart, dataEnd);

    let rawEntry: Buffer;
    if (h.method === 0) {
      if (slice.length > MAX_ZIP_ENTRY_BYTES) {
        throw new Error(`ZIP bomb guard: stored entry "${h.name}" exceeds 10 MB limit`);
      }
      rawEntry = Buffer.from(slice);
    } else if (h.method === 8) {
      try {
        rawEntry = inflateRawSync(slice, { maxOutputLength: MAX_ZIP_ENTRY_BYTES });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`ZIP bomb guard: inflate failed for "${h.name}" (${msg})`);
      }
    } else {
      continue;
    }

    totalInflated += rawEntry.length;
    if (totalInflated > MAX_ZIP_TOTAL_BYTES) {
      throw new Error(`ZIP bomb guard: total uncompressed size exceeds 20 MB limit`);
    }
    out.set(h.name, rawEntry);
  }

  return out;
}

function decodeXmlEntities(xml: string): string {
  return xml
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&#(\d+);/g, (_m, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => String.fromCodePoint(Number.parseInt(h, 16)));
}

export function extractDocxText(zipBuf: Buffer): string {
  const entries = extractZipEntries(zipBuf, new Set(["word/document.xml"]));
  const docXml = entries.get("word/document.xml")?.toString("utf8");
  if (!docXml) {
    throw new Error("DOCX archive missing word/document.xml");
  }
  const withBreaks = docXml
    .replace(/<w:tab\b[^>]*\/>/g, "\t")
    .replace(/<w:br\b[^>]*\/>/g, "\n")
    .replace(/<\/w:p>/g, "\n");
  const text = decodeXmlEntities(withBreaks.replace(/<[^>]+>/g, ""));
  return text
    .split("\n")
    .map((l) => l.trimEnd())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function extractXlsxText(zipBuf: Buffer): string {
  const baseEntries = extractZipEntries(zipBuf);
  const sharedStringsXml = baseEntries.get("xl/sharedStrings.xml")?.toString("utf8");
  const sharedStrings: string[] = [];
  if (sharedStringsXml) {
    for (const siMatch of sharedStringsXml.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/g)) {
      const inner = siMatch[1] ?? "";
      const pieces = [...inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)].map((m) => decodeXmlEntities(m[1] ?? ""));
      sharedStrings.push(pieces.join(""));
    }
  }

  const sheetNames = [...baseEntries.keys()]
    .filter((name) => /^xl\/worksheets\/sheet\d+\.xml$/.test(name))
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));

  if (sheetNames.length === 0) {
    throw new Error("XLSX archive contains no worksheets");
  }

  const sections: string[] = [];
  for (const sheetPath of sheetNames) {
    const xml = baseEntries.get(sheetPath)!.toString("utf8");
    const rows: string[] = [];
    for (const rowMatch of xml.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/g)) {
      const rowCells: string[] = [];
      for (const cellMatch of rowMatch[1]!.matchAll(/<c\b([^>]*)>([\s\S]*?)<\/c>/g)) {
        const attrs = cellMatch[1] ?? "";
        const body = cellMatch[2] ?? "";
        const typeMatch = attrs.match(/\bt="([^"]+)"/);
        const cellType = typeMatch?.[1] ?? "";

        let val = "";
        if (cellType === "inlineStr") {
          val = [...body.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)]
            .map((m) => decodeXmlEntities(m[1] ?? ""))
            .join("");
        } else {
          const vMatch = body.match(/<v\b[^>]*>([\s\S]*?)<\/v>/);
          const rawVal = vMatch ? decodeXmlEntities(vMatch[1] ?? "") : "";
          if (cellType === "s") {
            const idx = Number(rawVal);
            val = Number.isInteger(idx) && idx >= 0 && idx < sharedStrings.length ? sharedStrings[idx]! : rawVal;
          } else {
            val = rawVal;
          }
        }
        rowCells.push(val);
      }
      if (rowCells.some((c) => c.length > 0)) {
        rows.push(rowCells.join("\t"));
      }
    }
    sections.push(`--- ${sheetPath} ---\n${rows.join("\n")}`);
  }
  return sections.join("\n\n").trim();
}

export interface ImageHeaderMetadata {
  format: string;
  width?: number;
  height?: number;
  bytes: number;
}

export function parseImageHeader(buf: Buffer, mimeType: string): ImageHeaderMetadata {
  const bytes = buf.length;
  if (mimeType === "image/png" && buf.length >= 24 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return {
      format: "PNG",
      width: buf.readUInt32BE(16),
      height: buf.readUInt32BE(20),
      bytes,
    };
  }
  if (mimeType === "image/gif" && buf.length >= 10) {
    return {
      format: "GIF",
      width: buf.readUInt16LE(6),
      height: buf.readUInt16LE(8),
      bytes,
    };
  }
  if (mimeType === "image/jpeg" && buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 < buf.length) {
      if (buf[offset] !== 0xff) break;
      const marker = buf[offset + 1]!;
      if (marker === 0xd9 || marker === 0xda) break;
      const segLen = buf.readUInt16BE(offset + 2);
      if (segLen < 2 || offset + 2 + segLen > buf.length) break;
      if ((marker >= 0xc0 && marker <= 0xc3) || (marker >= 0xc5 && marker <= 0xc7)) {
        if (offset + 9 <= buf.length) {
          return {
            format: "JPEG",
            height: buf.readUInt16BE(offset + 5),
            width: buf.readUInt16BE(offset + 7),
            bytes,
          };
        }
      }
      offset += 2 + segLen;
    }
    return { format: "JPEG", bytes };
  }
  if (mimeType === "image/webp" && buf.length >= 30) {
    const chunk = buf.subarray(12, 16).toString("ascii");
    if (chunk === "VP8X" && buf.length >= 30) {
      const width = 1 + (buf[24]! | (buf[25]! << 8) | (buf[26]! << 16));
      const height = 1 + (buf[27]! | (buf[28]! << 8) | (buf[29]! << 16));
      return { format: "WebP", width, height, bytes };
    }
    return { format: "WebP", bytes };
  }
  return { format: mimeType, bytes };
}

export async function extractPdfTextWithCli(filePath: string): Promise<string> {
  try {
    const { stdout } = await execFileAsync("pdftotext", ["-layout", filePath, "-"], {
      encoding: "utf8",
      timeout: CLI_TIMEOUT_MS,
      maxBuffer: CLI_MAX_BUFFER,
      windowsHide: true,
    });
    const pages = stdout.split("\f");
    const nonEmptyPages = pages
      .map((p, i) => ({ page: i + 1, text: p.trim() }))
      .filter((p) => p.text.length > 0);
    if (nonEmptyPages.length === 0) {
      return "[PDF extracted 0 characters of text (scanned/image-only PDF)]";
    }
    return nonEmptyPages
      .map((p) => `--- Page ${p.page} ---\n${p.text}`)
      .join("\n\n");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return "[Degraded fallback: `pdftotext` CLI is not installed on this host. Install poppler-utils (or poppler) to enable local PDF text extraction.]";
    }
    const msg = err instanceof Error ? err.message : String(err);
    return `[PDF extraction failed: ${redactSecrets(msg)}]`;
  }
}

async function extractOcrWithTesseract(filePath: string): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync("tesseract", [filePath, "stdout"], {
      encoding: "utf8",
      timeout: CLI_TIMEOUT_MS,
      maxBuffer: CLI_MAX_BUFFER,
      windowsHide: true,
    });
    const cleaned = stdout.trim();
    return cleaned.length > 0 ? cleaned : null;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return null;
    }
    return null;
  }
}

async function callVisionApiSummary(
  filePath: string,
  mimeType: string,
  config: MultimodalConfig["visionApi"],
): Promise<string | null> {
  if (!config.enabled || !config.endpoint || !config.apiKey) return null;
  const raw = readFileSync(filePath);
  if (raw.length > MAX_VISION_IMAGE_BYTES) {
    return `[Vision API skipped: image size ${raw.length} bytes exceeds 10 MB limit]`;
  }

  const dataUrl = `data:${mimeType};base64,${raw.toString("base64")}`;
  try {
    const resp = await fetch(config.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.apiKey}`,
      },
      body: JSON.stringify({
        model: config.model || "gpt-4o-mini",
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: "Provide a concise, accurate description and transcribe any visible text in this image." },
              { type: "image_url", image_url: { url: dataUrl } },
            ],
          },
        ],
        max_tokens: 600,
      }),
      signal: AbortSignal.timeout(VISION_TIMEOUT_MS),
    });
    if (!resp.ok) {
      return `[Vision API error: HTTP ${resp.status}]`;
    }
    const json = (await resp.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = json.choices?.[0]?.message?.content?.trim();
    return text || null;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return `[Vision API request failed: ${redactSecrets(msg)}]`;
  }
}

export async function renderMultimodalTextFallback(
  filePath: string,
  mimeType: string,
  rawBuf: Buffer,
  options: {
    multimodal?: MultimodalConfig;
    previewStore?: ImagePreviewStore;
  },
): Promise<string | null> {
  if (mimeType === "application/pdf") {
    const text = await extractPdfTextWithCli(filePath);
    return redactSecrets(text);
  }

  if (mimeType === "application/vnd.openxmlformats-officedocument.wordprocessingml.document") {
    const text = extractDocxText(rawBuf);
    return redactSecrets(text);
  }

  if (mimeType === "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") {
    const text = extractXlsxText(rawBuf);
    return redactSecrets(text);
  }

  if (ALLOWED_PREVIEW_MIMES.has(mimeType)) {
    const meta = parseImageHeader(rawBuf, mimeType);
    const lines = [
      `[Image Metadata: format=${meta.format}${meta.width && meta.height ? `, dimensions=${meta.width}x${meta.height}` : ""}, size=${meta.bytes} bytes]`,
    ];

    if (options.previewStore) {
      const ttl = options.multimodal?.previewTtlSeconds ?? 300;
      const token = options.previewStore.register(filePath, mimeType, ttl);
      if (token) {
        lines.push(`Preview URL: /web/preview/${token} (expires in ${ttl}s; requires /web/ owner session)`);
      }
    }

    if (options.multimodal?.ocrEnabled !== false) {
      const ocrText = await extractOcrWithTesseract(filePath);
      if (ocrText) {
        lines.push(`--- OCR (tesseract) ---\n${ocrText}`);
      }
    }

    if (options.multimodal?.visionApi?.enabled) {
      const summary = await callVisionApiSummary(filePath, mimeType, options.multimodal.visionApi);
      if (summary) {
        lines.push(`--- Vision Summary ---\n${summary}`);
      }
    }

    return redactSecrets(lines.join("\n\n"));
  }

  return null;
}
