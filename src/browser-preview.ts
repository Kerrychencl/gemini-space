import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import {
  BrowserEgressProxy,
  DEFAULT_BLOCKED_BROWSER_HOSTS,
  evaluateBrowserUrl,
  type BrowserEgressPolicy,
  type DnsResolver,
} from "./browser-egress-proxy.js";
import type { BrowserConfig } from "./config.js";
import { parseImageHeader } from "./multimodal.js";
import {
  auditPreviewVisual,
  type PreviewDomAudit,
  type PreviewMediaStore,
  type PreviewVisualAudit,
} from "./preview-media-store.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";

export const MAX_PREVIEW_STEPS = 10;
export const MAX_PREVIEW_CONSOLE_ITEMS = 30;
export const MAX_PREVIEW_FAILED_REQUESTS = 30;
export const MAX_PREVIEW_TEXT_CHARS = 16_000;
const DEFAULT_VIEWPORT_WIDTH = 1280;
const DEFAULT_VIEWPORT_HEIGHT = 800;

export interface PreviewWebStep {
  Type: "click" | "fill" | "press" | "wait";
  Selector?: string;
  Value?: string;
  TimeoutMs?: number;
}

export interface PreviewWebArgs {
  Action?: "inspect" | "close";
  Url?: string;
  WaitUntil?: "load" | "domcontentloaded" | "networkidle";
  WaitForSelector?: string;
  Viewport?: { Width?: number; Height?: number };
  Steps?: PreviewWebStep[];
  ScreenshotPath?: string;
  FullPage?: boolean;
  MaxTextChars?: number;
  Workspace?: string;
}

export interface PreviewWebExecutionContext {
  policy?: PathGuardPolicy;
  readOnlyScreenshotBlockedReason?: string | null;
  withFileWriteLock?: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
  onBeforeWrite?: (safePath: string) => void;
  previewMediaStore?: PreviewMediaStore;
  publicBaseUrl?: string;
}

interface PlaywrightModuleLike {
  chromium: {
    launch(options: Record<string, unknown>): Promise<PlaywrightBrowserLike>;
  };
}

interface PlaywrightBrowserLike {
  isConnected?: () => boolean;
  newContext(options: Record<string, unknown>): Promise<PlaywrightContextLike>;
  close(): Promise<void>;
}

interface PlaywrightContextLike {
  route(url: string, handler: (route: PlaywrightRouteLike) => Promise<void> | void): Promise<void>;
  newPage(): Promise<PlaywrightPageLike>;
  close(): Promise<void>;
}

interface PlaywrightRouteLike {
  request(): { url(): string };
  continue(): Promise<void>;
  abort(errorCode?: string): Promise<void>;
}

interface PlaywrightPageLike {
  on(event: string, listener: (...args: unknown[]) => void): void;
  goto(url: string, options?: Record<string, unknown>): Promise<{ status?: () => number } | null>;
  waitForSelector(selector: string, options?: Record<string, unknown>): Promise<unknown>;
  click(selector: string, options?: Record<string, unknown>): Promise<void>;
  fill(selector: string, value: string, options?: Record<string, unknown>): Promise<void>;
  press(selector: string, key: string, options?: Record<string, unknown>): Promise<void>;
  waitForTimeout(ms: number): Promise<void>;
  url(): string;
  title(): Promise<string>;
  evaluate<T>(fn: () => T): Promise<T>;
  screenshot(options?: Record<string, unknown>): Promise<Buffer>;
  close(): Promise<void>;
}

/**
 * Scans `PLAYWRIGHT_BROWSERS_PATH` (and `/ms-playwright`) for pre-installed
 * Chromium or headless-shell binaries so containerized setups work seamlessly
 * even when playwright-core minor revisions drift slightly.
 */
export function resolveChromiumExecutablePath(configuredPath?: string | null): string | undefined {
  if (configuredPath && configuredPath.trim().length > 0) {
    if (!existsSync(configuredPath.trim())) {
      throw new AgyToolExecutionError(
        `Configured browser.executablePath does not exist: "${configuredPath.trim()}"`,
      );
    }
    return configuredPath.trim();
  }

  const candidateRoots = Array.from(
    new Set(
      [
        process.env.PLAYWRIGHT_BROWSERS_PATH?.trim(),
        "/ms-playwright",
      ].filter((v): v is string => Boolean(v)),
    ),
  );

  const relativeBinaries = [
    ["chrome-headless-shell-linux64", "chrome-headless-shell"],
    ["chrome-headless-shell-linux", "chrome-headless-shell"],
    ["chrome-linux64", "chrome"],
    ["chrome-linux", "chrome"],
    ["chrome-win64", "chrome.exe"],
    ["chrome-win", "chrome.exe"],
    ["chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"],
    ["chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"],
  ];

  for (const root of candidateRoots) {
    if (!existsSync(root)) continue;
    let dirs: string[];
    try {
      dirs = readdirSync(root);
    } catch {
      continue;
    }

    // Prefer chromium_headless_shell-* first, then chromium-*, highest revision first
    const matched = dirs
      .filter((d) => /^chromium(?:_headless_shell)?-\d+$/i.test(d))
      .sort((a, b) => {
        const aShell = a.startsWith("chromium_headless_shell-") ? 0 : 1;
        const bShell = b.startsWith("chromium_headless_shell-") ? 0 : 1;
        if (aShell !== bShell) return aShell - bShell;
        const aRev = Number(a.split("-").pop() ?? 0);
        const bRev = Number(b.split("-").pop() ?? 0);
        return bRev - aRev;
      });

    for (const dir of matched) {
      for (const rel of relativeBinaries) {
        const full = join(root, dir, ...rel);
        if (existsSync(full)) {
          return full;
        }
      }
    }
  }

  return undefined;
}

async function defaultLoadPlaywright(): Promise<PlaywrightModuleLike> {
  const candidates = ["playwright-core", "playwright"];
  let lastErr: unknown;
  for (const modName of candidates) {
    try {
      const mod = (await import(modName)) as unknown as PlaywrightModuleLike & { default?: PlaywrightModuleLike };
      const resolved = mod.chromium ? mod : mod.default;
      if (resolved?.chromium?.launch) {
        return resolved;
      }
    } catch (err) {
      lastErr = err;
    }
  }
  const detail = lastErr instanceof Error ? lastErr.message : String(lastErr ?? "module not found");
  throw new AgyToolExecutionError(
    `preview_web unavailable: neither "playwright-core" nor "playwright" is installed in this runtime (${detail}). Install playwright-core and Chromium (e.g. \`pnpm add -O playwright-core && npx playwright install chromium\`) to enable headless browser previews.`,
  );
}

function redactUrlForSummary(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    for (const [key, val] of parsed.searchParams.entries()) {
      if (/^(token|key|api[_-]?key|secret|password|auth|access[_-]?token|session)$/i.test(key)) {
        parsed.searchParams.set(key, "[REDACTED:URL_PARAM]");
      } else {
        const scrubbed = redactSecrets(val);
        if (scrubbed !== val) {
          parsed.searchParams.set(key, scrubbed);
        }
      }
    }
    return redactSecrets(parsed.toString());
  } catch {
    return redactSecrets(rawUrl);
  }
}

export class BrowserPreviewManager {
  private proxy: BrowserEgressProxy | undefined;
  private browser: PlaywrightBrowserLike | undefined;
  private idleTimer: NodeJS.Timeout | undefined;
  private readonly selfServerPorts = new Set<number>();
  private readonly loadPlaywrightFn: () => Promise<PlaywrightModuleLike>;
  private readonly dnsResolver: DnsResolver | undefined;
  private closing = false;

  constructor(
    private readonly config: BrowserConfig,
    options?: {
      selfServerPort?: number;
      loadPlaywright?: () => Promise<PlaywrightModuleLike>;
      dnsResolver?: DnsResolver;
    },
  ) {
    if (options?.selfServerPort && options.selfServerPort > 0) {
      this.selfServerPorts.add(options.selfServerPort);
    }
    this.loadPlaywrightFn = options?.loadPlaywright ?? defaultLoadPlaywright;
    this.dnsResolver = options?.dnsResolver;
  }

  setSelfServerPort(port: number): void {
    if (Number.isInteger(port) && port > 0 && port <= 65_535) {
      this.selfServerPorts.add(port);
    }
  }

  getEgressPolicy(): BrowserEgressPolicy {
    return {
      allowedLoopbackPorts: this.config.allowedLoopbackPorts,
      blockedHosts: this.config.blockedHosts.length > 0
        ? this.config.blockedHosts
        : [...DEFAULT_BLOCKED_BROWSER_HOSTS],
      selfServerPorts: [...this.selfServerPorts],
    };
  }

  isRunning(): boolean {
    return Boolean(this.browser || this.proxy);
  }

  private scheduleIdleClose(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
    const ms = Math.max(5_000, this.config.idleCloseMs);
    this.idleTimer = setTimeout(() => {
      void this.close();
    }, ms);
    this.idleTimer.unref();
  }

  private async ensureBrowser(): Promise<PlaywrightBrowserLike> {
    if (this.closing) {
      throw new AgyToolExecutionError("BrowserPreviewManager is shutting down.");
    }
    if (this.browser && (!this.browser.isConnected || this.browser.isConnected())) {
      return this.browser;
    }

    const pw = await this.loadPlaywrightFn();
    if (!this.proxy) {
      this.proxy = new BrowserEgressProxy({
        getPolicy: () => this.getEgressPolicy(),
        resolver: this.dnsResolver,
        timeoutMs: this.config.timeoutMs,
      });
    }
    const proxyUrl = await this.proxy.start();
    const executablePath = resolveChromiumExecutablePath(this.config.executablePath);

    try {
      this.browser = await pw.chromium.launch({
        headless: true,
        ...(executablePath ? { executablePath } : {}),
        proxy: { server: proxyUrl },
        args: [
          "--no-sandbox",
          "--disable-setuid-sandbox",
          "--disable-dev-shm-usage",
          "--disable-gpu",
        ],
      });
    } catch (err) {
      await this.close();
      throw new AgyToolExecutionError(
        `Failed to launch headless Chromium: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    this.scheduleIdleClose();
    return this.browser;
  }

  async execute(args: PreviewWebArgs, ctx: PreviewWebExecutionContext = {}): Promise<string> {
    const action = args.Action ?? "inspect";
    if (action === "close") {
      const wasRunning = this.isRunning();
      await this.close();
      return wasRunning
        ? "Headless browser and egress proxy closed."
        : "Headless browser was not running.";
    }

    if (action !== "inspect") {
      throw new AgyToolExecutionError(`Unsupported preview_web Action: "${String(action)}"`);
    }

    const targetUrl = typeof args.Url === "string" ? args.Url.trim() : "";
    if (!targetUrl) {
      throw new AgyToolExecutionError("preview_web Action='inspect' requires a non-empty Url.");
    }

    // 1. Validate ScreenshotPath & read-only restrictions before launching Chromium
    let safeScreenshotPath: string | undefined;
    if (typeof args.ScreenshotPath === "string" && args.ScreenshotPath.trim().length > 0) {
      if (ctx.readOnlyScreenshotBlockedReason) {
        throw new AgyToolExecutionError(ctx.readOnlyScreenshotBlockedReason);
      }
      const rawShot = args.ScreenshotPath.trim();
      safeScreenshotPath = ctx.policy ? resolveSafePath(rawShot, ctx.policy) : rawShot;
    }

    // 2. Pre-validate target URL via unified fail-closed policy
    const preDecision = await evaluateBrowserUrl(targetUrl, this.getEgressPolicy(), this.dnsResolver);
    if (!preDecision.allowed) {
      throw new AgyToolExecutionError(`preview_web blocked: ${preDecision.reason}`);
    }

    // 3. Validate steps cap
    const steps = Array.isArray(args.Steps) ? args.Steps : [];
    if (steps.length > MAX_PREVIEW_STEPS) {
      throw new AgyToolExecutionError(`preview_web Steps exceeds maximum of ${MAX_PREVIEW_STEPS} items.`);
    }

    const maxTextChars = Math.max(
      200,
      Math.min(MAX_PREVIEW_TEXT_CHARS, Math.floor(args.MaxTextChars ?? this.config.maxTextChars)),
    );
    const viewportWidth = Math.max(320, Math.min(3840, Math.floor(args.Viewport?.Width ?? DEFAULT_VIEWPORT_WIDTH)));
    const viewportHeight = Math.max(240, Math.min(2160, Math.floor(args.Viewport?.Height ?? DEFAULT_VIEWPORT_HEIGHT)));
    const waitUntil = args.WaitUntil ?? "load";
    const timeoutMs = this.config.timeoutMs;

    const browser = await this.ensureBrowser();
    const context = await browser.newContext({
      viewport: { width: viewportWidth, height: viewportHeight },
      ignoreHTTPSErrors: false,
    });

    const consoleLogs: string[] = [];
    const failedRequests: string[] = [];
    let consoleDropped = 0;
    let failedDropped = 0;

    const pushConsole = (line: string) => {
      if (consoleLogs.length < MAX_PREVIEW_CONSOLE_ITEMS) {
        consoleLogs.push(redactSecrets(line));
      } else {
        consoleDropped++;
      }
    };
    const pushFailed = (line: string) => {
      if (failedRequests.length < MAX_PREVIEW_FAILED_REQUESTS) {
        failedRequests.push(redactSecrets(line));
      } else {
        failedDropped++;
      }
    };

    try {
      await context.route("**/*", async (route) => {
        const reqUrl = route.request().url();
        const decision = await evaluateBrowserUrl(reqUrl, this.getEgressPolicy(), this.dnsResolver);
        if (!decision.allowed) {
          pushFailed(`[blocked] ${redactUrlForSummary(reqUrl)} — ${decision.reason}`);
          await route.abort("blockedbyclient");
          return;
        }
        await route.continue();
      });

      const page = await context.newPage();

      page.on("popup", (popupObj) => {
        const popup = popupObj as PlaywrightPageLike | undefined;
        if (!popup) return;
        void (async () => {
          const popupUrl = popup.url();
          if (!popupUrl || popupUrl === "about:blank") return;
          const decision = await evaluateBrowserUrl(popupUrl, this.getEgressPolicy(), this.dnsResolver);
          if (!decision.allowed) {
            pushFailed(`[popup-blocked] ${redactUrlForSummary(popupUrl)} — ${decision.reason}`);
            await popup.close().catch(() => {});
          }
        })();
      });

      page.on("console", (msgObj) => {
        const msg = msgObj as { type?: () => string; text?: () => string };
        const type = msg.type?.() ?? "";
        if (type === "error" || type === "warning") {
          pushConsole(`[${type}] ${msg.text?.() ?? ""}`);
        }
      });

      page.on("pageerror", (errObj) => {
        const text = errObj instanceof Error ? errObj.message : String(errObj);
        pushConsole(`[pageerror] ${text}`);
      });

      page.on("requestfailed", (reqObj) => {
        const req = reqObj as { url?: () => string; method?: () => string; failure?: () => { errorText?: string } | null };
        const reason = req.failure?.()?.errorText ?? "request failed";
        pushFailed(`${req.method?.() ?? "GET"} ${redactUrlForSummary(req.url?.() ?? "")} — ${reason}`);
      });

      page.on("response", (resObj) => {
        const res = resObj as { status?: () => number; url?: () => string; request?: () => { method?: () => string } };
        const status = res.status?.() ?? 0;
        if (status >= 400) {
          pushFailed(`${status} ${res.request?.()?.method?.() ?? "GET"} ${redactUrlForSummary(res.url?.() ?? "")}`);
        }
      });

      const navResponse = await page.goto(targetUrl, { waitUntil, timeout: timeoutMs });
      const statusCode = navResponse?.status?.() ?? null;

      if (args.WaitForSelector && args.WaitForSelector.trim()) {
        await page.waitForSelector(args.WaitForSelector.trim(), { timeout: timeoutMs });
      }

      for (const step of steps) {
        const stepTimeout = Math.max(500, Math.min(timeoutMs, step.TimeoutMs ?? timeoutMs));
        if (step.Type === "wait") {
          const waitMs = Math.max(0, Math.min(10_000, Number(step.Value ?? 500) || 500));
          await page.waitForTimeout(waitMs);
        } else if (step.Type === "click") {
          if (!step.Selector) throw new AgyToolExecutionError("preview_web step 'click' requires Selector.");
          await page.click(step.Selector, { timeout: stepTimeout });
        } else if (step.Type === "fill") {
          if (!step.Selector) throw new AgyToolExecutionError("preview_web step 'fill' requires Selector.");
          await page.fill(step.Selector, step.Value ?? "", { timeout: stepTimeout });
        } else if (step.Type === "press") {
          if (!step.Selector || !step.Value) {
            throw new AgyToolExecutionError("preview_web step 'press' requires Selector and Value.");
          }
          await page.press(step.Selector, step.Value, { timeout: stepTimeout });
        }
      }

      const finalUrl = page.url();
      const postDecision = await evaluateBrowserUrl(finalUrl, this.getEgressPolicy(), this.dnsResolver);
      if (!postDecision.allowed) {
        throw new AgyToolExecutionError(`preview_web blocked after navigation: ${postDecision.reason}`);
      }

      const title = redactSecrets((await page.title()) || "");
      const rawVisibleText = await page.evaluate(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const doc = (globalThis as any).document;
        return String(doc?.body?.innerText ?? "");
      });
      const domAudit = await page.evaluate(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const g = globalThis as any;
        const doc = g.document;
        const docEl = doc?.documentElement;
        const scrollWidth = Number(docEl?.scrollWidth ?? 0);
        const clientWidth = Number(docEl?.clientWidth ?? 0);
        const scrollHeight = Number(docEl?.scrollHeight ?? 0);
        const clientHeight = Number(docEl?.clientHeight ?? 0);
        const horizontalOverflowPx = Math.max(0, scrollWidth - clientWidth);
        const imgs = Array.from(doc?.querySelectorAll?.("img") ?? []);
        let brokenImages = 0;
        for (const img of imgs) {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const im = img as any;
          if (im && im.complete && Number(im.naturalWidth ?? 0) === 0) {
            brokenImages++;
          }
        }
        const interactives = Array.from(doc?.querySelectorAll?.("button, a, input, select, textarea") ?? []);
        let clippedInteractiveCount = 0;
        for (const el of interactives) {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const rect = (el as any)?.getBoundingClientRect?.();
          if (rect && rect.width > 0 && rect.height > 0 && clientWidth > 0 && rect.right > clientWidth + 2) {
            clippedInteractiveCount++;
          }
        }
        const warnings: string[] = [];
        if (horizontalOverflowPx > 4) {
          warnings.push(`horizontal_overflow:${horizontalOverflowPx}px`);
        }
        if (brokenImages > 0) {
          warnings.push(`broken_images:${brokenImages}`);
        }
        if (clippedInteractiveCount > 0) {
          warnings.push(`clipped_interactive:${clippedInteractiveCount}`);
        }
        return {
          scrollWidth,
          clientWidth,
          scrollHeight,
          clientHeight,
          horizontalOverflowPx,
          brokenImages,
          clippedInteractiveCount,
          warnings,
        };
      }) as PreviewDomAudit;
      const redactedText = redactSecrets(rawVisibleText.trim());
      const truncatedText = redactedText.length > maxTextChars
        ? `${redactedText.slice(0, maxTextChars)}\n... [truncated ${redactedText.length - maxTextChars} chars]`
        : redactedText;

      let screenshotInfo = "";
      let previewUrlInfo = "";
      let visualAudit: PreviewVisualAudit | undefined;
      if (safeScreenshotPath) {
        const pngBuffer = await page.screenshot({
          fullPage: Boolean(args.FullPage),
          type: "png",
        });
        const writeAction = async () => {
          ctx.onBeforeWrite?.(safeScreenshotPath!);
          mkdirSync(dirname(safeScreenshotPath!), { recursive: true });
          writeFileSync(safeScreenshotPath!, pngBuffer);
        };
        if (ctx.withFileWriteLock) {
          await ctx.withFileWriteLock(safeScreenshotPath, writeAction);
        } else {
          await writeAction();
        }
        const meta = parseImageHeader(pngBuffer, "image/png");
        const dims = meta.width && meta.height ? `${meta.width}x${meta.height}` : "unknown";
        screenshotInfo = `${safeScreenshotPath} (${dims}, ${pngBuffer.byteLength} bytes)`;
        visualAudit = auditPreviewVisual({
          pngBuffer,
          visibleText: rawVisibleText,
          domAudit,
        });
        if (ctx.previewMediaStore) {
          const registered = ctx.previewMediaStore.register({
            filePath: safeScreenshotPath,
            title: title || redactUrlForSummary(finalUrl),
            width: meta.width ?? undefined,
            height: meta.height ?? undefined,
            visualAudit,
            domAudit,
          });
          const base = (ctx.publicBaseUrl ?? "").replace(/\/+$/, "");
          previewUrlInfo = base
            ? `${base}/web/preview/${registered.signedToken}`
            : `/web/preview/${registered.signedToken}`;
        }
      } else {
        visualAudit = auditPreviewVisual({
          visibleText: rawVisibleText,
          domAudit,
        });
      }

      this.scheduleIdleClose();

      const sections: string[] = [
        `URL: ${redactUrlForSummary(finalUrl)}`,
        `Status: ${statusCode ?? "unknown"}`,
        `Title: ${title || "(empty)"}`,
        `Viewport: ${viewportWidth}x${viewportHeight}`,
      ];

      if (screenshotInfo) {
        sections.push(`Screenshot: ${screenshotInfo}`);
      }
      if (previewUrlInfo) {
        sections.push(`Preview URL: ${previewUrlInfo}`);
      }
      if (visualAudit) {
        const auditLines = [`Visual/DOM Audit: ${visualAudit.summary}`];
        if (visualAudit.layoutWarnings.length > 0) {
          auditLines.push(`  Layout Warnings: ${visualAudit.layoutWarnings.join(", ")}`);
        }
        if (visualAudit.privacyWarnings.length > 0) {
          auditLines.push(`  Privacy Warnings: ${visualAudit.privacyWarnings.join(", ")}`);
        }
        sections.push(auditLines.join("\n"));
      }

      if (consoleLogs.length > 0) {
        const header = consoleDropped > 0
          ? `Console Warnings/Errors (${consoleLogs.length}, +${consoleDropped} omitted):`
          : `Console Warnings/Errors (${consoleLogs.length}):`;
        sections.push(`${header}\n${consoleLogs.map((l) => `  - ${l}`).join("\n")}`);
      } else {
        sections.push("Console Warnings/Errors: none");
      }

      if (failedRequests.length > 0) {
        const header = failedDropped > 0
          ? `Failed/Error Requests (${failedRequests.length}, +${failedDropped} omitted):`
          : `Failed/Error Requests (${failedRequests.length}):`;
        sections.push(`${header}\n${failedRequests.map((l) => `  - ${l}`).join("\n")}`);
      } else {
        sections.push("Failed/Error Requests: none");
      }

      sections.push(`Visible Text:\n${truncatedText || "(empty)"}`);
      return redactSecrets(sections.join("\n\n"));
    } finally {
      await context.close().catch(() => {});
    }
  }

  async close(): Promise<void> {
    this.closing = true;
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
    const browser = this.browser;
    this.browser = undefined;
    if (browser) {
      await browser.close().catch(() => {});
    }
    const proxy = this.proxy;
    this.proxy = undefined;
    if (proxy) {
      await proxy.close().catch(() => {});
    }
    this.closing = false;
  }
}
