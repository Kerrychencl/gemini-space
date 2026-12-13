import { execFile, execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export interface SpawnShellOptions {
  uid?: number;
  gid?: number;
  windowsAllowedExecutables?: string[];
}

export interface SpawnedCommandHandle {
  readonly pid: number | undefined;
  readonly usesPty: boolean;
  onData(cb: (chunk: Buffer) => void): void;
  onControl(cb: (line: string) => void): void;
  onExit(cb: (code: number | null, signal: NodeJS.Signals | null) => void): void;
  onError(cb: (err: Error) => void): void;
  writeStdin(data: string): void;
  endStdin(): void;
  killTree(shellPid?: number): void;
}

const PYTHON_PTY_SHIM = `
import errno, fcntl, os, pty, select, signal, struct, sys, termios

cmd = sys.argv[1]
master_fd, slave_fd = pty.openpty()
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

wake_r, wake_w = os.pipe()
os.set_blocking(wake_r, False)
os.set_blocking(wake_w, False)
signal.signal(signal.SIGCHLD, lambda s, f: None)
signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)

pid = os.fork()
if pid == 0:
    signal.set_wakeup_fd(-1)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    os.close(wake_r)
    os.close(wake_w)
    os.close(master_fd)
    os.setsid()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
    except OSError:
        pass
    os.dup2(slave_fd, 0)
    os.dup2(slave_fd, 1)
    os.dup2(slave_fd, 2)
    if slave_fd > 2:
        os.close(slave_fd)
    shell = "/bin/zsh" if os.path.exists("/bin/zsh") else os.environ.get("SHELL", "/bin/sh")
    os.execv(shell, [os.path.basename(shell), "-c", cmd])

os.close(slave_fd)
try:
    os.write(3, f"PID:{pid}\\n".encode("ascii"))
except OSError:
    pass

stdin_open = True
master_open = True
reaped_status = None

def drain_master_nonblocking():
    os.set_blocking(master_fd, False)
    while True:
        try:
            chunk = os.read(master_fd, 16384)
            if not chunk:
                break
            os.write(1, chunk)
        except OSError:
            break

while master_open:
    if reaped_status is None:
        try:
            wpid, wstatus = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                reaped_status = wstatus
                drain_master_nonblocking()
                break
        except ChildProcessError:
            break
    rlist = [master_fd, wake_r] + ([0] if stdin_open else [])
    try:
        ready, _, _ = select.select(rlist, [], [], 1.0)
    except InterruptedError:
        continue
    if wake_r in ready:
        try:
            os.read(wake_r, 1024)
        except OSError:
            pass
    if master_fd in ready:
        try:
            data = os.read(master_fd, 16384)
            if not data:
                master_open = False
            else:
                os.write(1, data)
        except OSError as e:
            if e.errno in (errno.EIO, errno.EBADF):
                master_open = False
            else:
                raise
    if stdin_open and 0 in ready:
        try:
            inp = os.read(0, 16384)
            if not inp:
                stdin_open = False
            else:
                os.write(master_fd, inp)
        except OSError:
            stdin_open = False

for fd in (master_fd, wake_r, wake_w):
    try:
        os.close(fd)
    except OSError:
        pass

if reaped_status is None:
    _, status = os.waitpid(pid, 0)
else:
    status = reaped_status
if os.WIFSIGNALED(status):
    sig = os.WTERMSIG(status)
    try:
        os.write(3, f"SIG:{sig}\\n".encode("ascii"))
    except OSError:
        pass
    os._exit(128 + sig)
os._exit(os.WEXITSTATUS(status))
`.trim();

let cachedPythonBin: string | null | undefined;
let pythonBinProbe: Promise<string | null> | undefined;

async function detectPythonPtyBin(): Promise<string | null> {
  if (cachedPythonBin !== undefined) return cachedPythonBin;
  if (process.platform === "win32") {
    cachedPythonBin = null;
    return null;
  }
  pythonBinProbe ??= (async () => {
    for (const candidate of ["/usr/bin/python3", "python3"]) {
      try {
        await execFileAsync(candidate, ["-c", "import pty"], { timeout: 1_500 });
        cachedPythonBin = candidate;
        return candidate;
      } catch {
        // try next
      }
    }
    cachedPythonBin = null;
    return null;
  })();
  return pythonBinProbe;
}

interface NodePtyProcess {
  pid: number;
  write(data: string): void;
  kill(signal?: string): void;
  onData(cb: (data: string) => void): void;
  onExit(cb: (e: { exitCode: number; signal?: number }) => void): void;
}

interface NodePtyModule {
  spawn(
    file: string,
    args: string[],
    options: {
      name?: string;
      cols?: number;
      rows?: number;
      cwd?: string;
      env?: NodeJS.ProcessEnv;
      useConpty?: boolean;
    },
  ): NodePtyProcess;
}

let cachedNodePty: NodePtyModule | null | undefined;

async function loadOptionalNodePty(): Promise<NodePtyModule | null> {
  if (process.env.DEVSPACE_DISABLE_NODE_PTY === "1") return null;
  if (cachedNodePty !== undefined) return cachedNodePty;
  try {
    const modName = "node-pty";
    const mod = (await import(modName)) as { default?: NodePtyModule } & Partial<NodePtyModule>;
    const resolved = (mod.default ?? mod) as NodePtyModule;
    cachedNodePty = typeof resolved?.spawn === "function" ? resolved : null;
  } catch {
    cachedNodePty = null;
  }
  return cachedNodePty;
}

export function describeActiveShell(): { os: string; shell: string } {
  if (process.platform === "win32") {
    return { os: "windows", shell: "powershell" };
  }
  const os = process.platform === "darwin" ? "mac" : process.platform;
  const shell = existsSync("/bin/zsh") ? "zsh" : (process.env.SHELL?.split("/").pop() || "sh");
  return { os, shell };
}

export function wrapWindowsPowerShellCommand(commandLine: string): string {
  return [
    "chcp 65001 | Out-Null",
    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8",
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
    "$OutputEncoding = [System.Text.Encoding]::UTF8",
    commandLine,
    "if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }",
  ].join("\n");
}

function collectDescendantPidsPosix(rootPid: number): number[] {
  const found: number[] = [];
  const queue = [rootPid];
  const seen = new Set<number>([rootPid]);
  while (queue.length > 0) {
    const parent = queue.shift()!;
    try {
      const out = execFileSync("pgrep", ["-P", String(parent)], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 500,
      }).trim();
      if (!out) continue;
      for (const line of out.split(/\s+/)) {
        const pid = Number(line);
        if (Number.isInteger(pid) && pid > 1 && !seen.has(pid)) {
          seen.add(pid);
          found.push(pid);
          queue.push(pid);
        }
      }
    } catch {
      // no children
    }
  }
  return found;
}

export interface WindowsKillTreeDeps {
  execTaskkill?: (file: string, args: string[], options: { stdio: "ignore"; windowsHide: boolean; timeout: number }) => void;
  killProcess?: (pid: number, signal?: NodeJS.Signals | number) => void;
}

export function buildWindowsTaskkillArgs(pid: number): string[] {
  return ["/PID", String(pid), "/T", "/F"];
}

export function killWindowsProcessTree(
  pid: number | undefined,
  deps?: WindowsKillTreeDeps,
): { attempted: boolean; usedFallback: boolean } {
  if (!pid || !Number.isInteger(pid) || pid <= 0) {
    return { attempted: false, usedFallback: false };
  }
  const runTaskkill = deps?.execTaskkill ?? ((file, args, opts) => {
    execFileSync(file, args, opts);
  });
  const fallbackKill = deps?.killProcess ?? ((targetPid, sig) => {
    process.kill(targetPid, sig);
  });

  try {
    runTaskkill("taskkill", buildWindowsTaskkillArgs(pid), {
      stdio: "ignore",
      windowsHide: true,
      timeout: 3_000,
    });
    return { attempted: true, usedFallback: false };
  } catch {
    // Fallback if taskkill is unavailable or timed out (absorbs ESRCH / exit code 128)
    try {
      fallbackKill(pid, "SIGKILL");
      return { attempted: true, usedFallback: true };
    } catch {
      return { attempted: true, usedFallback: true };
    }
  }
}

function killPosixProcessTree(shellPid: number | undefined, wrapperProc?: ChildProcess): void {
  const targetPid = shellPid ?? wrapperProc?.pid;
  if (targetPid) {
    const descendants = collectDescendantPidsPosix(targetPid);
    try {
      process.kill(-targetPid, "SIGKILL");
    } catch {
      // ignore ESRCH
    }
    for (const dpid of descendants.reverse()) {
      try {
        process.kill(dpid, "SIGKILL");
      } catch {
        // ignore ESRCH
      }
    }
  }
  try {
    wrapperProc?.kill("SIGKILL");
  } catch {
    // ignore
  }
}

let cachedSetprivBin: string | null | undefined;

function detectSetprivBin(): string | null {
  if (cachedSetprivBin !== undefined) return cachedSetprivBin;
  for (const candidate of ["/usr/bin/setpriv", "/bin/setpriv"]) {
    if (existsSync(candidate)) {
      cachedSetprivBin = candidate;
      return candidate;
    }
  }
  cachedSetprivBin = null;
  return null;
}

const WINDOWS_SHELL_META_RE = /[|;&`><\r\n]|\$\(/;

export function parseWindowsAllowlistedCommand(
  commandLine: string,
  allowedExecutables: readonly string[],
): { executable: string; args: string[] } {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    throw new Error("security: empty command is not allowed");
  }
  if (WINDOWS_SHELL_META_RE.test(trimmed)) {
    throw new Error("security: shell metacharacters (|, ;, &, `, $(), >, <, newline) are blocked in Windows allowlist mode");
  }

  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (quote) {
    throw new Error("security: unterminated quote in command");
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    throw new Error("security: empty command is not allowed");
  }

  const executable = tokens[0]!;
  const normalizeExe = (raw: string): string => {
    const base = raw.split(/[\\/]/).pop() ?? raw;
    return base.toLowerCase().replace(/\.(exe|cmd|bat)$/i, "");
  };
  const exeKey = normalizeExe(executable);
  const allowedSet = new Set(allowedExecutables.map(normalizeExe));
  if (!allowedSet.has(exeKey)) {
    throw new Error(`security: executable "${executable}" is not in windowsAllowedExecutables`);
  }
  return { executable, args: tokens.slice(1) };
}

export function validatePosixPrivilegeDrop(uid?: number, gid?: number): void {
  if (process.platform === "win32") return;
  if (uid === undefined && gid === undefined) return;
  const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const currentGid = typeof process.getgid === "function" ? process.getgid() : undefined;
  if (uid !== undefined && currentUid !== undefined && currentUid !== 0 && currentUid !== uid) {
    throw new Error(`security: cannot drop shell privileges to uid ${uid} while server runs as non-root uid ${currentUid}`);
  }
  if (gid !== undefined && currentGid !== undefined && currentUid !== 0 && currentGid !== gid) {
    throw new Error(`security: cannot drop shell privileges to gid ${gid} while server runs as non-root gid ${currentGid}`);
  }
}

export function buildPosixSpawnSpec(
  bin: string,
  args: string[],
  uid?: number,
  gid?: number,
): { bin: string; args: string[]; spawnUid?: number; spawnGid?: number } {
  validatePosixPrivilegeDrop(uid, gid);
  if (process.platform === "win32" || (uid === undefined && gid === undefined)) {
    return { bin, args };
  }
  const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const setprivBin = currentUid === 0 ? detectSetprivBin() : null;
  if (setprivBin) {
    const privArgs: string[] = [];
    if (uid !== undefined) privArgs.push(`--reuid=${uid}`);
    if (gid !== undefined) privArgs.push(`--regid=${gid}`);
    privArgs.push("--clear-groups", "--", bin, ...args);
    return { bin: setprivBin, args: privArgs };
  }
  return { bin, args, spawnUid: uid, spawnGid: gid };
}

export function spawnDirectCommand(
  executable: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  options?: { uid?: number; gid?: number },
): SpawnedCommandHandle {
  if (process.platform === "win32") {
    const proc = spawn(executable, args, {
      cwd,
      env: { ...env, PYTHONUTF8: "1" },
      windowsHide: true,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return wrapChildProcessHandle(proc, false);
  }
  const spec = buildPosixSpawnSpec(executable, args, options?.uid, options?.gid);
  const proc = spawn(spec.bin, spec.args, {
    cwd,
    env,
    detached: true,
    shell: false,
    ...(spec.spawnUid !== undefined ? { uid: spec.spawnUid } : {}),
    ...(spec.spawnGid !== undefined ? { gid: spec.spawnGid } : {}),
    stdio: ["ignore", "pipe", "pipe"],
  });
  return wrapChildProcessHandle(proc, false);
}

export async function spawnShellCommand(
  commandLine: string,
  cwd: string,
  env: NodeJS.ProcessEnv,
  options?: SpawnShellOptions,
): Promise<SpawnedCommandHandle> {
  if (process.platform === "win32") {
    const winEnv: NodeJS.ProcessEnv = { ...env, PYTHONUTF8: "1" };
    if (options?.windowsAllowedExecutables && options.windowsAllowedExecutables.length > 0) {
      const parsed = parseWindowsAllowlistedCommand(commandLine, options.windowsAllowedExecutables);
      const proc = spawn(parsed.executable, parsed.args, {
        cwd,
        env: winEnv,
        windowsHide: true,
        shell: false,
        stdio: ["pipe", "pipe", "pipe"],
      });
      return wrapChildProcessHandle(proc, false);
    }

    const wrappedCommand = wrapWindowsPowerShellCommand(commandLine);
    const psArgs = ["-NoProfile", "-Command", wrappedCommand];
    const nodePty = await loadOptionalNodePty();

    if (nodePty) {
      try {
        const ptyProc = nodePty.spawn("powershell.exe", psArgs, {
          name: "xterm-color",
          cols: 80,
          rows: 24,
          cwd,
          env: winEnv,
          useConpty: true,
        });
        return {
          pid: ptyProc.pid,
          usesPty: true,
          onData(cb) {
            ptyProc.onData((text) => cb(Buffer.from(text, "utf8")));
          },
          onControl() {
            // No side-channel FD on ConPTY
          },
          onExit(cb) {
            ptyProc.onExit(({ exitCode }) => cb(exitCode, null));
          },
          onError() {
            // node-pty throws synchronously on spawn failure
          },
          writeStdin(data) {
            ptyProc.write(data.replace(/\r?\n/g, "\r"));
          },
          endStdin() {
            // ConPTY stays open until process exit
          },
          killTree() {
            if (ptyProc.pid) {
              killWindowsProcessTree(ptyProc.pid);
            } else {
              try {
                ptyProc.kill();
              } catch {
                // ignore
              }
            }
          },
        };
      } catch {
        // Fall through to child_process.spawn
      }
    }

    const proc = spawn("powershell.exe", psArgs, {
      cwd,
      env: winEnv,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
    return wrapChildProcessHandle(proc, false);
  }

  const pyBin = await detectPythonPtyBin();
  if (pyBin) {
    const spec = buildPosixSpawnSpec(pyBin, ["-c", PYTHON_PTY_SHIM, commandLine], options?.uid, options?.gid);
    const proc = spawn(spec.bin, spec.args, {
      cwd,
      env,
      ...(spec.spawnUid !== undefined ? { uid: spec.spawnUid } : {}),
      ...(spec.spawnGid !== undefined ? { gid: spec.spawnGid } : {}),
      stdio: ["pipe", "pipe", "pipe", "pipe"],
    });
    return wrapChildProcessHandle(proc, true);
  }

  const shell = existsSync("/bin/zsh") ? "/bin/zsh" : process.env.SHELL || "/bin/sh";
  const spec = buildPosixSpawnSpec(shell, ["-c", commandLine], options?.uid, options?.gid);
  const proc = spawn(spec.bin, spec.args, {
    cwd,
    env,
    detached: true,
    ...(spec.spawnUid !== undefined ? { uid: spec.spawnUid } : {}),
    ...(spec.spawnGid !== undefined ? { gid: spec.spawnGid } : {}),
    stdio: ["pipe", "pipe", "pipe"],
  });
  return wrapChildProcessHandle(proc, false);
}

function wrapChildProcessHandle(proc: ChildProcess, usesPty: boolean): SpawnedCommandHandle {
  return {
    pid: proc.pid,
    usesPty,
    onData(cb) {
      proc.stdout?.on("data", cb);
      proc.stderr?.on("data", cb);
    },
    onControl(cb) {
      const ctrlStream = proc.stdio[3] as NodeJS.ReadableStream | undefined;
      if (!ctrlStream) return;
      let ctrlBuf = "";
      ctrlStream.on("data", (chunk: Buffer) => {
        ctrlBuf += chunk.toString("utf8");
        const lines = ctrlBuf.split("\n");
        ctrlBuf = lines.pop() ?? "";
        for (const line of lines) {
          cb(line.trim());
        }
      });
    },
    onExit(cb) {
      proc.on("close", (code, signal) => cb(code, signal));
    },
    onError(cb) {
      proc.on("error", cb);
    },
    writeStdin(data) {
      proc.stdin?.write(data);
    },
    endStdin() {
      proc.stdin?.end();
    },
    killTree(shellPid) {
      if (process.platform === "win32") {
        killWindowsProcessTree(proc.pid);
        try {
          proc.kill();
        } catch {
          // ignore
        }
      } else {
        killPosixProcessTree(shellPid, proc);
      }
    },
  };
}
