import { spawn, type ChildProcess, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CascadeLogger } from "./logger.js";
import { compileCifsForward, compileRoute, shellQuote } from "./route.js";
import type {
  BridgeFrame,
  BridgeRequest,
  BridgeRequestInput,
  RouteSpec,
  SelectedCopyCompression,
  SshLayer,
} from "./types.js";

interface WindowsTargetInfo {
  shell: string;
  /** powershell 用分号分隔；cmd 与其他 shell 只提示按该 shell 写。 */
  shellKind: "powershell" | "cmd" | "other";
  user: string;
  usernameEnv?: string;
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  onMeta?: (value: unknown) => void;
  onData?: (data: Buffer, stream: "stdout" | "stderr" | "content") => unknown;
  cleanup: () => void;
}

function resolveHelperBinary(architecture: "amd64" | "arm64"): string {
  const binaryName = "pi-cascade-linux-" + architecture;
  if (process.env.CASCADE_HELPER_DIR) {
    const custom = join(process.env.CASCADE_HELPER_DIR, binaryName);
    if (existsSync(custom)) return custom;
  }
  try {
    const p1 = fileURLToPath(new URL("../bin/" + binaryName, import.meta.url));
    if (existsSync(p1)) return p1;
  } catch {}
  try {
    const p2 = fileURLToPath(new URL("./bin/" + binaryName, import.meta.url));
    if (existsSync(p2)) return p2;
  } catch {}
  const p3 = join(process.cwd(), "bin", binaryName);
  if (existsSync(p3)) return p3;
  return fileURLToPath(new URL("../bin/" + binaryName, import.meta.url));
}
let cachedAskPassPath: string | undefined;

function ensureAskPassScript(): string {
  if (cachedAskPassPath && existsSync(cachedAskPassPath)) {
    return cachedAskPassPath;
  }
  const isWin = process.platform === "win32";
  const baseDir = existsSync("./temp") ? "./temp" : (process.env.TEMP || tmpdir());
  const cascadeTempDir = join(baseDir, "pi-cascade-askpass");
  if (!existsSync(cascadeTempDir)) {
    mkdirSync(cascadeTempDir, { recursive: true });
  }

  const jsPath = join(cascadeTempDir, "askpass.cjs");
  const jsContent = `process.stdout.write(process.env.CASCADE_SSH_PASSWORD || "");\n`;
  writeFileSync(jsPath, jsContent, { encoding: "utf8" });

  if (isWin) {
    const cmdPath = join(cascadeTempDir, "askpass.cmd");
    const cmdContent = `@node "${jsPath}"\r\n`;
    writeFileSync(cmdPath, cmdContent, { encoding: "utf8" });
    cachedAskPassPath = cmdPath;
  } else {
    const shPath = join(cascadeTempDir, "askpass.sh");
    const shContent = `#!/bin/sh\nnode "${jsPath}"\n`;
    writeFileSync(shPath, shContent, { encoding: "utf8", mode: 0o755 });
    cachedAskPassPath = shPath;
  }
  return cachedAskPassPath;
}

function buildChildEnv(password?: string): Record<string, string> {
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    LC_ALL: "C.UTF-8",
  };
  // 严格隔离：SSH 和 Docker 远端直连时绝不能受上层 HTTP/SOCKS 代理环境变量污染
  delete env.ALL_PROXY;
  delete env.all_proxy;
  delete env.HTTP_PROXY;
  delete env.http_proxy;
  delete env.HTTPS_PROXY;
  delete env.https_proxy;

  if (password) {
    const askpassPath = ensureAskPassScript();
    env.SSH_ASKPASS = askpassPath;
    env.SSH_ASKPASS_REQUIRE = "force";
    env.CASCADE_SSH_PASSWORD = password;
    env.DISPLAY = "dummy:0";
  }
  return env;
}

export class CascadeClient {
  private child?: ChildProcessWithoutNullStreams;
  private pending = new Map<string, PendingRequest>();
  private sequence = 0;
  private starting?: Promise<void>;
  private closePromise?: Promise<void>;
  private startupAbort = new AbortController();
  private closing = false;
  private stderrTail = "";
  private outputBackpressure = 0;
  public remoteHostname?: string;
  /** 远端 helper 路径。会话期间保留，供 sudo 再次执行。 */
  public remoteHelperPath?: string;

  constructor(
    readonly profileName: string,
    readonly profile: RouteSpec,
    private readonly logger = new CascadeLogger(),
  ) {}

  async start(signal?: AbortSignal): Promise<void> {
    if (this.closing) throw new Error(`Cascade client ${this.profileName} is closing or closed`);
    if (signal?.aborted) throw new Error(signal.reason ? String(signal.reason) : "aborted");
    if (this.child && !this.child.killed) return;
    if (this.starting) return this.starting;
    const startupSignal = signal ? AbortSignal.any([signal, this.startupAbort.signal]) : this.startupAbort.signal;
    this.starting = this.startInternal(startupSignal).finally(() => {
      this.starting = undefined;
    });
    return this.starting;
  }

  private async runRouteCommand(
    command: string,
    input?: Buffer,
    timeoutMs = 15_000,
    signal?: AbortSignal,
    routeOptions: { compressSsh?: boolean } = {},
  ): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: Buffer; stderr: Buffer }> {
    if (signal?.aborted) throw new Error(signal.reason ? String(signal.reason) : "aborted");
    const launch = compileRoute(this.profile, command, routeOptions);
    const child = spawn(launch.command, launch.args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: buildChildEnv(launch.password),
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    child.stdin.on("error", () => {
      // Catch write/pipe errors (e.g. EOF or EPIPE on early process exit) to prevent uncaughtException
    });
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});
    if (input && input.length > 0) {
      child.stdin.end(input);
    } else {
      child.stdin.end();
    }
    let interrupted: Error | undefined;
    const result = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
      const stop = (error: Error) => {
        interrupted = error;
        child.kill();
      };
      const abort = () => stop(new Error(signal?.reason ? String(signal.reason) : "aborted"));
      const timer = setTimeout(() => stop(new Error(`Cascade route command timed out after ${timeoutMs}ms`)), timeoutMs);
      signal?.addEventListener("abort", abort, { once: true });
      child.once("error", (error) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        reject(error);
      });
      child.once("close", (code, childSignal) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        resolve({ code, signal: childSignal });
      });
    });
    if (interrupted) throw interrupted;
    return { ...result, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr) };
  }

  private async probeArchitecture(signal: AbortSignal): Promise<"amd64" | "arm64"> {
    const result = await this.runRouteCommand("printf 'os='; uname -s; printf 'arch='; uname -m; printf 'host='; uname -n", undefined, 15_000, signal);
    const output = result.stdout.toString("utf8");
    if (result.code !== 0 || !output.includes("os=Linux")) {
      const detail = result.stderr.toString("utf8").trim();
      if (detail.includes("Permission denied") || detail.includes("Authentication failed")) {
        throw new Error(`Cascade target SSH authentication failed for ${this.profileName}: ${detail}. If password authentication is required, specify the password in the target URL (e.g. ssh://user:pass@host) or via the password parameter.`);
      }
      const windows = await this.probeWindows(signal);
      if (windows) {
        await this.logger.write("windows_target_rejected", {
          profile: this.profileName,
          shell: windows.shell,
          user: windows.user,
          usernameEnv: windows.usernameEnv ?? "",
        });
        throw new Error(formatWindowsTargetError(this.profileName, this.profile, windows));
      }
      throw new Error(`Cascade target probe failed (code=${result.code}, signal=${result.signal}, stdout="${output.trim()}", stderr="${detail}")`);
    }
    const hostMatch = output.match(/host=([^\r\n]+)/);

    if (hostMatch && hostMatch[1]) {
      this.remoteHostname = hostMatch[1].trim();
    }
    if (/arch=(x86_64|amd64)/.test(output)) return "amd64";
    if (/arch=(aarch64|arm64)/.test(output)) return "arm64";
    throw new Error(`Unsupported Cascade target architecture: ${output.trim()}`);
  }

  /** 在 Linux 探测失败后识别 Windows 目标，读 shell、登录身份和 $env:USERNAME。 */
  private async probeWindows(signal: AbortSignal): Promise<WindowsTargetInfo | undefined> {
    const powershell = await this.tryProbe(
      "Write-Output ('os=' + $env:OS); Write-Output ('edition=' + $PSVersionTable.PSEdition); Write-Output ('version=' + $PSVersionTable.PSVersion.ToString()); Write-Output ('user=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name); Write-Output ('username_env=' + $env:USERNAME)",
      signal,
    );
    const fromPowerShell = powershell ? parseWindowsPowerShellProbe(powershell) : undefined;
    if (fromPowerShell) return fromPowerShell;
    const command = await this.tryProbe("echo os=%OS%&whoami&echo username_env=%USERNAME%", signal);
    return command ? parseWindowsCmdProbe(command) : undefined;
  }

  /** 执行一次短探测；中止继续抛出，其他失败交给下一种探测。 */
  private async tryProbe(command: string, signal: AbortSignal): Promise<string | undefined> {
    try {
      const result = await this.runRouteCommand(command, undefined, 8_000, signal);
      return result.stdout.toString("utf8");
    } catch (error) {
      if (signal.aborted) throw error;
      return undefined;
    }
  }

  private async startInternal(signal: AbortSignal): Promise<void> {
    this.stderrTail = "";
    const architecture = await this.probeArchitecture(signal);
    const helperPath = resolveHelperBinary(architecture);
    const helper = await readFile(helperPath);
    const remoteHelper = `/tmp/pi-cascade-${process.pid}-${randomBytes(8).toString("hex")}`;
    const quotedHelper = shellQuote(remoteHelper);
    const upload = await this.runRouteCommand(
      `umask 077; cat > ${quotedHelper} && chmod 700 ${quotedHelper}`,
      helper,
      30_000,
      signal,
      { compressSsh: true },
    );
    if (upload.code !== 0) {
      await this.runRouteCommand(`rm -f ${quotedHelper}`, undefined, 10_000).catch(() => undefined);
      throw new Error(`Cascade helper upload failed (code=${upload.code}, signal=${upload.signal}): ${upload.stderr.toString("utf8").trim()}`);
    }
    await this.logger.write("helper_upload_done", {
      profile: this.profileName,
      architecture,
      bytes: helper.length,
      sshCompression: this.profile.route.some((layer) => layer.type === "ssh"),
    });
    this.remoteHelperPath = remoteHelper;
    const terminalCommand = `exec ${quotedHelper}`;
    const launch = compileRoute(this.profile, terminalCommand);
    await this.logger.write("transport_start", { profile: this.profileName, route: launch.display });

    if (signal.aborted) throw new Error(signal.reason ? String(signal.reason) : "aborted");
    const child = spawn(launch.command, launch.args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: buildChildEnv(launch.password),
    });
    this.child = child;
    child.stdin.on("error", (error) => {
      if (!this.closing) this.failAll(error);
    });
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});

    const ready = new Promise<void>((resolve, reject) => {
      let settled = false;
      const finish = (action: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        signal.removeEventListener("abort", abort);
        action();
      };
      const abort = () => finish(() => {
        child.kill();
        reject(new Error(signal.reason ? String(signal.reason) : "aborted"));
      });
      const timeout = setTimeout(() => finish(() => reject(new Error(`Cascade bridge startup timed out for ${this.profileName}`))), 20_000);
      signal.addEventListener("abort", abort, { once: true });
      let stdoutBuffer = Buffer.alloc(0);
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutBuffer = Buffer.concat([stdoutBuffer, chunk]);
        for (let newline = stdoutBuffer.indexOf(0x0a); newline >= 0; newline = stdoutBuffer.indexOf(0x0a)) {
          const raw = stdoutBuffer.subarray(0, newline);
          stdoutBuffer = stdoutBuffer.subarray(newline + 1);
          const line = raw.length > 0 && raw[raw.length - 1] === 0x0d ? raw.subarray(0, -1).toString("utf8") : raw.toString("utf8");
          let frame: BridgeFrame;
          try {
            frame = JSON.parse(line) as BridgeFrame;
          } catch {
            void this.logger.write("protocol_error", { profile: this.profileName, line: line.slice(0, 500) });
            continue;
          }
          if (frame.id === "bridge" && frame.type === "ready") {
            finish(resolve);
            continue;
          }
          this.handleFrame(frame);
        }
      });
      child.once("error", (error) => finish(() => reject(error)));
      child.once("close", (code, childSignal) => {
        const suffix = this.stderrTail.trim() ? `: ${this.stderrTail.trim()}` : "";
        const error = new Error(`Cascade transport closed (code=${code}, signal=${childSignal})${suffix}`);
        finish(() => reject(error));
        this.failAll(error);
        if (this.child === child) this.child = undefined;
        void this.logger.write("transport_close", { profile: this.profileName, code, signal: childSignal, expected: this.closing });
      });
    });

    child.stderr.on("data", (chunk: Buffer) => {
      this.stderrTail = (this.stderrTail + chunk.toString("utf8")).slice(-8192);
      void this.logger.write("transport_stderr", { profile: this.profileName, message: chunk.toString("utf8").slice(0, 2000) });
    });

    try {
      await ready;
      await this.logger.write("transport_ready", { profile: this.profileName, pid: child.pid });
    } catch (error) {
      child.kill();
      await this.runRouteCommand(`rm -f ${quotedHelper}`, undefined, 10_000).catch(() => undefined);
      throw error;
    }
  }

  private handleFrame(frame: BridgeFrame): void {
    const pending = this.pending.get(frame.id);
    if (!pending) return;
    if (frame.type === "meta") {
      pending.onMeta?.(frame.result);
      return;
    }
    if (frame.type === "data" && frame.data && frame.stream) {
      const wait = pending.onData?.(Buffer.from(frame.data, "base64"), frame.stream);
      if (wait && typeof (wait as Promise<void>).then === "function") {
        const child = this.child;
        if (child) {
          this.outputBackpressure++;
          if (this.outputBackpressure === 1) child.stdout.pause();
          void Promise.resolve(wait)
            .catch((error) => pending.reject(error instanceof Error ? error : new Error(String(error))))
            .finally(() => {
              this.outputBackpressure--;
              if (this.outputBackpressure === 0 && this.child === child && !child.stdout.destroyed) child.stdout.resume();
            });
        }
      }
      return;
    }
    if (frame.type === "result") {
      this.pending.delete(frame.id);
      pending.cleanup();
      pending.resolve(frame.result);
      return;
    }
    if (frame.type === "error") {
      this.pending.delete(frame.id);
      pending.cleanup();
      pending.reject(new Error(frame.message || "Remote bridge operation failed"));
    }
  }

  private failAll(error: Error): void {
    for (const [, pending] of this.pending) {
      pending.cleanup();
      pending.reject(error);
    }
    this.pending.clear();
  }

  private async beginRequest<T>(
    request: BridgeRequestInput,
    options: {
      signal?: AbortSignal;
      timeoutMs?: number;
      onMeta?: (value: unknown) => void;
      onData?: (data: Buffer, stream: "stdout" | "stderr" | "content") => unknown;
    } = {},
  ): Promise<{ id: string; promise: Promise<T> }> {
    await this.start(options.signal);
    const child = this.child;
    if (!child || child.stdin.destroyed) throw new Error("Cascade transport is not available");
    const id = `${process.pid}-${++this.sequence}` as string;
    const startedAt = Date.now();

    const promise = new Promise<T>((resolve, reject) => {
      let timeout: NodeJS.Timeout | undefined;
      let settled = false;
      let cancelling = false;
      const cleanup = () => {
        if (timeout) clearTimeout(timeout);
        options.signal?.removeEventListener("abort", abort);
      };
      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        this.pending.delete(id);
        cleanup();
        void this.logger.write("request_failed", { profile: this.profileName, id, op: request.op, durationMs: Date.now() - startedAt, error: error.message });
        reject(error);
      };
      const cancel = (failure: Error) => {
        if (settled || cancelling) return;
        cancelling = true;
        if (timeout) clearTimeout(timeout);
        options.signal?.removeEventListener("abort", abort);
        const cancelId = `${id}-cancel`;
        const fallback = setTimeout(() => {
          this.pending.delete(cancelId);
          void this.close().finally(() => fail(new Error(`${failure.message}; cancellation acknowledgement timed out, transport closed`)));
        }, 3000);
        this.pending.set(cancelId, {
          resolve: (value) => {
            const complete = (value as { complete?: boolean } | undefined)?.complete !== false;
            if (complete) {
              fail(failure);
              return;
            }
            void this.close().finally(() => fail(new Error(`${failure.message}; remote cancellation was not acknowledged, transport closed`)));
          },
          reject: () => fail(failure),
          cleanup: () => clearTimeout(fallback),
        });
        this.send({ id: cancelId, op: "cancel", target: id });
      };
      const abort = () => cancel(new Error(options.signal?.reason ? String(options.signal.reason) : "aborted"));
      if (options.signal?.aborted) {
        fail(new Error(options.signal.reason ? String(options.signal.reason) : "aborted"));
        return;
      }
      this.pending.set(id, {
        resolve: (value) => {
          if (settled || cancelling) return;
          settled = true;
          void this.logger.write("request_done", { profile: this.profileName, id, op: request.op, durationMs: Date.now() - startedAt });
          resolve(value as T);
        },
        reject: (error) => {
          if (!cancelling) fail(error);
        },
        onMeta: options.onMeta,
        onData: options.onData,
        cleanup,
      });
      options.signal?.addEventListener("abort", abort, { once: true });
      const timeoutMs = options.timeoutMs;
      if (timeoutMs && timeoutMs > 0) {
        timeout = setTimeout(() => cancel(new Error(`timeout:${timeoutMs / 1000}`)), timeoutMs);
      }
      this.send({ ...request, id } as BridgeRequest);
    });
    return { id, promise };
  }

  async request<T>(
    request: BridgeRequestInput,
    options: {
      signal?: AbortSignal;
      timeoutMs?: number;
      onMeta?: (value: unknown) => void;
      onData?: (data: Buffer, stream: "stdout" | "stderr" | "content") => unknown;
    } = {},
  ): Promise<T> {
    const pending = await this.beginRequest<T>(request, options);
    return pending.promise;
  }

  async upload<T>(
    request: { op: "copy_upload"; path: string; compression: SelectedCopyCompression; mode: number },
    chunks: AsyncIterable<Buffer>,
    options: { signal?: AbortSignal; onWireChunk?: (bytes: number) => void } = {},
  ): Promise<T> {
    const controller = new AbortController();
    const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
    let readyResolve!: () => void;
    let readyReject!: (error: Error) => void;
    const ready = new Promise<void>((resolve, reject) => {
      readyResolve = resolve;
      readyReject = reject;
    });
    const pending = await this.beginRequest<T>(request, {
      signal,
      onMeta: (value) => {
        const meta = value as { ready?: boolean } | undefined;
        if (meta?.ready) readyResolve();
      },
    });
    const remote = pending.promise.catch((error) => {
      const normalized = error instanceof Error ? error : new Error(String(error));
      readyReject(normalized);
      controller.abort(normalized);
      throw normalized;
    });
    try {
      await Promise.race([
        ready,
        remote.then(() => { throw new Error("Copy upload finished before the helper accepted input"); }),
      ]);
      for await (const value of chunks) {
        for (let offset = 0; offset < value.length; offset += 64 * 1024) {
          const chunk = value.subarray(offset, Math.min(offset + 64 * 1024, value.length));
          await this.writeRequest({ id: pending.id, op: "copy_chunk", data: chunk.toString("base64") }, signal);
          options.onWireChunk?.(chunk.length);
        }
      }
      await this.writeRequest({ id: pending.id, op: "copy_end" }, signal);
      return await remote;
    } catch (error) {
      const normalized = error instanceof Error ? error : new Error(String(error));
      controller.abort(normalized);
      await remote.catch(() => undefined);
      throw normalized;
    }
  }

  private async writeRequest(request: BridgeRequest, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new Error(signal.reason ? String(signal.reason) : "aborted");
    const child = this.child;
    if (!child || child.stdin.destroyed || !child.stdin.writable) throw new Error("Cascade transport is not available");
    const payload = `${JSON.stringify(request)}\n`;
    await new Promise<void>((resolve, reject) => {
      child.stdin.write(payload, (error) => error ? reject(error) : resolve());
    });
  }

  private send(request: BridgeRequest): void {
    const child = this.child;
    if (!child || child.stdin.destroyed || !child.stdin.writable) return;
    try {
      child.stdin.write(`${JSON.stringify(request)}\n`, (error) => {
        if (error && !this.closing) this.failAll(error);
      });
    } catch (error) {
      if (!this.closing) this.failAll(error as Error);
    }
  }

  /** 另开一条隐藏 ssh，把最终主机的回环端口转到本机 445。 */
  async openCifsTunnel(): Promise<{ port: number; stop: () => Promise<void>; exited: Promise<void> }> {
    const launch = compileCifsForward(this.profile);
    const child = spawn(launch.command, launch.args, {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      env: buildChildEnv(launch.password),
    });
    const port = await new Promise<number>((resolve, reject) => {
      let settled = false;
      let output = "";
      const finish = (action: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        action();
      };
      const timer = setTimeout(() => {
        void killChild(child).finally(() => finish(() => reject(new Error(`SSH 转发没有分配端口: ${output.trim()}`))));
      }, 20_000);
      const take = (chunk: Buffer) => {
        output += chunk.toString("utf8");
        const match = output.match(/Allocated port (\d+) for remote forward to 127\.0\.0\.1:445/);
        if (match?.[1]) finish(() => resolve(Number(match[1])));
      };
      child.stdout?.on("data", take);
      child.stderr?.on("data", take);
      child.once("error", (error) => finish(() => reject(error)));
      child.once("close", (code) => finish(() => reject(new Error(`SSH 转发退出 code=${code}: ${output.trim()}`))));
    });
    let stopping = false;
    return {
      port,
      stop: async () => {
        stopping = true;
        await killChild(child);
      },
      exited: new Promise<void>((resolve) => {
        child.on("close", () => { if (!stopping) resolve(); });
      }),
    };
  }

  async close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    this.startupAbort.abort("Cascade client closed during startup");
    this.closePromise = (async () => {
      try {
        await this.starting;
      } catch {
        // Startup failures already carry their own diagnostics.
      }
      const child = this.child;
      if (this.child === child) this.child = undefined;
      if (child && child.exitCode === null && child.signalCode === null) {
      try {
        if (!child.stdin.destroyed && child.stdin.writable) {
          child.stdin.end();
        }
      } catch {
        // Ignore stdin close errors during shutdown
      }
      const closed = new Promise<void>((resolve) => child.once("close", () => resolve()));
      const graceful = setTimeout(() => child.kill(), 3000);
      let hardTimer: NodeJS.Timeout | undefined;
      const hardDeadline = new Promise<void>((resolve) => { hardTimer = setTimeout(resolve, 6000); });
      await Promise.race([closed, hardDeadline]);
      clearTimeout(graceful);
      if (hardTimer) clearTimeout(hardTimer);
      if (child.exitCode === null && child.signalCode === null) {
        if (process.platform === "win32" && child.pid) {
          await new Promise<void>((resolve) => {
            const killer = spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
            const deadline = setTimeout(() => { killer.kill(); resolve(); }, 3000);
            killer.once("error", () => { clearTimeout(deadline); resolve(); });
            killer.once("close", () => { clearTimeout(deadline); resolve(); });
          });
        } else {
          child.kill("SIGKILL");
        }
        let finalTimer: NodeJS.Timeout | undefined;
        const finalDeadline = new Promise<void>((resolve) => { finalTimer = setTimeout(resolve, 3000); });
        await Promise.race([closed, finalDeadline]);
        if (finalTimer) clearTimeout(finalTimer);
      }
      }
      if (this.remoteHelperPath) {
        const helperPath = this.remoteHelperPath;
        this.remoteHelperPath = undefined;
        await this.runRouteCommand(`rm -f ${shellQuote(helperPath)}`, undefined, 10_000).catch(() => undefined);
      }
    })();
    return this.closePromise;
  }
}

/** 结束本进程拉起的 ssh，Windows 上连同子进程一起杀掉。 */
function killChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  const closed = new Promise<void>((resolve) => child.once("close", () => resolve()));
  if (process.platform === "win32" && child.pid) {
    const killer = spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
    killer.once("error", () => child.kill());
  } else {
    child.kill();
  }
  return Promise.race([
    closed,
    new Promise<void>((resolve) => setTimeout(resolve, 5000)),
  ]);
}

/** 解析 PowerShell 默认 shell 的探测输出。 */
function parseWindowsPowerShellProbe(output: string): WindowsTargetInfo | undefined {
  const fields = probeFields(output);
  if (!/^Windows_NT$/i.test(fields.get("os") ?? "")) return undefined;
  const edition = fields.get("edition") ?? "";
  const version = fields.get("version") ?? "";
  const described = describePowerShell(edition, version);
  return {
    shell: described.shell,
    shellKind: described.shellKind,
    user: fields.get("user") || "未知",
    usernameEnv: fields.get("username_env"),
  };
}

/** 解析 cmd 默认 shell 的探测输出。 */
function parseWindowsCmdProbe(output: string): WindowsTargetInfo | undefined {
  const lines = output.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const fields = probeFields(output);
  if (!/^Windows_NT$/i.test(fields.get("os") ?? "")) return undefined;
  const user = lines.find((line) => !line.includes("=")) || "未知";
  return { shell: "cmd", shellKind: "cmd", user, usernameEnv: fields.get("username_env") };
}

/** 把探测行收成字段。 */
function probeFields(output: string): Map<string, string> {
  const fields = new Map<string, string>();
  for (const line of output.split(/\r?\n/)) {
    const match = line.trim().match(/^(os|edition|version|user|username_env)=(.*)$/i);
    if (match?.[1] && match[2] !== undefined) fields.set(match[1].toLowerCase(), match[2].trim());
  }
  return fields;
}

/** 把 PowerShell 版本说成 Windows PowerShell 5.1、PowerShell 7 或其他。 */
function describePowerShell(edition: string, version: string): Pick<WindowsTargetInfo, "shell" | "shellKind"> {
  const match = version.match(/^(\d+)\.(\d+)/);
  const major = match ? Number(match[1]) : NaN;
  const minor = match ? Number(match[2]) : NaN;
  if (/desktop/i.test(edition) && major === 5 && minor === 1) {
    return { shell: "Windows PowerShell 5.1", shellKind: "powershell" };
  }
  if (major >= 7) return { shell: "PowerShell 7", shellKind: "powershell" };
  const detail = [edition, version].filter(Boolean).join(" ");
  return { shell: detail ? `其他（PowerShell ${detail}）` : "其他", shellKind: detail ? "powershell" : "other" };
}

/** 生成 Windows 目标的拒绝说明和本机可直接粘贴的 ssh 调用。 */
function formatWindowsTargetError(profileName: string, profile: RouteSpec, info: WindowsTargetInfo): string {
  const username = info.usernameEnv
    ? `$env:USERNAME 是 ${info.usernameEnv}，这是 sshd 服务环境带进来的，不是登录身份，不要用它判断用户。`
    : "$env:USERNAME 可能是 sshd 服务环境带进来的，不是登录身份，不要用它判断用户。";
  return [
    `Cascade 不支持 Windows 目标 ${profileName}。`,
    `远端 shell：${info.shell}。`,
    `目标用户：${info.user}。${username}`,
    windowsInvocationAdvice(profile, info),
  ].join("\n");
}

/** 按本机 shell 和远端 shell 给出 ssh 调用示例。 */
function windowsInvocationAdvice(profile: RouteSpec, info: WindowsTargetInfo): string {
  const example = windowsSshExample(profile);
  const body = info.shellKind === "powershell"
    ? `里面按远端 ${info.shell} 写，多条语句用分号，不要用未加引号的 &`
    : `里面按远端 ${info.shell} 写`;
  if (!example) return `无法给出直接 ssh 示例。${body}。`;
  const hop = example.singleHop ? "" : `示例只覆盖第一跳 ${example.target}。`;
  if (process.platform === "win32") {
    return `${hop}本机是 PowerShell，用 here-string 调用，避免本地展开 $。${body}：\n${example.command} @'\n'@`;
  }
  return `${hop}本机不是 PowerShell，用单引号调用，避免本地展开 $。${body}：\n${example.command} '命令'`;
}

/** 取第一跳 SSH 目标，供报错里的调用示例使用。 */
function windowsSshExample(profile: RouteSpec): { command: string; target: string; singleHop: boolean } | undefined {
  const layer = profile.route.find((item): item is SshLayer => item.type === "ssh");
  if (!layer) return undefined;
  const target = layer.user && !layer.host.includes("@") ? `${layer.user}@${layer.host}` : layer.host;
  const bits = ["ssh"];
  if (layer.port) bits.push("-p", String(layer.port));
  if (layer.jumpHosts?.length) bits.push("-J", layer.jumpHosts.join(","));
  bits.push("-o", "BatchMode=yes", target);
  return { command: bits.join(" "), target, singleHop: profile.route.length === 1 };
}
