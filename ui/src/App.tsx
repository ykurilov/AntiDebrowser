import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Shield, RefreshCw, CheckCircle2, AlertCircle } from "lucide-react";

interface CoreHealth {
  app_id: string;
  version: string;
  engine: string;
}

interface PingResponse {
  ok: boolean;
  appName: string;
  core: CoreHealth;
}

export function App() {
  const [status, setStatus] = useState<PingResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const runPing = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await invoke<PingResponse>("ping");
      setStatus(res);
    } catch (err) {
      setStatus(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void runPing();
  }, [runPing]);

  return (
    <div className="min-h-screen flex flex-col select-none bg-[#f5f5f7] text-[#1d1d1f] dark:bg-[#1c1c1e] dark:text-[#f5f5f7]">
      {/* Native macOS overlay titlebar drag area (leaves room for traffic lights on the left) */}
      <header
        data-tauri-drag-region
        className="h-11 flex items-center justify-between pl-20 pr-4 border-b border-black/8 dark:border-white/10 bg-white/70 dark:bg-[#242426]/80 backdrop-blur-md"
      >
        <div className="flex items-center gap-2 pointer-events-none">
          <Shield className="w-4 h-4 text-[#1C89BF]" />
          <span className="text-[13px] font-semibold tracking-tight">AntiDebrowser</span>
        </div>
        <span className="text-[11px] font-medium text-black/45 dark:text-white/45 pointer-events-none tabular-nums">
          Chromium Engine · Stage 0
        </span>
      </header>

      <main className="flex-1 flex items-center justify-center p-8">
        <section className="w-full max-w-md rounded-2xl border border-black/8 dark:border-white/10 bg-white dark:bg-[#2c2c2e] p-6 shadow-xs">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-[#15B392] via-[#1C89BF] to-[#225EE3] flex items-center justify-center text-white">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <h1 className="text-base font-semibold leading-tight">AntiDebrowser</h1>
                <p className="text-xs text-black/55 dark:text-white/55">
                  Rust Core + Tauri v2 Skeleton
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void runPing()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-black/10 dark:border-white/15 bg-black/[0.03] dark:bg-white/[0.06] px-3 py-1.5 text-xs font-medium hover:bg-black/[0.06] dark:hover:bg-white/[0.12] transition disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              Ping
            </button>
          </div>

          {status && (
            <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/20 p-3.5 text-xs space-y-1.5">
              <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="w-4 h-4" />
                IPC-связь с Rust-ядром активна
              </div>
              <dl className="grid grid-cols-2 gap-y-1 text-black/70 dark:text-white/70 tabular-nums pt-1">
                <dt className="text-black/45 dark:text-white/45">Идентификатор</dt>
                <dd className="text-right font-mono text-[11px]">{status.core.app_id}</dd>
                <dt className="text-black/45 dark:text-white/45">Версия ядра</dt>
                <dd className="text-right font-mono text-[11px]">{status.core.version}</dd>
                <dt className="text-black/45 dark:text-white/45">Движок</dt>
                <dd className="text-right font-mono text-[11px]">{status.core.engine}</dd>
              </dl>
            </div>
          )}

          {error && (
            <div className="rounded-xl bg-amber-500/10 border border-amber-500/20 p-3.5 text-xs">
              <div className="flex items-center gap-1.5 font-medium text-amber-800 dark:text-amber-300">
                <AlertCircle className="w-4 h-4 shrink-0" />
                Tauri IPC недоступен в браузерном предпросмотре
              </div>
              <p className="mt-1 text-black/60 dark:text-white/60 break-all">{error}</p>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
