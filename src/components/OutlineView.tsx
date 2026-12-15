import React, { useEffect, useState, useCallback } from "react";
import {
  Layers,
  Plus,
  Trash2,
  Loader2,
  CheckCircle,
  XCircle,
} from "lucide-react";
import { useI18n } from "../i18n";
import { invoke } from "@tauri-apps/api/core";
import { OutlineServerView, OutlineStatus } from "../types";

export const OutlineView: React.FC = React.memo(() => {
  const { t } = useI18n();
  const [status, setStatus] = useState<OutlineStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [adding, setAdding] = useState(false);
  const [checking, setChecking] = useState(false);
  const [ssUrl, setSsUrl] = useState("");
  const [label, setLabel] = useState("");
  const [mode, setMode] = useState<string>("off");
  const [listenerOn, setListenerOn] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const st: OutlineStatus = await invoke("get_outline_status");
      setStatus(st);
      setMode(st.mode);
      setListenerOn(st.listener_state === "running");
    } catch (e: any) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { reload(); }, [reload]);

  const doSetMode = async (m: string) => {
    setError(null);
    try { const st: OutlineStatus = await invoke("set_outline_mode", { mode: m }); setMode(st.mode); setStatus(st); }
    catch (e: any) { setError(typeof e === "string" ? e : String(e)); }
  };

  const deriveLabel = (raw: string): string => {
    const t = raw.trim();
    // Outline convention: human label after the trailing '#', else last path
    // segment, else the host portion, else first chars of the key.
    if (t.includes("#")) { const h = t.split("#").pop()!.trim(); if (h) return h.slice(0, 48); }
    if (t.includes("@")) { const hp = t.split("@").pop()!.split("?")[0].split("#")[0]; const host = hp.split(":")[0]; if (host) return host; }
    return t.slice(0, 24);
  };
  const doAddServer = async () => {
    if (!ssUrl.trim()) return;
    setAdding(true); setError(null);
    try {
      const useLabel = label.trim() || deriveLabel(ssUrl);
      const st: OutlineStatus = await invoke("set_outline_server", {
        id: null as string | null, label: useLabel, ssUrl: ssUrl.trim(),
      });
      setStatus(st); setSsUrl(""); setLabel("");
    } catch (e: any) { setError(typeof e === "string" ? e : String(e)); }
    finally { setAdding(false); }
  };

  const doRemove = async (id: string) => {
    setError(null);
    try { const st: OutlineStatus = await invoke("remove_outline_server", { id }); setStatus(st); }
    catch (e: any) { setError(typeof e === "string" ? e : String(e)); }
  };

  const doCheckAll = async () => {
    setChecking(true); setError(null);
    try {
      await invoke<unknown>("check_outline_servers");
      const st: OutlineStatus = await invoke("get_outline_status");
      setStatus(st);
    } catch (e: any) { setError(typeof e === "string" ? e : String(e)); }
    finally { setChecking(false); }
  };

  const doToggleListener = async () => {
    setError(null);
    try { const st: OutlineStatus = await invoke("set_outline_listener", { enabled: !listenerOn }); setListenerOn(st.listener_state === "running"); setStatus(st); }
    catch (e: any) { setError(typeof e === "string" ? e : String(e)); }
  };

  const modeOptions: { value: string; label: string }[] = [
    { value: "off", label: t.outline.modeOff },
    { value: "antidpi_priority", label: t.outline.modeAntidpi },
    { value: "outline_priority", label: t.outline.modeOutline },
  ];

  if (loading) {
    return <div className="p-5 text-sm text-ink2">Loading…</div>;
  }

  return (
    <div className="mx-auto max-w-3xl space-y-5 p-4 text-sm">
      <div className="rounded-card border border-line p-4">
        <h2 className="flex items-center gap-2 font-semibold text-ink">
          <Layers className="h-4 w-4" /> {t.nav.outline}
        </h2>
        <p className="mt-1 text-ink2">
          {t.nav.outlineSub}. {t.outline.mode}:{" "}
          <select
            value={mode}
            onChange={(e) => doSetMode(e.target.value)}
            className="t-input t-input-ghost rounded px-2 py-1"
          >
            {modeOptions.map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </select>
        </p>
        <p className="mt-2 text-ink2">
          {t.outline.listener}:{" "}
          <button
            onClick={doToggleListener}
            className="t-btn t-btn-ghost rounded px-3 py-1"
          >
            {listenerOn ? t.outline.stop : t.outline.start}
          </button>{" "}
          <span className="text-xs">
            {status?.listener_state ?? "—"}{":"}{status?.listener_host ?? "127.0.0.1"}:{status?.listener_port ?? 0}
            {status?.listener_port === 0 ? t.outline.noneStored : ""}
          </span>
        </p>
      </div>

      <div className="rounded-card border border-line p-4 space-y-3">
        <h3 className="font-semibold text-ink">{t.outline.addServer}</h3>
        <div className="flex flex-col gap-2">
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder={t.outline.label}
            className="t-input rounded border border-line px-3 py-2"
          />
          <input
            value={ssUrl}
            onChange={(e) => setSsUrl(e.target.value)}
            placeholder={t.outline.keyPlaceholder}
            className="t-input rounded border border-line px-3 py-2 font-mono text-xs"
          />
          <button
            onClick={doAddServer}
            disabled={adding || !ssUrl.trim()}
            className="t-btn t-btn-primary rounded px-4 py-2 w-fit"
          >
            {adding ? <Loader2 className="h-4 w-4 animate-spin inline" /> : <Plus className="h-4 w-4 inline" />} {t.outline.add}
          </button>
        </div>
        {error && <p className="text-danger text-xs">{error}</p>}
      </div>

      <div className="rounded-card border border-line p-4 space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-ink">{t.outline.status}</h3>
          <button
            onClick={doCheckAll}
            disabled={checking}
            className="t-btn t-btn-ghost rounded px-3 py-1 text-xs"
          >
            {checking ? <Loader2 className="h-3 w-3 animate-spin inline" /> : null} {t.outline.checkAll}
          </button>
        </div>
        {(status?.servers?.length ?? 0) === 0 && <p className="text-ink2 text-xs">{t.outline.noneStored}</p>}
        {status?.servers.map((s: OutlineServerView) => (
          <div
            key={s.id}
            className="flex items-center justify-between gap-2 rounded border border-line/50 px-3 py-2"
          >
            <div className="min-w-0">
              <p className="truncate font-medium text-ink">
                {s.label}{s.has_ss_url ? "" : " (no key)"}
              </p>
              <p className="text-xs text-ink2">
                {s.last_check
                  ? s.last_check.reachable
                    ? <><CheckCircle className="h-3 w-3 inline text-success" /> {t.outline.reachable}</>
                    : <><XCircle className="h-3 w-3 inline text-danger" /> {t.outline.unreachable}</>
                  : t.outline.neverChecked}
                {s.last_check?.detail ? ` — ${s.last_check.detail}` : ""}
              </p>
            </div>
            <button
              onClick={() => doRemove(s.id)}
              className="t-btn t-btn-ghost rounded px-2 py-1 shrink-0"
            >
              <Trash2 className="h-3 w-3" />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
});