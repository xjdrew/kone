// oxlint-disable jsx-a11y/prefer-tag-over-role -- A focusable ARIA splitter is an interactive separator, unlike a decorative hr.
import { toolTabs, type ToolTab } from "../tool-panel";
import { StatusHistory, StatusCount } from "../components/status-history";
import { DiagnosticTarget } from "../components/diagnostic-target";
import {
  diagnosticElapsed,
  diagnosticHistoryKey,
  readDiagnosticHistory,
  rememberDiagnostic,
  type DiagnosticHistoryEntry,
} from "../diagnostic-history";
import { diagnosticRequest } from "../diagnostic-request";
import { useEffect, useState, useRef, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useConsole, useWorkspaceState } from "../context";
import { api } from "../api/endpoints";
import {
  ActionMenu,
  Button,
  Details,
  Empty,
  ErrorNotice,
  Field,
  KeyValues,
  Status,
  Toggle,
} from "../components/ui";
import { OutboundName } from "./policy";
import { useTargetActions } from "./traffic";
import { timestamp, targetHost } from "../domain";
import type { Json, Operation } from "../model";
import styles from "./tools.module.css";

export function Tools() {
  const { t } = useTranslation();
  const { tool, setTool } = useConsole();
  const panel = useRef<HTMLElement>(null);
  const origin = useRef<HTMLElement | null>(null);
  const initialTab = useRef(tool);
  const drag = useRef<{ y: number; height: number } | null>(null);
  const [available, setAvailable] = useState(600);
  const [height, setHeight] = useState(() => {
    try {
      const saved = Number(localStorage.getItem("kone.tools.height"));
      return saved >= 120 && saved <= 2000 ? saved : 320;
    } catch {
      return 320;
    }
  });
  const maximum = Math.max(80, available - 120);
  const minimum = Math.min(180, maximum);
  const actualHeight = Math.round(Math.min(maximum, Math.max(minimum, height)));
  function resize(next: number) {
    const value = Math.round(Math.min(maximum, Math.max(minimum, next)));
    setHeight(value);
    try {
      localStorage.setItem("kone.tools.height", String(value));
    } catch {
      /* Resizing remains available. */
    }
  }
  useEffect(() => {
    const main = document.querySelector("main");
    const container = panel.current?.parentElement;
    if (!main || !container) return;
    const measure = () => {
      const chrome = Array.from(container.children).filter(
        (child) =>
          child !== main &&
          child !== panel.current &&
          !["absolute", "fixed"].includes(getComputedStyle(child).position),
      );
      setAvailable(
        Math.max(
          0,
          container.clientHeight -
            chrome.reduce((sum, child) => sum + child.getBoundingClientRect().height, 0),
        ),
      );
    };
    const observer = new ResizeObserver(measure);
    observer.observe(container);
    observer.observe(main);
    Array.from(container.children).forEach((child) => {
      if (child !== panel.current && child !== main) observer.observe(child);
    });
    measure();
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    origin.current =
      document.activeElement !== document.body
        ? (document.activeElement as HTMLElement)
        : document.querySelector<HTMLElement>(`[data-tool="${initialTab.current}"]`);
    return () => {
      if (origin.current?.isConnected) origin.current.focus();
    };
  }, []);
  useEffect(() => {
    panel.current?.querySelector<HTMLButtonElement>('[role="tab"][aria-selected="true"]')?.focus();
  }, [tool]);
  const content = {
    status: <StatusHistory />,
    diagnostics: <Diagnostics />,
    logs: <Logs />,
  } satisfies Record<ToolTab, ReactNode>;
  return (
    <section
      ref={panel}
      id="tool-panel"
      className={styles.tools}
      style={{ height: actualHeight }}
      aria-label={t("tools.title")}
    >
      {/* A focusable ARIA window splitter needs pointer and keyboard handlers. */}
      <div
        role="separator"
        className={styles.resize}
        tabIndex={0}
        aria-orientation="horizontal"
        aria-label={t("tools.resize")}
        aria-controls="tool-panel"
        aria-valuemin={minimum}
        aria-valuemax={maximum}
        aria-valuenow={actualHeight}
        aria-valuetext={t("tools.height", { height: actualHeight })}
        onPointerDown={(event) => {
          if (event.button !== 0) return;
          drag.current = { y: event.clientY, height: actualHeight };
          event.currentTarget.setPointerCapture(event.pointerId);
          event.currentTarget.focus();
        }}
        onPointerMove={(event) => {
          if (drag.current) resize(drag.current.height + drag.current.y - event.clientY);
        }}
        onPointerUp={() => {
          drag.current = null;
        }}
        onPointerCancel={() => {
          drag.current = null;
        }}
        onLostPointerCapture={() => {
          drag.current = null;
        }}
        onKeyDown={(event) => {
          const next =
            event.key === "ArrowUp"
              ? actualHeight + 20
              : event.key === "ArrowDown"
                ? actualHeight - 20
                : event.key === "Home"
                  ? minimum
                  : event.key === "End"
                    ? maximum
                    : null;
          if (next !== null) {
            event.preventDefault();
            resize(next);
          }
        }}
      />
      <header>
        <div role="tablist" aria-label={t("tools.title")}>
          {toolTabs.map((tab, index) => (
            <button
              key={tab}
              id={`tool-tab-${tab}`}
              role="tab"
              aria-controls={`tool-content-${tab}`}
              aria-selected={tool === tab}
              tabIndex={tool === tab ? 0 : -1}
              onClick={() => setTool(tab)}
              onKeyDown={(event) => {
                const next =
                  event.key === "ArrowRight"
                    ? (index + 1) % toolTabs.length
                    : event.key === "ArrowLeft"
                      ? (index + toolTabs.length - 1) % toolTabs.length
                      : event.key === "Home"
                        ? 0
                        : event.key === "End"
                          ? toolTabs.length - 1
                          : -1;
                if (next >= 0) {
                  event.preventDefault();
                  setTool(toolTabs[next]!);
                }
              }}
            >
              {t(`nav.${tab}`)} {tab === "status" && <StatusCount />}
            </button>
          ))}
        </div>
        <Button tone="quiet" onClick={() => setTool(null)} aria-label={t("common.close")}>
          ×
        </Button>
      </header>
      <div
        className={styles.body}
        role="tabpanel"
        id={`tool-content-${tool}`}
        aria-labelledby={`tool-tab-${tool}`}
      >
        {tool && content[tool]}
      </div>
    </section>
  );
}

function Diagnostics() {
  const { t } = useTranslation();
  const context = useConsole();
  const [target, setTarget] = useWorkspaceState("tools.target", context.diagnosticTarget || "");
  const [outbound, setOutbound] = useWorkspaceState(
    "tools.outbound",
    context.document?.config.outbounds.find((item) => item.enabled !== false)?.name ?? "direct",
  );
  const [mode, setMode] = useWorkspaceState<"connection" | "dns">("tools.mode", "connection");
  const [history, setHistory] = useState(() => {
    try {
      return readDiagnosticHistory(localStorage.getItem(diagnosticHistoryKey));
    } catch {
      return readDiagnosticHistory(null);
    }
  });
  function saveHistory(entries: DiagnosticHistoryEntry[]) {
    setHistory(entries);
    try {
      localStorage.setItem(diagnosticHistoryKey, JSON.stringify(entries));
    } catch {
      /* Diagnostics remain usable when browser storage is unavailable. */
    }
  }
  const protocol = mode === "dns" ? "dns" : "tcp";
  const [tls, setTLS] = useWorkspaceState("tools.tls", false);
  const [dnsName, setDNSName] = useWorkspaceState("tools.dnsName", "example.com");
  const [dnsType, setDNSType] = useWorkspaceState("tools.dnsType", "A");
  const currentTarget = mode === "dns" ? dnsName : target;
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const tasks = useQuery({
    queryKey: ["operations"],
    queryFn: ({ signal }) => api.operations(signal),
    refetchInterval: (query) =>
      query.state.data?.operations.some((item) => item.status === "running") ? 1500 : false,
  });
  useEffect(() => {
    // Synchronize a target selected outside the diagnostic form.
    // oxlint-disable-next-line react/set-state-in-effect
    if (context.diagnosticTarget) {
      setTarget(context.diagnosticTarget);
      setMode("connection");
      context.diagnose("");
    }
  }, [context, setTarget, setMode]);
  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const request = diagnosticRequest(
        currentTarget.trim(),
        outbound,
        protocol,
        tls,
        dnsName.trim(),
        dnsType,
      );
      const operation =
        mode === "dns"
          ? await api.diagnoseDNS({ name: dnsName.trim(), type: dnsType })
          : await api.diagnose(request);
      saveHistory(
        rememberDiagnostic(history, {
          mode,
          target: currentTarget.trim(),
          tls: request.tls,
          ...(mode === "dns" ? { dnsName, dnsType: dnsType as "A" | "AAAA" } : {}),
        }),
      );
      context.track(operation);
      await tasks.refetch();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  }
  const operations =
    tasks.data?.operations.filter(
      (item) =>
        item.kind.includes("diagnos") &&
        (mode === "dns" ? item.protocol === "dns" : !item.protocol || item.protocol === "tcp"),
    ) ?? [];
  return (
    <div className={styles.diagnostics}>
      <form
        className={styles.probeForm}
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <h2 className={styles.diagnosticTitle}>{t("diagnostics.title")}</h2>
        <fieldset className={styles.diagnosticModes}>
          <legend className="srOnly">{t("diagnostics.mode")}</legend>
          <button
            type="button"
            aria-pressed={mode === "connection"}
            onClick={() => setMode("connection")}
          >
            {t("diagnostics.connectionMode")}
          </button>
          <button type="button" aria-pressed={mode === "dns"} onClick={() => setMode("dns")}>
            {t("diagnostics.dnsMode")}
          </button>
        </fieldset>
        <DiagnosticTarget
          label={t(mode === "dns" ? "diagnostics.dnsName" : "diagnostics.target")}
          value={currentTarget}
          history={history.filter((entry) => entry.mode === mode)}
          placeholder="example.com"
          onChange={
            mode === "dns"
              ? setDNSName
              : (value) => {
                  setTarget(value);
                  if (!targetHost(value).port) setTLS(false);
                }
          }
          onClear={() => saveHistory(history.filter((entry) => entry.mode !== mode))}
          onSelect={(entry) => {
            if (entry.mode === "dns") {
              setDNSName(entry.target);
              setDNSType(entry.dnsType ?? "A");
            } else {
              setTarget(entry.target);
              setTLS(entry.tls);
            }
          }}
        />
        {protocol === "tcp" ? (
          <>
            <Field label={t("common.outbound")}>
              <select
                aria-label={t("common.outbound")}
                value={outbound}
                onChange={(event) => setOutbound(event.target.value)}
              >
                <option value="direct">{t("outbounds.direct")}</option>
                {context.document?.config.outbounds.map((item) => (
                  <option key={item.id} value={item.name} disabled={item.enabled === false}>
                    {item.name}
                  </option>
                ))}
              </select>
            </Field>
            <Toggle
              checked={target === "149.154.167.50:443" ? false : tls}
              disabled={target === "149.154.167.50:443"}
              onChange={setTLS}
              label={t("diagnostics.tls")}
            />
            <small className="muted">{t("diagnostics.defaultPort")}</small>
          </>
        ) : (
          <Field label={t("diagnostics.dnsType")}>
            <select value={dnsType} onChange={(event) => setDNSType(event.target.value)}>
              <option>A</option>
              <option>AAAA</option>
            </select>
          </Field>
        )}
        <small className="muted">
          {t(
            mode === "dns"
              ? "diagnostics.dnsHint"
              : target === "149.154.167.50:443"
                ? "diagnostics.telegramHint"
                : "diagnostics.compare",
          )}
        </small>
        <Button tone="primary" type="submit" disabled={!context.admin || busy}>
          {t(mode === "dns" ? "diagnostics.startDNS" : "diagnostics.start")}
        </Button>
        <ErrorNotice error={error || tasks.error} />
      </form>
      <div className={styles.results}>
        <div className={styles.resultsHeading}>
          <span>{t(mode === "dns" ? "diagnostics.dnsQueryResult" : "diagnostics.target")}</span>
          <span>{t(mode === "dns" ? "diagnostics.resolver" : "common.outbound")}</span>
          <span>{t("diagnostics.latency")}</span>
          <span>{t("common.status")}</span>
        </div>
        {!operations.length ? (
          <Empty
            title={t(mode === "dns" ? "diagnostics.dnsEmpty" : "diagnostics.empty")}
            description={t(
              mode === "dns" ? "diagnostics.dnsPathsHint" : "diagnostics.notApplication",
            )}
          />
        ) : (
          operations.map((operation) => (
            <DiagnosticTask
              key={operation.id}
              operation={operation}
              onCancel={async () => {
                try {
                  await api.cancel(operation.id);
                  await tasks.refetch();
                } catch (caught) {
                  setError(caught);
                }
              }}
            />
          ))
        )}
      </div>
    </div>
  );
}
function DiagnosticTask({ operation, onCancel }: { operation: Operation; onCancel: () => void }) {
  const { t } = useTranslation();
  const { admin } = useConsole();
  const result = operation.result;
  const rawRows = Array.isArray(result)
    ? result
    : result && typeof result === "object" && "results" in result && Array.isArray(result.results)
      ? result.results
      : [];
  const rows: Json[] = operation.outbounds?.length
    ? operation.outbounds.map(
        (name) =>
          rawRows.find(
            (row) => row && typeof row === "object" && !Array.isArray(row) && row.outbound === name,
          ) ?? {
            target: operation.target ?? "",
            outbound: name,
            protocol: operation.protocol ?? "tcp",
            status: operation.status === "running" ? "pending" : "not_run",
            stage: operation.stage,
          },
      )
    : rawRows;
  return (
    <article className={styles.task}>
      <header>
        <span className="muted">{timestamp(operation.started_at)}</span>
        {operation.status === "running" && (
          <Button onClick={onCancel} disabled={!admin}>
            {t("diagnostics.cancel")}
          </Button>
        )}
      </header>
      {rows.map((row, index) =>
        row && typeof row === "object" && !Array.isArray(row) ? (
          <DiagnosticResult key={index} result={row} />
        ) : null,
      )}
      {operation.error && <Details value={{ error: operation.error }} />}
    </article>
  );
}
function DiagnosticResult({ result }: { result: Record<string, Json> }) {
  const { t } = useTranslation();
  const target = String(result.target ?? "");
  const dnsQuery = result.protocol === "dns";
  const actions = useTargetActions(target, dnsQuery ? "" : String(result.protocol ?? "tcp"));
  const running = result.status === "running" || result.status === "testing";
  const pending = running || result.status === "pending";
  const protocols =
    result.protocols && typeof result.protocols === "object" && !Array.isArray(result.protocols)
      ? result.protocols
      : {};
  return (
    <details className={styles.result}>
      <summary className={styles.resultSummary} aria-busy={running}>
        <span className={styles.target}>
          <code>{target || "—"}</code>
          <small>
            {dnsQuery
              ? String(result.dns_type ?? "")
              : result.protocol === "udp"
                ? `${result.dns_name ?? "DNS"} · ${result.dns_type ?? ""}`
                : protocols.tls &&
                    typeof protocols.tls === "object" &&
                    !Array.isArray(protocols.tls) &&
                    protocols.tls.tested
                  ? "TCP + TLS"
                  : "TCP"}
          </small>
        </span>
        {dnsQuery ? (
          <span>{t(`diagnostics.resolver.${result.outbound}`)}</span>
        ) : (
          <OutboundName name={String(result.outbound ?? "")} />
        )}
        <span className="mono numeric">
          {pending ? "—" : diagnosticElapsed(result.duration_ms)}
        </span>
        <span className={styles.resultState}>
          {running && <span className={styles.spinner} aria-hidden="true" />}
          <Status value={String(result.status ?? "unknown")} />
        </span>
      </summary>
      <div className={styles.resultDetails}>
        <div className="actions">
          <strong>{t(`stage.${result.stage}`, { defaultValue: t("common.details") })}</strong>
          <span className="spacer" />
          <ActionMenu actions={actions} />
        </div>
        <KeyValues
          entries={
            dnsQuery
              ? [
                  [t("diagnostics.elapsed"), diagnosticElapsed(result.duration_ms)],
                  [
                    t("diagnostics.scope"),
                    t(`diagnostics.scope.${result.scope}`, { defaultValue: "—" }),
                  ],
                  [t("diagnostics.responseCode"), String(result.dns_rcode || "—")],
                  [
                    t("common.version"),
                    result.outbound === "kone" ? String(result.config_version ?? "—") : "—",
                  ],
                ]
              : [
                  [t("diagnostics.elapsed"), diagnosticElapsed(result.duration_ms)],
                  [t("diagnostics.endpointElapsed"), diagnosticElapsed(result.connect_latency_ms)],
                  [t("outbounds.endpoint"), String(result.remote_address || "—")],
                  [t("common.version"), String(result.config_version ?? "—")],
                ]
          }
        />
        {dnsQuery && (
          <div className={styles.dnsAnswers}>
            <strong>{t("diagnostics.answers")}</strong>
            {Array.isArray(result.dns_answers) && result.dns_answers.length ? (
              result.dns_answers.map((answer, index) => <code key={index}>{String(answer)}</code>)
            ) : (
              <span className="muted">{t("diagnostics.noAnswers")}</span>
            )}
            {Array.isArray(result.dns_virtual_addresses) &&
              result.dns_virtual_addresses.length > 0 && (
                <span className="muted">{t("diagnostics.virtualAnswers")}</span>
              )}
          </div>
        )}
        <p className="muted">
          {t(
            dnsQuery
              ? "diagnostics.dnsPathsHint"
              : result.protocol === "udp"
                ? "diagnostics.dnsElapsedHint"
                : "diagnostics.elapsedHint",
          )}
        </p>
        <div className={styles.protocolChecks}>
          {Object.entries(protocols).map(([name, value]) => {
            const check = value && typeof value === "object" && !Array.isArray(value) ? value : {};
            return (
              <div key={name}>
                <span className="mono">{name.toUpperCase()}</span>
                <Status value={String(check.status ?? "unknown")} />
                <span className="muted">
                  {t(check.tested ? "diagnostics.measured" : "diagnostics.notMeasured")}
                </span>
              </div>
            );
          })}
        </div>
        {result.message && <p className={styles.technicalMessage}>{String(result.message)}</p>}
        <Details value={result} />
      </div>
    </details>
  );
}
function Logs() {
  const { t } = useTranslation();
  const [filters, setFilters] = useWorkspaceState<Record<string, string>>("logs.filters", {
    min_level: "info",
    limit: "50",
    source: "",
    from: "",
    to: "",
  });
  const [applied, setApplied] = useWorkspaceState("logs.applied", filters);
  const [cursor, setCursor] = useWorkspaceState<{ before?: string; after?: string }>(
    "logs.cursor",
    {},
  );
  const [paused, setPaused] = useWorkspaceState("logs.paused", false);
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState<unknown>();
  const history = !!cursor.before || !!cursor.after;
  const data = useQuery({
    queryKey: ["logs", applied, cursor],
    queryFn: ({ signal }) => api.logs({ ...applied, ...cursor }, signal),
    refetchInterval: history || paused || editing ? false : 2000,
  });
  const records = data.data?.records ?? [];
  function apply() {
    setError(null);
    try {
      const next = { ...filters };
      for (const key of ["from", "to"])
        if (next[key]) next[key] = new Date(next[key]).toISOString();
      if (next.from && next.to && next.from > next.to) throw new Error(t("common.fieldError"));
      setApplied(next);
      setCursor({});
      setEditing(false);
    } catch (caught) {
      setError(caught);
    }
  }
  return (
    <div className={styles.logView}>
      <form
        className="toolbar"
        onSubmit={(event) => {
          event.preventDefault();
          apply();
        }}
      >
        <select
          onFocus={() => setEditing(true)}
          aria-label={t("logs.level")}
          value={filters.min_level}
          onChange={(event) => setFilters({ ...filters, min_level: event.target.value })}
        >
          {["debug", "info", "warn", "error"].map((level) => (
            <option key={level}>{level}</option>
          ))}
        </select>
        <select
          onFocus={() => setEditing(true)}
          aria-label={t("common.source")}
          value={filters.source}
          onChange={(event) => setFilters({ ...filters, source: event.target.value })}
        >
          <option value="">
            {t("common.source")}: {t("common.all")}
          </option>
          {["management", "desktop", "helper"].map((source) => (
            <option key={source}>{source}</option>
          ))}
        </select>
        <select
          aria-label={t("common.count")}
          value={filters.limit}
          onChange={(event) => setFilters({ ...filters, limit: event.target.value })}
        >
          {[50, 100, 200].map((count) => (
            <option key={count}>{count}</option>
          ))}
        </select>
        <details>
          <summary>{t("common.time")}</summary>
          <div className="actions">
            <Field label={t("logs.from")}>
              <input
                type="datetime-local"
                onFocus={() => setEditing(true)}
                value={filters.from}
                onChange={(event) => setFilters({ ...filters, from: event.target.value })}
              />
            </Field>
            <Field label={t("logs.to")}>
              <input
                type="datetime-local"
                onFocus={() => setEditing(true)}
                value={filters.to}
                onChange={(event) => setFilters({ ...filters, to: event.target.value })}
              />
            </Field>
          </div>
        </details>
        <Button type="submit">{t("common.apply")}</Button>
        <span className="spacer" />
        <Button
          onClick={() => {
            setPaused(!paused);
            setEditing(false);
          }}
        >
          {t(paused ? "common.resume" : "common.freeze")}
        </Button>
      </form>
      <ErrorNotice error={error || data.error} />
      <div className="tableWrap">
        <table className="dataTable">
          <thead>
            <tr>
              {["common.time", "logs.level", "common.source", "logs.message", "common.details"].map(
                (key) => (
                  <th key={key}>{t(key)}</th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {records.map((record) => (
              <tr key={record.id}>
                <td className="mono nowrap muted">{timestamp(record.time)}</td>
                <td
                  className={
                    record.level.toLowerCase() === "error" ? "dangerText mono" : "mono muted"
                  }
                >
                  {record.level}
                </td>
                <td>{record.source}</td>
                <td className={styles.message}>{record.message}</td>
                <td>
                  <Details value={record} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!records.length && <Empty title={t("logs.empty")} />}
      </div>
      <div className="tableFoot">
        {history && <span>{t("logs.history")}</span>}
        {data.data?.gap && <span>{t("common.truncated")}</span>}
        <Button
          disabled={!records.length}
          onClick={() => {
            setCursor({ before: records[0].id });
            setEditing(false);
          }}
        >
          {t("logs.older")}
        </Button>
        <Button
          disabled={!history || !records.length}
          onClick={() => setCursor({ after: records.at(-1)!.id })}
        >
          {t("logs.newer")}
        </Button>
        <Button
          onClick={() => {
            setCursor({});
            setPaused(false);
            setEditing(false);
          }}
        >
          {t("common.latest")}
        </Button>
        <span className="mono">
          {records.length} / {data.data?.capacity ?? "—"}
        </span>
      </div>
    </div>
  );
}
