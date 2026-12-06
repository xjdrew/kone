import { useState, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { clearErrors, recordError } from "../error-history";
import { ApiError } from "../api/client";
import { useConsole } from "../context";
import {
  clearStatus,
  removeUndo,
  statusSnapshot,
  statusUndo,
  subscribeStatus,
  type StatusEntry,
} from "../status-history";
import { Button, Status } from "./ui";
import styles from "./status-history.module.css";

export function useStatusHistory() {
  return useSyncExternalStore(subscribeStatus, statusSnapshot);
}
export function StatusCount() {
  const { t } = useTranslation();
  const entries = useStatusHistory();
  const errors = entries.filter((entry) =>
    ["failed", "unknown", "warning"].includes(entry.status),
  ).length;
  return errors ? (
    <span className="errorCount" title={t("status.errorCount")}>
      {errors}
    </span>
  ) : null;
}
function useEntryText() {
  const { t, i18n } = useTranslation();
  return (entry: StatusEntry) => {
    if (entry.errorCode)
      return t(i18n.exists(`api.${entry.errorCode}`) ? `api.${entry.errorCode}` : "api.request");
    if (entry.result) return t(entry.result);
    if (entry.probes && entry.status !== "running") return t("status.probes", entry.probes);
    if (entry.status === "running" && entry.authorizationExpected)
      return t("proxy.awaitingAuthorization");
    if (entry.status === "running" && entry.stage && i18n.exists(`stage.${entry.stage}`))
      return t(`stage.${entry.stage}`);
    return t(`common.${entry.status}`);
  };
}
export function LatestStatus() {
  const { t } = useTranslation();
  const { setTool } = useConsole();
  const entries = useStatusHistory();
  const text = useEntryText();
  const latest = entries.reduce<StatusEntry | undefined>(
    (recent, entry) => (!recent || entry.last > recent.last ? entry : recent),
    undefined,
  );
  return (
    <output className={styles.latest} aria-live="polite">
      {latest ? (
        <button
          onClick={() => setTool("status")}
          title={`${t(latest.key)}${latest.target ? `: ${latest.target}` : ""}: ${text(latest)}`}
        >
          <span className={styles.dot} data-status={latest.status} />
          <span>
            {t(latest.key)}
            {latest.target && <>: {latest.target}</>}
            <span className={styles.summary}> — {text(latest)}</span>
          </span>
        </button>
      ) : (
        <span className="muted">{t("status.ready")}</span>
      )}
    </output>
  );
}
export function StatusHistory() {
  const { t, i18n } = useTranslation();
  const entries = useStatusHistory();
  const text = useEntryText();
  const [busy, setBusy] = useState<string | null>(null);
  return (
    <div className={styles.history}>
      <div className={styles.toolbar}>
        <span className="muted">{t("status.retention")}</span>
        <Button
          tone="quiet"
          disabled={
            !entries.some(
              (entry) =>
                entry.status !== "running" && !(entry.status === "unknown" && entry.operationId),
            )
          }
          onClick={() => {
            clearErrors();
            clearStatus();
          }}
        >
          {t("errors.clear")}
        </Button>
      </div>
      {entries.length ? (
        <ol className={styles.entries}>
          {entries.map((entry) => (
            <li key={entry.id} className={styles.entry}>
              <time
                dateTime={new Date(entry.last).toISOString()}
                title={new Date(entry.last).toLocaleString(i18n.language)}
              >
                {new Date(entry.last).toLocaleTimeString(i18n.language)}
              </time>
              <div className={styles.content}>
                <div className={styles.heading}>
                  <strong>{t(entry.key)}</strong>
                  <Status value={entry.status} />
                  {entry.count > 1 && <span className="pill">×{entry.count}</span>}
                </div>
                {entry.target && <div className={styles.target}>{entry.target}</div>}
                {(entry.result ||
                  entry.errorCode ||
                  entry.probes ||
                  (entry.status === "running" && entry.stage)) && <p>{text(entry)}</p>}
                {(entry.details ||
                  entry.operationId ||
                  entry.version !== undefined ||
                  entry.uncertain) && (
                  <details>
                    <summary>{t("status.details")}</summary>
                    {entry.uncertain && <p>{t("common.uncertain")}</p>}
                    {entry.version !== undefined && (
                      <p>{t("status.version", { version: entry.version })}</p>
                    )}
                    {entry.operationId && (
                      <p className={styles.target}>{t("status.task", { id: entry.operationId })}</p>
                    )}
                    {entry.stage && i18n.exists(`stage.${entry.stage}`) && (
                      <p>{t(`stage.${entry.stage}`)}</p>
                    )}
                    {entry.details && <pre>{entry.details}</pre>}
                  </details>
                )}
              </div>
              {statusUndo(entry.id) && (
                <Button
                  disabled={busy !== null}
                  onClick={async () => {
                    setBusy(entry.id);
                    try {
                      await statusUndo(entry.id)!();
                      removeUndo(entry.id);
                    } catch (error) {
                      if (!(error instanceof ApiError)) recordError(new ApiError("request", 0));
                    } finally {
                      setBusy(null);
                    }
                  }}
                >
                  {t(busy === entry.id ? "common.loading" : "common.undo")}
                </Button>
              )}
            </li>
          ))}
        </ol>
      ) : (
        <p className={styles.empty}>{t("status.empty")}</p>
      )}
    </div>
  );
}
