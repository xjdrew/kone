import * as Dialog from "@radix-ui/react-dialog";
import { useEffect, useId, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useConsole } from "../context";
import { api } from "../api/endpoints";
import { formatBytes, formatNumber, timestamp } from "../domain";
import { Button, ErrorNotice, KeyValues } from "./ui";
import { OutboundName } from "../views/policy";
import styles from "./runtime-status.module.css";

export function RuntimeStatus() {
  const { t } = useTranslation();
  const rateID = useId();
  const { state, connectionError } = useConsole();
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState({ top: 48, right: 12 });
  const trigger = useRef<HTMLButtonElement>(null);
  const pinned = useRef(false);
  const restoreFocus = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const running = state.data_state === "running";
  function place() {
    const rect = trigger.current?.getBoundingClientRect();
    if (rect)
      setPosition({
        top: Math.min(rect.bottom + 6, window.innerHeight - 120),
        right: Math.max(8, Math.min(window.innerWidth - rect.right, window.innerWidth - 408)),
      });
  }
  function close(focus = false) {
    restoreFocus.current = focus;
    pinned.current = false;
    setOpen(false);
  }
  function enter() {
    clearTimeout(timer.current);
    place();
    setOpen(true);
  }
  function leave() {
    clearTimeout(timer.current);
    if (!pinned.current) timer.current = setTimeout(() => close(), 180);
  }
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => {
    if (!open) return;
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [open]);
  const traffic = useQuery({
    queryKey: ["runtime-traffic"],
    queryFn: ({ signal }) => api.flows({ limit: "1" }, signal),
    enabled: open,
    refetchInterval: open ? 3000 : false,
  });
  const dns = useQuery({
    queryKey: ["runtime-dns"],
    queryFn: ({ signal }) => api.dnsStatus(signal),
    enabled: open,
    refetchInterval: open ? 3000 : false,
  });
  const snapshot = traffic.data;
  const totals = snapshot?.totals;
  const dnsStatus = dns.data?.available ? dns.data.status : undefined;
  const count = (value?: number) => (value === undefined ? "—" : formatNumber(value));
  const pools = dnsStatus?.fake_ip_pools;
  const poolCount = (ipv6: boolean) => {
    const selected = pools?.filter((pool) => pool.prefix.includes(":") === ipv6);
    if (!selected) return "—";
    if (!selected.length) return t("stats.noPool");
    return `${count(selected.reduce((n, p) => n + p.used, 0))} / ${count(selected.reduce((n, p) => n + p.capacity, 0))}`;
  };
  const rates = running && !connectionError ? state.totals : undefined;
  return (
    <Dialog.Root
      modal={false}
      open={open}
      onOpenChange={(value) => {
        if (value) enter();
        else close();
      }}
    >
      <Dialog.Trigger asChild>
        <Button
          ref={trigger}
          tone="quiet"
          className={styles.trigger}
          aria-label={t("stats.title")}
          aria-describedby={`${rateID}-up ${rateID}-down`}
          onPointerEnter={(event) => {
            if (event.pointerType !== "touch") enter();
          }}
          onPointerLeave={leave}
          onClick={(event) => {
            event.preventDefault();
            if (pinned.current) close(true);
            else {
              pinned.current = true;
              enter();
            }
          }}
        >
          <span id={`${rateID}-up`} className="mono">
            ↑ {formatBytes(rates?.proxy_upload_rate, true)}
          </span>
          <span id={`${rateID}-down`} className="mono">
            ↓ {formatBytes(rates?.proxy_download_rate, true)}
          </span>
        </Button>
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Content
          className={styles.panel}
          style={{
            top: position.top,
            right: position.right,
            maxHeight: `calc(100dvh - ${position.top + 12}px)`,
          }}
          aria-describedby={undefined}
          onOpenAutoFocus={(event) => {
            if (!pinned.current) event.preventDefault();
          }}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            if (restoreFocus.current) trigger.current?.focus({ preventScroll: true });
          }}
          onEscapeKeyDown={() => {
            restoreFocus.current = true;
          }}
          onPointerEnter={() => clearTimeout(timer.current)}
          onPointerLeave={leave}
          onPointerDownCapture={() => {
            pinned.current = true;
          }}
        >
          <header>
            <Dialog.Title>{t("stats.title")}</Dialog.Title>
            <Button tone="quiet" aria-label={t("common.close")} onClick={() => close(true)}>
              ×
            </Button>
          </header>
          <ErrorNotice error={traffic.error ?? dns.error} />
          {!!connectionError && <p className="dangerText">{t("common.stale")}</p>}
          <section>
            <h3>{t("nav.connections")}</h3>
            <KeyValues
              className={styles.values}
              entries={[
                [
                  t("stats.proxyActive"),
                  count(connectionError ? undefined : running ? state.totals?.proxy_active : 0),
                ],
                [
                  t("stats.allActive"),
                  count(connectionError ? undefined : running ? state.totals?.active : 0),
                ],
                [t("stats.started"), count(totals?.started)],
                [t("traffic.closed"), count(totals?.closed)],
                [t("traffic.failed"), count(totals?.failed)],
                [
                  `${t("traffic.rejected")} / ${t("traffic.canceled")}`,
                  `${count(totals?.rejected)} / ${count(totals?.canceled)}`,
                ],
              ]}
            />
          </section>
          <section>
            <h3>{t("traffic.cumulative")}</h3>
            <p className={styles.note}>
              {snapshot?.started_at
                ? t("traffic.sinceEnabled", { time: timestamp(snapshot.started_at) })
                : t("stats.captureScope")}
            </p>
            <table className={styles.traffic}>
              <thead>
                <tr>
                  <th>{t("common.outbound")}</th>
                  <th>↑ {t("common.upload")}</th>
                  <th>↓ {t("common.download")}</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th>KONE</th>
                  <td>{formatBytes(totals?.upload)}</td>
                  <td>{formatBytes(totals?.download)}</td>
                </tr>
                {snapshot?.outbounds?.map((entry) => (
                  <tr key={entry.other ? "other:" : entry.name}>
                    <th>
                      {entry.other ? (
                        t("traffic.otherOutbounds")
                      ) : (
                        <OutboundName name={entry.name} />
                      )}
                    </th>
                    <td>{formatBytes(entry.upload)}</td>
                    <td>{formatBytes(entry.download)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {snapshot?.frozen && <p className={styles.note}>{t("stats.retained")}</p>}
          </section>
          <section>
            <h3>DNS</h3>
            <KeyValues
              className={styles.values}
              entries={[
                [
                  t("stats.domains"),
                  count(
                    dnsStatus?.fake_ip_ownership_available ? dnsStatus.fake_ip_domains : undefined,
                  ),
                ],
                [t("stats.ipv4"), poolCount(false)],
                [t("stats.ipv6"), poolCount(true)],
                [
                  t("stats.cache"),
                  `${count(dnsStatus?.cache_entries)} / ${count(dnsStatus?.cache_limit)}`,
                ],
                [
                  t("stats.queries"),
                  `${count(dnsStatus?.history_entries)} / ${count(dnsStatus?.history_limit)}`,
                ],
              ]}
            />
            {pools?.map((pool) => (
              <p className={styles.note} key={pool.prefix}>
                <span className="mono">{pool.prefix}</span>{" "}
                {pool.prefix.includes(":") ? "IPv6" : "IPv4"}
                {pool.warning && (
                  <span className="dangerText"> · {t("resolvers.poolCapacity")}</span>
                )}
                {pool.error && <span className="dangerText"> · {pool.error}</span>}
              </p>
            ))}
            {dnsStatus?.retired_fake_ip_pools?.map((prefix) => {
              const pool = dnsStatus.retired_pool_status?.find((p) => p.prefix === prefix);
              return (
                <p className={styles.note} key={prefix}>
                  {t("stats.retiredPool")} <span className="mono">{prefix}</span>{" "}
                  {pool ? `${count(pool.used)} / ${count(pool.capacity)}` : "—"}
                </p>
              );
            })}
            <p className={styles.note}>
              {t("stats.ownershipScope")}
              {dns.data?.frozen && ` ${t("stats.retained")}`}
            </p>
          </section>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
