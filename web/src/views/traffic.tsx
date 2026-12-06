import { ConnectionHealth } from "./connection-health";
import { copyText } from "../browser";
import { dnsAnswerLines, dnsQueryAge, groupBusinessDNSQueries } from "../dns-observations";
import { Fragment, useDeferredValue, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useConsole, useWorkspaceState } from "../context";
import { api } from "../api/endpoints";
import { exactRule, flowTarget, formatBytes, formatNumber, groupFlows, timestamp } from "../domain";
import {
  ActionMenu,
  Button,
  ContextActions,
  Details,
  Empty,
  ErrorNotice,
  KeyValues,
  Status,
  Toggle,
  type Action,
} from "../components/ui";
import { OutboundName } from "./policy";
import type { DNSQuery, Flow, TrafficFilter, Traffic } from "../model";
import styles from "./traffic.module.css";

export function useTargetActions(target: string, protocol?: string): Action[] {
  const { t } = useTranslation();
  const context = useConsole();
  const draft = (outbound: string) =>
    context.setRuleDraft({ ...exactRule(target, protocol), outbound });
  return [
    {
      id: "direct",
      label: t("traffic.direct"),
      run: () => draft("direct"),
      disabled: !context.admin || !target,
    },
    ...(context.document?.config.outbounds
      .filter((item) => item.enabled !== false)
      .map((item) => ({
        id: item.id,
        label: `${t("traffic.proxy")} ${item.name}`,
        run: () => draft(item.name),
        disabled: !context.admin || !target,
      })) ?? []),
    {
      id: "reject",
      label: t("traffic.reject"),
      run: () => draft("reject"),
      disabled: !context.admin || !target,
    },
    {
      id: "diagnose",
      label: t("traffic.diagnose"),
      run: () => context.diagnose(target),
      disabled: !context.admin || !target,
    },
    {
      id: "copy",
      disabled: !target,
      label: t("common.copy"),
      run: () => {
        void copyText(target)
          .then(() => context.notify({ key: "status.action.copyTarget", target }))
          .catch((error: Error) =>
            context.notify({ key: "access.copyFailed", target, details: error.message }),
          );
      },
    },
  ];
}
export function TrafficView() {
  const { t } = useTranslation();
  const search = useSearch({ from: "/traffic" });
  const navigate = useNavigate();
  const [target, setTarget] = useWorkspaceState("traffic.target", search.target);
  const filterTarget = useDeferredValue(target);
  const [protocol, setProtocol] = useWorkspaceState("traffic.protocol", "");
  const [status, setStatus] = useWorkspaceState("traffic.status", "");
  const [outbound, setOutbound] = useWorkspaceState("traffic.outbound", "");
  const [frozen, setFrozen] = useWorkspaceState<Traffic | null>("traffic.frozen", null);
  const [liveEnabled, setLiveEnabled] = useWorkspaceState("traffic.live", true);
  const [selected, setSelected] = useWorkspaceState<Flow | null>("traffic.selected", null);
  const context = useConsole();
  const [rule, setRule] = useWorkspaceState("traffic.rule", "");
  const [since, setSince] = useWorkspaceState("traffic.since", "");
  const [until, setUntil] = useWorkspaceState("traffic.until", "");
  useEffect(() => {
    // Router drill-downs intentionally replace only the target filter.
    // oxlint-disable-next-line react/set-state-in-effect
    setTarget(search.target);
  }, [search.target, setTarget]);
  const filter: TrafficFilter =
    search.view === "overview"
      ? { status: context.state.data_state === "running" ? "active-proxy" : undefined, limit: "20" }
      : {
          target: filterTarget || undefined,
          protocol: protocol || undefined,
          status: status || undefined,
          outbound: outbound || undefined,
          rule_id: rule || undefined,
          since: search.window_start || (since ? new Date(since).toISOString() : undefined),
          until: search.window_end || (until ? new Date(until).toISOString() : undefined),
          anchor: search.anchor || undefined,
          path_ids: search.path_ids || undefined,
          flow_ids: search.flow_ids || undefined,
          limit: "200",
        };
  const result = useQuery({
    queryKey: ["traffic", filter],
    queryFn: ({ signal }) => api.flows(filter, signal),
    enabled: search.view !== "dns" && !frozen,
    refetchInterval: search.anchor || !liveEnabled ? false : 1500,
    refetchOnWindowFocus: liveEnabled && !search.anchor,
    refetchOnReconnect: liveEnabled && !search.anchor,
  });
  const data = frozen ?? result.data;
  const liveActive = liveEnabled && !search.anchor;
  function changeFilter() {
    setFrozen(null);
  }
  function live() {
    setLiveEnabled(true);
    changeFilter();
    void navigate({
      to: "/traffic",
      search: {
        ...search,
        anchor: "",
        path_ids: "",
        flow_ids: "",
        window_start: undefined,
        window_end: undefined,
      },
    });
  }
  const filters = (
    <div className="toolbar">
      <input
        type="search"
        data-search
        aria-label={t("common.target")}
        placeholder={t("common.target")}
        value={target}
        onChange={(event) => {
          setTarget(event.target.value);
          void navigate({
            to: "/traffic",
            search: { ...search, target: event.target.value },
            replace: true,
          });
          changeFilter();
        }}
      />
      {search.view !== "dns" && (
        <>
          <select
            aria-label={t("common.protocol")}
            value={protocol}
            onChange={(event) => {
              setProtocol(event.target.value);
              changeFilter();
            }}
          >
            <option value="">
              {t("common.protocol")}: {t("common.all")}
            </option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <select
            aria-label={t("common.status")}
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              changeFilter();
            }}
          >
            <option value="">
              {t("common.status")}: {t("common.all")}
            </option>
            {["active", "active-proxy", "closed", "failed", "rejected", "canceled"].map((value) => (
              <option key={value} value={value}>
                {t(`traffic.${value}`)}
              </option>
            ))}
          </select>
          <select
            aria-label={t("common.outbound")}
            value={outbound}
            onChange={(event) => {
              setOutbound(event.target.value);
              changeFilter();
            }}
          >
            <option value="">
              {t("common.outbound")}: {t("common.all")}
            </option>
            {[
              "direct",
              "reject",
              ...(context.document?.config.outbounds.map((item) => item.name) ?? []),
            ].map((value) => (
              <option key={value} value={value}>
                {["direct", "reject"].includes(value) ? t(`outbounds.${value}`) : value}
              </option>
            ))}
          </select>
        </>
      )}
      {search.view !== "dns" && (
        <details className="filterDetails">
          <summary>{t("common.filters")}</summary>
          <div className="toolbar">
            <select
              aria-label={t("traffic.rule")}
              value={rule}
              onChange={(event) => {
                setRule(event.target.value);
                changeFilter();
              }}
            >
              <option value="">
                {t("traffic.rule")}: {t("common.all")}
              </option>
              {context.document?.config.rules.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.type} {item.pattern} → {item.outbound}
                </option>
              ))}
            </select>
            <label>
              {t("logs.from")}
              <input
                type="datetime-local"
                value={since}
                onChange={(event) => {
                  setSince(event.target.value);
                  changeFilter();
                }}
              />
            </label>
            <label>
              {t("logs.to")}
              <input
                type="datetime-local"
                value={until}
                onChange={(event) => {
                  setUntil(event.target.value);
                  changeFilter();
                }}
              />
            </label>
          </div>
        </details>
      )}
      {(target || protocol || status || outbound || rule || since || until || search.anchor) && (
        <Button
          tone="quiet"
          onClick={() => {
            setTarget("");
            setProtocol("");
            setStatus("");
            setOutbound("");
            setRule("");
            setSince("");
            setUntil("");
            live();
          }}
        >
          {t("common.resetFilters")}
        </Button>
      )}
    </div>
  );
  return (
    <section className="view">
      <header className="viewHeader">
        <div>
          <h1>
            {t(
              search.view === "overview"
                ? "health.overviewTitle"
                : search.view === "dns"
                  ? "dns.title"
                  : "nav.connections",
            )}
          </h1>
        </div>
        <div className="actions">
          <Button
            role="switch"
            aria-checked={liveActive}
            aria-label={t("traffic.liveRefresh")}
            className={styles.liveSwitch}
            title={t(liveActive ? "traffic.disableLive" : "traffic.enableLive")}
            onClick={() => {
              if (!liveActive) live();
              else {
                setLiveEnabled(false);
                if (search.view !== "dns" && data) setFrozen(data);
              }
            }}
          >
            <span aria-hidden="true" className={styles.liveDot} />
            {t("common.live")}
          </Button>
          {!!(result.error || context.connectionError) && <Status value="stale" />}
        </div>
      </header>
      <nav className="viewTabs">
        {["overview", "connections", "dns"].map((view) => (
          <Link
            key={view}
            to="/traffic"
            search={{ ...search, view, target }}
            onClick={() => setFrozen(null)}
            aria-current={search.view === view ? "page" : undefined}
          >
            {t(`nav.${view}`)}
          </Link>
        ))}
      </nav>
      {search.view !== "overview" && filters}
      {search.view === "dns" ? (
        <DNSView target={filterTarget} live={liveActive} onPause={() => setLiveEnabled(false)} />
      ) : (
        <>
          <ErrorNotice
            error={result.error}
            retry={() => {
              void result.refetch();
            }}
          />
          {data?.anchor_expired && (
            <div className="toolbar dangerText">
              {t("traffic.expired")}
              <Button onClick={live}>{t("common.resume")}</Button>
            </div>
          )}
          <div className="splitView">
            <div className="primaryPane">
              {!data ? (
                <div className="loading">{t("common.loading")}</div>
              ) : search.view === "overview" ? (
                <Overview
                  data={data}
                  live={liveActive}
                  stale={!!result.error || !!context.connectionError}
                  onSelect={(flow) => {
                    setSelected(flow);
                  }}
                  onViewAll={() => {
                    setStatus("active-proxy");
                    setProtocol("");
                    setOutbound("");
                    setTarget("");
                    setRule("");
                    setSince("");
                    setUntil("");
                    setFrozen(null);
                    void navigate({
                      to: "/traffic",
                      search: {
                        ...search,
                        view: "connections",
                        target: "",
                        anchor: "",
                        path_ids: "",
                        flow_ids: "",
                        window_start: undefined,
                        window_end: undefined,
                      },
                    });
                  }}
                />
              ) : (
                <Connections
                  key={JSON.stringify(filter)}
                  data={data}
                  onFreeze={() => {
                    setLiveEnabled(false);
                    setFrozen(data);
                  }}
                  filter={filter}
                  onSelect={setSelected}
                  selected={selected?.id}
                />
              )}
            </div>
            {selected && <FlowInspector flow={selected} onClose={() => setSelected(null)} />}
          </div>
        </>
      )}
    </section>
  );
}
function Overview({
  data,
  live,
  stale,
  onSelect,
  onViewAll,
}: {
  data: Traffic;
  live: boolean;
  stale: boolean;
  onSelect: (flow: Flow) => void;
  onViewAll: () => void;
}) {
  const { t, i18n } = useTranslation();
  const { state, connectionError } = useConsole();
  const records = data.records.filter(
    (flow) =>
      flow.status === "active" &&
      flow.effective_outbound &&
      !["direct", "reject"].includes(flow.effective_outbound),
  );
  const running = state.data_state === "running";
  const cumulative = data.outbounds ?? [];
  const missing = running && data.proxy_active !== undefined && data.proxy_active > data.total;
  return (
    <>
      <div
        className={styles.cumulative}
        aria-label={t("traffic.cumulative")}
        title={
          data.started_at
            ? t("traffic.sinceEnabled", {
                time: new Date(data.started_at).toLocaleString(i18n.language),
              })
            : t("traffic.cumulative")
        }
      >
        <span>
          <strong>KONE</strong>{" "}
          <span className="mono">
            ↑ {formatBytes(data.totals.upload)} ↓ {formatBytes(data.totals.download)}
          </span>
        </span>
        {cumulative.map((entry) => (
          <span key={entry.other ? "other:" : `outbound:${entry.name}`}>
            {entry.other ? t("traffic.otherOutbounds") : <OutboundName name={entry.name} />}{" "}
            <span className="mono">
              ↑ {formatBytes(entry.upload)} ↓ {formatBytes(entry.download)}
            </span>
          </span>
        ))}
        {!cumulative.length && data.totals.bytes > 0 && (
          <span className="muted">{t("traffic.outboundsUnavailable")}</span>
        )}
      </div>
      <section className={styles.liveConnections} aria-label={t("traffic.liveConnections")}>
        <header className={styles.liveHeading}>
          <h2>
            {t("traffic.liveConnections")}{" "}
            <span className="muted">
              {running && !connectionError && !stale
                ? formatNumber(data.proxy_active ?? data.total)
                : running
                  ? "—"
                  : "0"}
            </span>
          </h2>
          <Button tone="quiet" onClick={onViewAll}>
            {t("traffic.viewAllConnections")}
          </Button>
        </header>
        <div className={styles.liveTable}>
          <table className="dataTable">
            <thead>
              <tr>
                {[
                  "common.target",
                  "traffic.sourceProcess",
                  "common.protocol",
                  "traffic.actual",
                  "traffic.transferred",
                ].map((key) => (
                  <th key={key}>{t(key)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {running &&
                records.map((flow) => (
                  <tr key={flow.id}>
                    <td>
                      <button className="textButton mono" onClick={() => onSelect(flow)}>
                        {flow.target || flow.destination}
                      </button>
                    </td>
                    <td>
                      <span>
                        {flow.process_name || <span className="mono">{flow.source}</span>}
                      </span>
                      {flow.process_name && <small className="mono muted">{flow.source}</small>}
                    </td>
                    <td className="mono">{flow.protocol.toUpperCase()}</td>
                    <td>
                      <OutboundName name={flow.effective_outbound} />
                    </td>
                    <td className="numeric mono">
                      ↑ {formatBytes(flow.upload)} ↓ {formatBytes(flow.download)}
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        {(!running || !records.length) && (
          <p className={styles.liveEmpty}>
            {t(
              !running
                ? "traffic.livePaused"
                : missing
                  ? "traffic.liveDetailsUnavailable"
                  : "traffic.noLiveProxy",
            )}
          </p>
        )}
        {missing && records.length > 0 && (
          <p className={styles.liveEmpty}>{t("traffic.liveTruncated")}</p>
        )}
      </section>
      <ConnectionHealth live={live} />
    </>
  );
}
function Connections({
  data,
  filter,
  onSelect,
  selected,
  onFreeze,
}: {
  data: Traffic;
  filter: TrafficFilter;
  onSelect: (flow: Flow) => void;
  selected?: string;
  onFreeze: () => void;
}) {
  const { t } = useTranslation();
  const [grouped, setGrouped] = useWorkspaceState("connections.grouped", false);
  const [expanded, setExpanded] = useWorkspaceState<Set<string>>("connections.expanded", new Set());
  const [paging, setPaging] = useWorkspaceState("connections.paging", { anchor: "", page: 0 });
  const page = paging.anchor === data.anchor ? paging.page : 0;
  function setPage(value: number) {
    onFreeze();
    setPaging({ anchor: data.anchor, page: value });
  }
  const [extra, setExtra] = useWorkspaceState<{
    anchor: string;
    flows: Flow[];
    cursor?: string;
  } | null>("connections.extra", null);
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const records = extra?.anchor === data.anchor ? [...data.records, ...extra.flows] : data.records;
  const groups = groupFlows(records);
  const count = grouped ? groups.length : records.length;
  const cursor = extra?.anchor === data.anchor ? extra.cursor : data.next_cursor;
  async function more() {
    onFreeze();
    setBusy(true);
    setError(null);
    try {
      const result = await api.flows({
        ...filter,
        anchor: data.anchor,
        cursor,
        limit: "200",
      });
      setExtra((previous) => ({
        anchor: data.anchor,
        flows: [...(previous?.anchor === data.anchor ? previous.flows : []), ...result.records],
        cursor: result.next_cursor,
      }));
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="toolbar">
        <Toggle
          checked={grouped}
          onChange={(value) => {
            setGrouped(value);
            setPage(0);
          }}
          label={t("traffic.group")}
        />
        <span className="spacer" />
        <small className="muted">{t("traffic.loadedOnly")}</small>
      </div>
      <ErrorNotice error={error} />
      <table className="dataTable">
        <thead>
          <tr>
            <th>{t("common.target")}</th>
            <th>{t("common.protocol")}</th>
            <th>{t("traffic.rule")}</th>
            <th>{t("traffic.actual")}</th>
            <th>{t("common.status")}</th>
            <th className="numeric">↑ / ↓</th>
            <th>{t("common.actions")}</th>
          </tr>
        </thead>
        <tbody>
          {grouped
            ? groups.slice(page * 50, (page + 1) * 50).map((group) => (
                <Fragment key={group.key}>
                  <tr className={styles.group}>
                    <td>
                      <button
                        className="textButton mono"
                        aria-expanded={expanded.has(group.key)}
                        onClick={() =>
                          setExpanded((previous) => {
                            return previous.has(group.key)
                              ? new Set<string>()
                              : new Set([group.key]);
                          })
                        }
                      >
                        {expanded.has(group.key) ? "−" : "+"} {group.target}
                      </button>
                    </td>
                    <td colSpan={3}>
                      {group.flows.length} {t("common.connections")}
                    </td>
                    <td>
                      {group.active} {t("traffic.active")} / {group.failed} {t("traffic.failed")}
                    </td>
                    <td className="numeric">
                      {formatBytes(group.upload)} / {formatBytes(group.download)}
                    </td>
                    <td aria-label={t("common.actions")} />
                  </tr>
                  {expanded.has(group.key) &&
                    group.flows
                      .slice(0, 50)
                      .map((flow) => (
                        <FlowRow
                          key={flow.id}
                          flow={flow}
                          onSelect={onSelect}
                          selected={selected === flow.id}
                        />
                      ))}
                  {expanded.has(group.key) && group.flows.length > 50 && (
                    <tr>
                      <td colSpan={7}>
                        <span className="muted">
                          {t("traffic.groupLimit", { count: group.flows.length })}
                        </span>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))
            : records
                .slice(page * 50, (page + 1) * 50)
                .map((flow) => (
                  <FlowRow
                    key={flow.id}
                    flow={flow}
                    onSelect={onSelect}
                    selected={selected === flow.id}
                  />
                ))}
        </tbody>
      </table>
      {!records.length && <Empty title={t("common.empty")} description={t("common.noMatches")} />}
      <div className="tableFoot">
        <span>
          {formatNumber(count)} {t(grouped ? "common.target" : "common.connections")}
        </span>
        <Button disabled={page === 0} onClick={() => setPage(page - 1)}>
          {t("common.previous")}
        </Button>
        <span>
          {page + 1} / {Math.max(1, Math.ceil(count / 50))}
        </span>
        <Button disabled={(page + 1) * 50 >= count} onClick={() => setPage(page + 1)}>
          {t("common.next")}
        </Button>
        {cursor && (
          <Button
            onClick={() => {
              void more();
            }}
            disabled={busy}
          >
            {t("traffic.loadMore")}
          </Button>
        )}
        {data.truncated && <span>{t("common.truncated")}</span>}
      </div>
    </>
  );
}
function FlowRow({
  flow,
  onSelect,
  selected,
}: {
  flow: Flow;
  onSelect: (flow: Flow) => void;
  selected: boolean;
}) {
  const actions = useTargetActions(flowTarget(flow), flow.protocol);
  return (
    <ContextActions actions={actions}>
      <tr data-selected={selected}>
        <td className="targetCell mono">
          <button className="textButton" onClick={() => onSelect(flow)}>
            {flow.domain || flow.target || flow.destination}
          </button>
        </td>
        <td className="mono muted">{flow.protocol.toUpperCase()}</td>
        <td>{flow.rule_name || "—"}</td>
        <td>
          <OutboundName name={flow.effective_outbound} />
        </td>
        <td>
          <Status value={flow.status} />
        </td>
        <td className="numeric nowrap">
          {formatBytes(flow.upload)} / {formatBytes(flow.download)}
        </td>
        <td>
          <ActionMenu actions={actions} />
        </td>
      </tr>
    </ContextActions>
  );
}
function FlowInspector({ flow, onClose }: { flow: Flow; onClose: () => void }) {
  const { t } = useTranslation();
  const actions = useTargetActions(flowTarget(flow), flow.protocol);
  const context = useConsole();
  const search = useSearch({ from: "/traffic" });
  const matchedRule = context.document?.config.rules.find((rule) => rule.id === flow.rule_id);
  return (
    <aside className="inspector" aria-label={t("common.openDetails")}>
      <header>
        <h2>{flow.domain || flow.target || flow.destination}</h2>
        <Button tone="quiet" onClick={onClose} aria-label={t("common.close")}>
          ×
        </Button>
      </header>
      <Status value={flow.status} />
      <div className="actions">
        <ActionMenu actions={actions}>{t("traffic.createRule")}</ActionMenu>
        <Button
          disabled={actions.find((action) => action.id === "diagnose")!.disabled}
          onClick={actions.find((action) => action.id === "diagnose")!.run}
        >
          {t("traffic.diagnose")}
        </Button>
        {flow.domain && (
          <Link to="/traffic" search={{ ...search, view: "dns", target: flow.domain }}>
            {t("nav.dns")}
          </Link>
        )}
        {matchedRule &&
          (matchedRule.type !== "FINAL" ||
            !context.document?.config.policy?.mode ||
            context.document.config.policy.mode === "custom") && (
            <Button disabled={!context.admin} onClick={() => context.setRuleDraft(matchedRule)}>
              {t("rules.editCurrent")}
            </Button>
          )}
      </div>
      <KeyValues
        entries={[
          [t("traffic.source"), flow.source],
          [t("traffic.destination"), flow.destination],
          [t("common.source"), flow.domain_source || t("common.unknown")],
          [t("diagnostics.stage"), t(`stage.${flow.stage}`, { defaultValue: t("common.unknown") })],
          [t("traffic.realIP"), flow.real_destination || t("common.unknown")],
          [t("traffic.fakeIP"), flow.fake_ip || "—"],
          [t("traffic.process"), flow.process_name || t("common.unknown")],
          [t("traffic.rule"), flow.rule_name],
          [
            t("traffic.rulePool"),
            flow.decision_pool ? t(`policy.pool.${flow.decision_pool}`) : t("policy.legacyOrder"),
          ],
          [
            t("traffic.ruleEvidence"),
            flow.decision_evidence ? t(`policy.evidence.${flow.decision_evidence}`) : "—",
          ],
          [t("traffic.authorizedTargets"), flow.authorized_candidates?.join(", ") || "—"],
          [t("traffic.expected"), <OutboundName key="expected" name={flow.expected_outbound} />],
          [t("traffic.actual"), <OutboundName key="actual" name={flow.effective_outbound} />],
          [t("common.version"), `v${flow.config_version}`],
          [t("common.upload"), formatBytes(flow.upload)],
          [t("common.download"), formatBytes(flow.download)],
          [t("traffic.started"), timestamp(flow.started_at)],
          [t("traffic.ended"), timestamp(flow.ended_at)],
        ]}
      />
      <Details value={flow} />
    </aside>
  );
}
function DNSView({
  target,
  live,
  onPause,
}: {
  target: string;
  live: boolean;
  onPause: () => void;
}) {
  const { t } = useTranslation();
  const [type, setType] = useWorkspaceState("dns.type", "");
  const [selected, setSelected] = useWorkspaceState<DNSQuery | null>("dns.selected", null);
  const [page, setPage] = useWorkspaceState("dns.page", 0);
  const data = useQuery({
    queryKey: ["dns"],
    queryFn: ({ signal }) => api.dns(signal),
    refetchInterval: live ? 1500 : false,
    refetchOnWindowFocus: live,
    refetchOnReconnect: live,
  });
  const [expanded, setExpanded] = useWorkspaceState<string[]>("dns.expanded", []);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [live]);
  const rows = useMemo(
    () =>
      groupBusinessDNSQueries(
        (data.data?.queries ?? []).filter(
          (event) =>
            event.name.toLowerCase().includes(target.toLowerCase()) &&
            (!type || event.type === type),
        ),
      ),
    [data.data?.queries, target, type],
  );
  const currentPage = Math.min(page, Math.max(0, Math.ceil(rows.length / 50) - 1));
  function movePage(next: number) {
    onPause();
    setPage(next);
  }
  return (
    <>
      <div className="toolbar">
        <select
          aria-label={t("dns.type")}
          value={type}
          onChange={(event) => {
            setType(event.target.value);
            setPage(0);
          }}
        >
          <option value="">
            {t("dns.type")}: {t("common.all")}
          </option>
          {["A", "AAAA", "HTTPS", "CNAME", "PTR"].map((value) => (
            <option key={value}>{value}</option>
          ))}
        </select>
        <span className="spacer" />
        <Link to="/settings" search={{ section: "resolvers" }}>
          {t("dns.configure")}
        </Link>
      </div>
      <ErrorNotice error={data.error} />
      <div className="splitView">
        <div className="primaryPane">
          <table className="dataTable">
            <thead>
              <tr>
                <th aria-sort="ascending">{t("dns.query")}</th>
                <DNSHeaders />
              </tr>
            </thead>
            <tbody>
              {rows.slice(currentPage * 50, (currentPage + 1) * 50).map(({ name, history }) => (
                <DNSDomainRow
                  key={name}
                  name={name}
                  history={history}
                  now={now}
                  expanded={expanded.includes(name)}
                  onToggle={() =>
                    setExpanded(
                      expanded.includes(name)
                        ? expanded.filter((item) => item !== name)
                        : [...expanded, name],
                    )
                  }
                  onSelect={setSelected}
                />
              ))}
            </tbody>
          </table>
          {!rows.length && <Empty title={t("common.empty")} description={t("dns.noQueries")} />}
          <div className="tableFoot">
            <span>{t("dns.domainCount", { count: rows.length })}</span>
            <Button disabled={currentPage === 0} onClick={() => movePage(currentPage - 1)}>
              {t("common.previous")}
            </Button>
            <span className="mono">
              {currentPage + 1} / {Math.max(1, Math.ceil(rows.length / 50))}
            </span>
            <Button
              disabled={(currentPage + 1) * 50 >= rows.length}
              onClick={() => movePage(currentPage + 1)}
            >
              {t("common.next")}
            </Button>
          </div>
          <div className="surface">
            <Details value={data.data?.status} />
          </div>
        </div>
        {selected && <DNSInspector event={selected} onClose={() => setSelected(null)} />}
      </div>
    </>
  );
}
function DNSHeaders() {
  const { t } = useTranslation();
  return (
    <>
      {[
        "dns.age",
        "dns.type",
        "dns.answers",
        "dns.resolverCache",
        "dns.latency",
        "common.actions",
      ].map((key) => (
        <th key={key}>{t(key)}</th>
      ))}
    </>
  );
}
function DNSDomainRow({
  name,
  history,
  now,
  expanded,
  onToggle,
  onSelect,
}: {
  name: string;
  history: DNSQuery[];
  now: number;
  expanded: boolean;
  onToggle: () => void;
  onSelect: (event: DNSQuery) => void;
}) {
  const event = history[0]!;
  const actions = useTargetActions(name);
  const { t } = useTranslation();
  return (
    <>
      <ContextActions actions={actions}>
        <tr data-selected={expanded}>
          <td className="mono">
            <button
              className={`textButton ${styles.dnsQuery}`}
              onClick={onToggle}
              aria-expanded={expanded}
              aria-controls={`dns-history-${name}`}
            >
              <span aria-hidden="true">{expanded ? "▾" : "▸"}</span>
              {name}
              <span
                className={styles.dnsCount}
                title={t("dns.historyCount", { count: history.length })}
              >
                {history.length}
              </span>
            </button>
          </td>
          <DNSCells event={event} now={now} />
          <td>
            <ActionMenu actions={actions} />
          </td>
        </tr>
      </ContextActions>
      {expanded && (
        <tr className={styles.dnsExpanded}>
          <td colSpan={7}>
            <DNSHistory name={name} history={history} now={now} onSelect={onSelect} />
          </td>
        </tr>
      )}
    </>
  );
}
function DNSHistory({
  name,
  history,
  now,
  onSelect,
}: {
  name: string;
  history: DNSQuery[];
  now: number;
  onSelect: (event: DNSQuery) => void;
}) {
  const { t } = useTranslation();
  const [page, setPage] = useState(0);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(history.length / 50) - 1));
  return (
    <div className={styles.dnsHistory} id={`dns-history-${name}`}>
      <div className={styles.dnsHistoryHeading}>
        <strong>{t("dns.historyCount", { count: history.length })}</strong>
        <span>{t("dns.historyHint")}</span>
      </div>
      <div className={styles.dnsHistoryScroll}>
        <table className="dataTable" aria-label={t("dns.historyFor", { name })}>
          <thead>
            <tr>
              <DNSHeaders />
            </tr>
          </thead>
          <tbody>
            {history.slice(currentPage * 50, (currentPage + 1) * 50).map((event) => (
              <tr key={event.id}>
                <DNSCells event={event} now={now} />
                <td>
                  <Button tone="quiet" onClick={() => onSelect(event)}>
                    {t("common.details")}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {history.length > 50 && (
        <div className="tableFoot">
          <Button disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>
            {t("common.previous")}
          </Button>
          <span className="mono">
            {currentPage + 1} / {Math.ceil(history.length / 50)}
          </span>
          <Button
            disabled={(currentPage + 1) * 50 >= history.length}
            onClick={() => setPage(currentPage + 1)}
          >
            {t("common.next")}
          </Button>
        </div>
      )}
    </div>
  );
}
function DNSCells({ event, now }: { event: DNSQuery; now: number }) {
  const { t } = useTranslation();
  const answers = dnsAnswerLines(event);
  const failed =
    !!event.error || !["NOERROR", "SUCCESS", "ANSWERED"].includes(event.status.toUpperCase());
  const real =
    event.virtual_addresses?.length && event.answers?.length ? event.real_addresses : undefined;
  return (
    <>
      <td className="mono muted nowrap" title={timestamp(event.time)}>
        {dnsQueryAge(event.time, now)}
      </td>
      <td className="mono">{event.type}</td>
      <td className={styles.dnsAnswers}>
        {failed && (
          <div className={styles.dnsFailure} title={event.error}>
            {event.status || t("common.failed")}
            {event.error && <span className={styles.dnsError}>{event.error}</span>}
          </div>
        )}
        {answers.length > 0 ? (
          <div className="mono" title={answers.join("\n")}>
            {answers.slice(0, 2).map((answer, index) => (
              <div className={styles.dnsAnswer} key={index}>
                {answer}
              </div>
            ))}
            {answers.length > 2 && <span className="muted">+{answers.length - 2}</span>}
          </div>
        ) : (
          !failed && !event.answers_truncated && <span className="muted">{t("dns.noAnswers")}</span>
        )}
        {!!real?.length && (
          <div className={`mono ${styles.dnsSecondary}`} title={real.join(", ")}>
            {t("traffic.realIP")}: {real.join(", ")}
          </div>
        )}
        {event.answers_truncated && <span className="muted">{t("common.truncated")}</span>}
      </td>
      <td>
        <div className="mono">{event.upstream || "—"}</div>
        <div className={styles.dnsSecondary}>
          {t(`dns.cache.${event.cache}`, { defaultValue: event.cache || "—" })}
        </div>
      </td>
      <td className="numeric nowrap">{formatNumber(event.duration_ms, 2)} ms</td>
    </>
  );
}
function DNSInspector({ event, onClose }: { event: DNSQuery; onClose: () => void }) {
  const { t } = useTranslation();
  const actions = useTargetActions(event.name);
  return (
    <aside className="inspector">
      <header>
        <h2>{event.name}</h2>
        <Button tone="quiet" onClick={onClose} aria-label={t("common.close")}>
          ×
        </Button>
      </header>
      <p className="inlineNote">{t("dns.ruleHint")}</p>
      <ActionMenu actions={actions}>{t("traffic.createRule")}</ActionMenu>
      <KeyValues
        entries={[
          [t("dns.type"), event.type],
          [t("dns.responseCode"), event.status],
          [
            t("dns.answers"),
            <span key="answers" className={`mono ${styles.dnsRawAnswers}`}>
              {event.answers?.join("\n") ||
                dnsAnswerLines(event).join("\n") ||
                t(event.answers_truncated ? "common.truncated" : "dns.noAnswers")}
            </span>,
          ],
          [t("dns.resolver"), event.upstream || "—"],
          [t("settings.interface"), event.resolver_interface || "—"],
          [t("traffic.realIP"), event.real_addresses?.join(", ") || "—"],
          [t("traffic.fakeIP"), event.virtual_addresses?.join(", ") || "—"],
          [t("common.version"), event.version],
          [t("common.time"), timestamp(event.time)],
        ]}
      />
      <Details value={event} />
    </aside>
  );
}
