import { useEffect, useState, useRef, ReactNode, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutGrid,
  ShieldAlert,
  Globe2,
  Boxes,
  Building2,
  Network,
  Radio,
  History,
  ChartColumn,
  FileClock,
  ChevronDown,
  ChevronRight,
  ArrowRight,
  Search,
  Download,
  RefreshCw,
  Sparkles,
  TriangleAlert,
  ArrowUpRight,
  Layers3,
  Send,
  Menu,
  X,
  Check,
  Box,
  WalletCards,
  CreditCard,
  ArrowRightLeft,
  FileUp,
  LockKeyhole,
} from "lucide-react";
import {
  Finding,
  State,
  Answer,
  request,
  session,
  levels,
  palette,
  active,
} from "./model";
const pages = [
  ["Overview", LayoutGrid, "Exposure overview"],
  ["Findings", ShieldAlert, "Risk findings"],
  ["Assets", Globe2, "Asset inventory"],
  ["Components", Boxes, "Software inventory"],
  ["Suppliers", Building2, "Supplier intelligence"],
  ["Dependencies", Network, "Dependency map"],
  ["Signals", Radio, "Threat signals"],
  ["Changes", History, "Snapshot changes"],
  ["Evaluation", ChartColumn, "Model evaluation"],
  ["Audit trail", FileClock, "Audit trail"],
] as const;
const tag = (level: string) => (
  <span className={"tag " + level.split(" ")[0]}>
    <i />
    {level}
  </span>
);
type Row = { cells: ReactNode[]; open?: () => void };
function Table({ labels, rows }: { labels: string[]; rows: Row[] }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {labels.map((l) => (
              <th key={l}>{l}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ cells, open }, i) => (
            <tr
              key={i}
              tabIndex={open ? 0 : undefined}
              onKeyDown={(e) => e.key === "Enter" && open?.()}
              onClick={open}
            >
              {cells.map((c, j) => (
                <td key={j}>{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="empty">No records match this view.</p>}
    </div>
  );
}
function Panel({
  title,
  extra,
  children,
  cls = "",
}: {
  title: string;
  extra?: ReactNode;
  children: ReactNode;
  cls?: string;
}) {
  return (
    <article className={cls}>
      <div className="spread heading">
        <h2>{title}</h2>
        {extra}
      </div>
      {children}
    </article>
  );
}
function Drawer({
  close,
  name,
  children,
}: {
  close: () => void;
  name: string;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
  }, []);
  return (
    <dialog
      ref={dialog}
      onCancel={close}
      onClick={(e) => {
        if (e.clientX < e.currentTarget.getBoundingClientRect().left) close();
      }}
    >
      <div className="spread heading">
        <h2>{name}</h2>
        <button aria-label="Close panel" onClick={close}>
          <X />
        </button>
      </div>
      <div className="stack pad">{children}</div>
    </dialog>
  );
}
function Distribution({
  items,
  select,
}: {
  items: Finding[];
  select: (v: string) => void;
}) {
  let off = 0;
  const counts = levels.map((l) => items.filter((f) => f.level === l).length);
  return (
    <Panel cls="risk" title="Risk distribution" extra={<small>Active</small>}>
      <div className="dist">
        <div className="ring">
          <svg viewBox="0 0 160 160" fill="none">
            {counts.map((n, i) => {
              const start = off,
                span = (n / (items.length || 1)) * 100;
              off += span;
              return n > 0 ? (
                <circle
                  key={i}
                  cx="80"
                  cy="80"
                  r="68"
                  stroke={palette[i]}
                  strokeWidth={17}
                  pathLength={100}
                  strokeDasharray={Math.max(0.15, span - 0.7) + " 100"}
                  strokeDashoffset={-start}
                  transform="rotate(-90 80 80)"
                  onClick={() => select(levels[i])}
                />
              ) : null;
            })}
          </svg>
          <div>
            <b>{items.length}</b>
            <small>Findings</small>
          </div>
        </div>
        <div className="legend">
          {levels.map((l, i) => (
            <button key={l} onClick={() => select(l)}>
              <i style={{ background: palette[i] }} />
              {l}
              <b>{counts[i]}</b>
            </button>
          ))}
        </div>
      </div>
    </Panel>
  );
}
function Graph({
  f,
  show,
  expand,
  large,
}: {
  f?: Finding;
  show: (s: string) => void;
  expand: () => void;
  large: boolean;
}) {
  if (!f)
    return (
      <Panel title="Dependency map">
        <p className="empty">No findings in this snapshot.</p>
      </Panel>
    );
  const n = f.services.length;
  return (
    <Panel
      title="Dependency map"
      cls="graph"
      extra={
        <button className="link" onClick={expand}>
          {large ? "Ask AI" : "Explore map"}
          <ArrowUpRight />
        </button>
      }
    >
      <div className="map">
        <svg
          viewBox="0 0 640 210"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <path d="M164 105H275" />
          {f.services.map((s, i) => (
            <path
              key={s}
              d={
                "M390 105 C460 105 445 " +
                (105 + (i - (n - 1) / 2) * 68) +
                " 505 " +
                (105 + (i - (n - 1) / 2) * 68)
              }
            />
          ))}
        </svg>
        <button className="node" onClick={() => show(f.vendor)}>
          <span className="tile violet">
            <Building2 />
          </span>
          <span>
            {f.vendor}
            <small>Supplier</small>
          </span>
        </button>
        <button className="node center" onClick={() => show(f.id)}>
          <span className="tile rose">
            <Box />
          </span>
          <span>
            {f.component}
            <small>Component</small>
          </span>
        </button>
        <div className="leaves">
          {f.services.map((s, i) => {
            const Icon =
              [WalletCards, CreditCard, ArrowRightLeft][i] || Layers3;
            return (
              <button
                key={s}
                className="node"
                onClick={() => show("service:" + s)}
              >
                <span className="tile">
                  <Icon />
                </span>
                <span>
                  {s}
                  <small>Service</small>
                </span>
              </button>
            );
          })}
        </div>
      </div>
      <footer className="spread">
        <div className="row">
          {tag(f.level)}
          <small>
            {f.id} · {f.relation}
          </small>
        </div>
        <button className="link" onClick={() => show(f.id)}>
          Evidence <ArrowRight />
        </button>
      </footer>
    </Panel>
  );
}
const line = (key: string, value: ReactNode) => (
  <div className="spread" key={key}>
    <small>{key}</small>
    <strong>{value}</strong>
  </div>
);
function App() {
  const [d, set] = useState<State>(),
    [page, P] = useState(0),
    [panel, D] = useState(""),
    [search, Q] = useState(""),
    [severity, S] = useState(""),
    [only, A] = useState(false),
    [menu, M] = useState(false),
    [focus, F] = useState(""),
    [error, E] = useState(""),
    [busy, B] = useState(false),
    [chat, C] = useState<{ q: string; a: Answer }[]>([]),
    [prompt, T] = useState(""),
    [lookup, L] = useState("");
  const latest = useRef(0);
  async function run(fn: () => Promise<void>) {
    E("");
    B(true);
    try {
      await fn();
    } catch (e) {
      E(e instanceof Error ? e.message : "Operation failed");
    } finally {
      B(false);
    }
  }
  useEffect(() => {
    run(async () => set(await session()));
  }, []);
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (
        e.key === "/" &&
        !panel &&
        !["INPUT", "TEXTAREA"].includes((e.target as HTMLElement).tagName)
      ) {
        e.preventDefault();
        show("Search");
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [panel]);
  function show(s: string) {
    if (s.startsWith("service:")) {
      go(2, s.slice(8));
      return;
    }
    E("");
    M(false);
    L("");
    D(s);
  }
  function go(p: number, query = "", sev = "", only = false) {
    P(p);
    Q(query);
    S(sev);
    A(only);
    show("");
    window.scrollTo(0, 0);
  }
  if (!d) return <div className="empty">{error || "Opening VEYRION…"}</div>;
  const state = d,
    viewer = d.role === "Viewer",
    fs = d.findings.filter(active),
    crit = fs.filter((f) => f.level === "Critical");
  const found = (id: string) => state.findings.find((x) => x.id === id),
    asset = d.assets.find((a) => a.id === panel),
    component = d.components.find((c) => c.id === panel);
  const f = found(panel),
    selected =
      (page === 5 ? found(focus) : fs.find((x) => x.id === focus)) ||
      fs[0] ||
      d.findings[0],
    sup = d.vendors[panel];
  function openPath(id: string) {
    F(id);
    go(5);
  }
  function openAsk(id = "") {
    T(id ? "Why is " + id + " a priority?" : "");
    show("Ask VEYRION");
  }
  async function ask(q: string) {
    if (!q.trim() || busy) return;
    const id = ++latest.current;
    await run(async () => {
      const a = await request<Answer>("assistant", {
        question: q,
        revision: state.revision,
      });
      if (id === latest.current) {
        C((prev) => [{ q, a }, ...prev].slice(0, 6));
        T("");
      }
    });
  }
  function write(op: string, payload: object, p = page) {
    run(async () => {
      const out = await request<State>(op, {
        revision: state.revision,
        ...payload,
      });
      set(out);
      C([]);
      latest.current++;
      F("");
      if (p === page) show("");
      else go(p);
    });
  }
  function replay(snapshot: number | string, scope = state.scope) {
    write(
      "refresh",
      { scope, source: "fixture", snapshot },
      snapshot === "failure" ? 0 : 7,
    );
  }
  function exportReport() {
    run(async () => {
      const out = await request<State>("export");
      if (out.revision !== state.revision) C([]);
      set(out);
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(out, null, 2)], { type: "application/json" }),
      );
      const a = document.createElement("a");
      a.href = url;
      a.download = "VEYRION-" + out.date + "-synthetic.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 3000);
    });
  }
  const match = (x: object) =>
    Object.values(x)
      .join(" ")
      .toLowerCase()
      .includes(search.toLowerCase().trim());
  function queue(items: Finding[], graph = false) {
    return (
      <Table
        labels={[
          "Finding",
          "Priority",
          "Score",
          "Business service",
          "Supplier",
          "Status",
          "",
        ]}
        rows={items.map((x) => ({
          cells: [
            <div className="row">
              <span className="chip">{x.id}</span>
              <b>{x.component}</b>
            </div>,
            tag(x.level),
            <b>{x.rating}</b>,
            x.service,
            x.vendor,
            x.state,
            <ChevronRight />,
          ],
          open: () => (graph ? openPath(x.id) : show(x.id)),
        }))}
      />
    );
  }
  const map = (
    <Graph
      f={selected}
      large={page === 5}
      show={show}
      expand={() => (page === 5 ? openAsk(selected.id) : openPath(selected.id))}
    />
  );
  const filter = (
    <div className="filters row">
      <div className="field">
        <Search />
        <input
          aria-label="Filter"
          placeholder="Filter records…"
          value={search}
          onChange={(e) => Q(e.target.value)}
        />
      </div>
      {page === 1 && (
        <>
          <select
            aria-label="Severity"
            value={severity}
            onChange={(e) => S(e.target.value)}
          >
            <option value="">All priorities</option>
            {levels.map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
          <select
            aria-label="Activity"
            value={only ? "active" : "all"}
            onChange={(e) => A(e.target.value === "active")}
          >
            <option value="all">All statuses</option>
            <option value="active">Active only</option>
          </select>
        </>
      )}
    </div>
  );
  const heading = (name: string, n: number, cb: () => void) => (
    <button className="link" onClick={cb}>
      {name} {n || ""}
      <ArrowRight />
    </button>
  );
  const metrics = [
    [
      "Total assets",
      d.assets.length,
      new Set(d.assets.map((a) => a.service)).size + " business services",
      Globe2,
      "",
      () => go(2),
    ],
    [
      "Active findings",
      fs.length,
      fs.filter((f) => f.level === "Review").length + " need verification",
      ShieldAlert,
      "blue",
      () => go(1, "", "", true),
    ],
    [
      "Critical risks",
      crit.length,
      crit.filter((f) => f.override).length + " policy overrides",
      TriangleAlert,
      "rose",
      () => go(1, "", "Critical", true),
    ],
    [
      "Suppliers",
      d.analytics.suppliers.length,
      d.components.length + " components",
      Building2,
      "violet",
      () => go(4),
    ],
  ] as const;
  const title = pages[page][2];
  function content() {
    switch (page) {
      case 0:
        return (
          <>
            <div className="metrics">
              {metrics.map(([label, value, sub, Icon, cl, click]) => (
                <button key={label} onClick={click}>
                  <span className={"tile " + cl}>
                    <Icon />
                  </span>
                  <span>{label}</span>
                  <strong>{value}</strong>
                  <small>{sub}</small>
                </button>
              ))}
            </div>
            <div className="split">
              {map}
              <Distribution items={fs} select={(l) => go(1, "", l, true)} />
            </div>
            <Panel
              title="Priority queue"
              extra={heading("All findings", 0, () => go(1))}
            >
              {queue(fs.slice(0, 6))}
            </Panel>
          </>
        );
      case 1:
        return (
          <Panel title="Review queue">
            {filter}
            {queue(
              (only ? fs : state.findings).filter(
                (x) => match(x) && (!severity || x.level === severity),
              ),
            )}
          </Panel>
        );
      case 2:
        return (
          <Panel title="Authorized observations">
            {filter}
            <Table
              labels={[
                "Asset",
                "Hostname",
                "Interface",
                "Environment",
                "Model score",
                "Owner",
              ]}
              rows={state.assets
                .filter(match)
                .map((x) => ({
                  cells: [
                    x.id,
                    x.host,
                    x.kind,
                    x.env,
                    Math.round(x.confidence * 100) + "%",
                    x.owner,
                  ],
                  open: () => show(x.id),
                }))}
            />
          </Panel>
        );
      case 3:
        return (
          <Panel
            title="Software bill of materials"
            extra={
              !viewer && (
                <button className="link" onClick={() => show("Import SBOM")}>
                  <FileUp />
                  Import SBOM
                </button>
              )
            }
          >
            {filter}
            <Table
              labels={[
                "Component",
                "Release",
                "Relation",
                "Supplier",
                "Applicability",
                "License",
              ]}
              rows={state.components
                .filter(match)
                .map((x) => ({
                  cells: [
                    x.name,
                    x.version ?? "Unknown",
                    x.relation,
                    x.vendor,
                    x.status,
                    x.license,
                  ],
                  open: () => show(x.id),
                }))}
            />
          </Panel>
        );
      case 4:
        return (
          <Panel
            title="Downstream impact"
            extra={<small>Ranked by active critical findings</small>}
          >
            <Table
              labels={[
                "Supplier",
                "Services",
                "Active",
                "Critical",
                "Needs review",
                "",
              ]}
              rows={state.analytics.suppliers.map((x) => ({
                cells: [
                  <b>{x.vendor}</b>,
                  x.services,
                  x.active,
                  x.critical,
                  x.review,
                  <ChevronRight />,
                ],
                open: () => show(x.vendor),
              }))}
            />
          </Panel>
        );
      case 5:
        return (
          <>
            {map}
            <Panel title="Select a finding to trace its dependencies">
              {filter}
              {queue(state.findings.filter(match), true)}
            </Panel>
          </>
        );
      case 6:
        return (
          <>
            <Panel title="Simulated threat signals">
              <Table
                labels={[
                  "Source",
                  "Date",
                  "Supplier",
                  "Signal",
                  "Status",
                  "Confidence",
                ]}
                rows={state.signals.map((x) => ({
                  cells: [
                    x.source,
                    x.date,
                    x.vendor,
                    x.title,
                    x.status,
                    x.confidence,
                  ],
                  open: () => show(x.finding),
                }))}
              />
            </Panel>
            <Panel
              title="Advisory catalog"
              extra={
                !viewer && (
                  <button
                    className="link"
                    onClick={() => show("Import catalog")}
                  >
                    <FileUp />
                    Import catalog
                  </button>
                )
              }
            >
              <div className="stack pad">
                <p>
                  Import a KEV-style JSON file to summarize its timeline.
                  External entries stay separate from lab findings.
                </p>
                {state.catalog && (
                  <>
                    {line(
                      "Source",
                      state.catalog.sample
                        ? "Synthetic sample"
                        : "User-supplied · unverified",
                    )}
                    {line("Unique entries", state.catalog.count)}
                    {line("Latest addition", state.catalog.newest)}
                    {Object.entries(state.catalog.monthly).map(([m, n]) =>
                      line(m, n),
                    )}
                    <small>SHA-256 · {state.catalog.digest}</small>
                  </>
                )}
              </div>
            </Panel>
          </>
        );
      case 7:
        return (
          <>
            <Panel
              title="Replay history"
              extra={<small>Before overlays</small>}
            >
              <Table
                labels={["Snapshot", "Date", "Assets", "Findings", "Critical"]}
                rows={state.analytics.history.map((x, i) => ({
                  cells: [i + 1, x.date, x.assets, x.findings, x.critical],
                }))}
              />
            </Panel>
            <Panel title="Changes since the previous snapshot">
              <div className="pad stack">
                {line("New findings", state.analytics.new.join(", ") || "None")}
                {line(
                  "No longer observed",
                  state.analytics.absent.join(", ") || "None",
                )}
              </div>
              <Table
                labels={["Record", "Change", "Evidence"]}
                rows={state.changes.map((x) => ({
                  cells: [x.id, x.kind, x.detail],
                }))}
              />
            </Panel>
            {Object.keys(state.overlay).length > 0 && (
              <Panel title="Overlay vs original snapshot">
                <Table
                  labels={["Record", "Change", "Evidence"]}
                  rows={state.overlayChanges.map((x) => ({
                    cells: [x.id, x.kind, x.detail],
                  }))}
                />
              </Panel>
            )}
          </>
        );
      case 8:
        return (
          <>
            <Panel title="Environment classification">
              <Table
                labels={["Method", "Correct", "Deferred", "Recall"]}
                rows={Object.entries(state.metrics.environment).map(
                  ([k, x]) => ({
                    cells: [
                      k === "rules"
                        ? "Exact keywords"
                        : "Multinomial naive Bayes",
                      x.correct + " / " + x.total,
                      x.abstentions,
                      (x.recall * 100).toFixed(1) + "%",
                    ],
                  }),
                )}
              />
            </Panel>
            <Panel title="Advisory decisions">
              <Table
                labels={[
                  "Rules",
                  "True positives",
                  "False positives",
                  "Unknowns deferred",
                  "Precision",
                ]}
                rows={Object.entries(state.metrics.applicability).map(
                  ([k, x]) => ({
                    cells: [
                      k,
                      x.tp,
                      x.fp,
                      x.unknown_correct + " / 3",
                      x.precision * 100 + "%",
                    ],
                  }),
                )}
              />
            </Panel>
            <Panel title="Ingestion quality">
              <div className="stack pad">
                {line("Duplicate rows merged", state.ingestion.duplicates)}
                {line(
                  "Out-of-scope records rejected",
                  state.ingestion.excluded,
                )}
                {line(
                  "Attributed assets",
                  state.assets.filter((a) => a.owner !== "Unverified").length +
                    " / " +
                    state.assets.length,
                )}
                <p>
                  27 labeled phrases and 12 fictional advisory cases. Vocabulary
                  overlaps training. Unknown cases are excluded from binary
                  precision. Results apply to this demonstration only.
                </p>
              </div>
            </Panel>
          </>
        );
      default:
        return (
          <Panel
            title="Latest 100 events"
            extra={
              <button
                className="link"
                onClick={() =>
                  run(async () => set(await request<State>("state")))
                }
              >
                <RefreshCw />
                Refresh
              </button>
            }
          >
            {filter}
            <Table
              labels={["Time (UTC)", "Role", "Event", "Detail"]}
              rows={state.events
                .filter(match)
                .slice(0, 100)
                .map((x) => ({
                  cells: [
                    x.stamp.slice(0, 19).replace("T", " "),
                    x.role,
                    x.action,
                    <div className="wrap">{x.detail}</div>,
                  ],
                }))}
            />
          </Panel>
        );
    }
  }
  function upload(e: FormEvent<HTMLFormElement>, catalog: boolean) {
    e.preventDefault();
    const file = new FormData(e.currentTarget).get("file") as File;
    run(async () => {
      if (!file.size || file.size > (catalog ? 8000000 : 250000))
        throw Error("Check file size");
      const document = JSON.parse(await file.text());
      const out = await request<State>(catalog ? "catalog" : "import", {
        revision: state.revision,
        document,
        ...(catalog ? {} : { source: "fixture", scope: state.scope }),
      });
      set(out);
      F("");
      C([]);
      latest.current++;
      go(catalog ? 6 : 7);
    });
  }
  function drawer() {
    if (f)
      return (
        <>
          <div className="spread">
            <h1>{f.component}</h1>
            {tag(f.level)}
          </div>
          {line("Team", f.owner)}
          {line("Status", f.state)}
          <div className="note">{f.reason}</div>
          <div className="spread">
            <h2>Risk score</h2>
            <h2>{f.rating} / 100</h2>
          </div>
          {Object.entries(f.parts).map(([k, n]) => {
            const limit = (
              {
                Severity: 25,
                Likelihood: 20,
                Exposure: 20,
                Business: 25,
                Dependency: 10,
              } as Record<string, number>
            )[k];
            return (
              <div key={k}>
                {line(k, n === null ? "Unknown" : n + " / " + limit)}
                <div className="track">
                  <div style={{ width: (100 * (n || 0)) / limit + "%" }} />
                </div>
              </div>
            );
          })}
          <small>
            Policy VR-1.0 · Bands start at 35, 60 and 80. Missing evidence
            triggers review.
          </small>
          <div className="row">
            <button className="btn" onClick={() => openPath(f.id)}>
              <Network />
              Trace path
            </button>
            <button className="primary btn" onClick={() => openAsk(f.id)}>
              <Sparkles />
              Explain finding
            </button>
          </div>
          <h3>Evidence</h3>
          {f.refs.map((r, i) => (
            <button
              className="pick"
              key={r}
              onClick={() =>
                i < 2
                  ? show(i === 0 ? f.asset : "C" + f.id.slice(1))
                  : i === 3
                    ? go(6)
                    : show("C" + f.id.slice(1))
              }
            >
              {r} · {["Asset", "Release", "Lab advisory", "Signal"][i]}
              <ChevronRight />
            </button>
          ))}
          <small>Evidence key · {f.proof}</small>
          <h3>Suggested next step</h3>
          <p>{f.action}</p>
          {f.next.length > 0 && (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                write("review", {
                  id: f.id,
                  proof: f.proof,
                  ...Object.fromEntries(new FormData(e.currentTarget)),
                });
              }}
            >
              <select name="state" aria-label="Stage">
                {f.next.map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
              <select aria-label="Owner" name="owner" defaultValue={f.owner}>
                {state.teams.map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
              <textarea
                name="reason"
                required
                minLength={5}
                maxLength={300}
                placeholder="Review reason · synthetic data only"
              />
              <button disabled={busy} className="primary btn">
                <Check />
                Save review
              </button>
            </form>
          )}
        </>
      );
    if (asset)
      return (
        <>
          <h2>{asset.host}</h2>
          {line("Source", asset.source)}
          {line("Evidence", asset.evidence)}
          {line("Service", asset.service)}
          {line("Supplier", asset.vendor)}
          {line("Owner", asset.owner)}
          {line("Hosting", asset.hosting)}
          {line("Interface", asset.kind + " " + asset.api)}
          {line("Authentication", asset.auth)}
          {line("Lab address", asset.ip)}
          {line("Certificate", asset.certificate)}
          <div className="note">
            {asset.env} · {(asset.confidence * 100).toFixed(1)}% uncalibrated
            model score from “{asset.labels}”.
          </div>
          <small>SHA-256 · {asset.hash}</small>
          <h3>Software</h3>
          {state.components
            .filter((c) => c.asset === asset.id)
            .map((c) => (
              <button key={c.id} className="pick" onClick={() => show(c.id)}>
                {c.name}
                <ChevronRight />
              </button>
            ))}
        </>
      );
    if (component)
      return (
        <>
          <h1>{component.name}</h1>
          {line("Release", component.version || "Unknown")}
          {line("Supplier", component.vendor)}
          {line("Services", component.services.join(", "))}
          {line("Dependency", component.relation)}
          {line("Backport", component.patched ? "Recorded" : "None recorded")}
          {line("Prerequisite", component.prerequisite ? "Met" : "Absent")}
          {line("License", component.license)}
          <div className="note">
            {component.status} · Simulated advisory covers release 2.1.
          </div>
          <button className="pick" onClick={() => show(component.asset)}>
            View asset {component.asset}
            <ArrowRight />
          </button>
          {found("F" + panel.slice(1)) && (
            <button
              className="btn primary"
              onClick={() => show("F" + panel.slice(1))}
            >
              View finding
            </button>
          )}
        </>
      );
    if (sup)
      return (
        <>
          <h3>Dependent services</h3>
          <p>{sup.join(", ")}</p>
          {heading("View components", 0, () => go(3, panel))}
          <h3>Related findings</h3>
          {state.findings
            .filter((x) => x.vendor === panel)
            .map((x) => (
              <button key={x.id} className="pick" onClick={() => show(x.id)}>
                {x.id} · {x.component}
                {tag(x.level)}
              </button>
            ))}
        </>
      );
    if (panel === "Search") {
      const choices = [
        ...state.findings.map((x) => [x.id, x.component + " · " + x.service]),
        ...state.assets.map((x) => [x.id, x.host]),
        ...state.components.map((x) => [x.id, x.name]),
        ...Object.keys(state.vendors).map((x) => [x, "Supplier"]),
      ];
      return (
        <>
          <input
            autoFocus
            placeholder="Search by name, service or ID"
            value={lookup}
            onChange={(e) => L(e.target.value)}
          />
          {choices
            .filter((x) =>
              x.join(" ").toLowerCase().includes(lookup.toLowerCase()),
            )
            .slice(0, 18)
            .map(([id, t]) => (
              <button key={id} className="pick" onClick={() => show(id)}>
                {id} · {t}
                <ChevronRight />
              </button>
            ))}
        </>
      );
    }
    if (panel === "Replay data")
      return (
        <>
          <p>
            Replay a fixed lab snapshot. This clears software overlays and
            retains reviews for identical evidence.
          </p>
          {[
            "Baseline inventory",
            "Payments supplier change",
            "Ledger 14 release change",
          ].map((t, i) => (
            <button
              key={t}
              className="pick"
              disabled={viewer || busy}
              onClick={() => replay(i + 1)}
            >
              0{i + 1} · {t}
              <ChevronRight />
            </button>
          ))}
          <h3>Resilience checks</h3>
          <button
            className="btn"
            disabled={viewer || busy}
            onClick={() => replay("failure")}
          >
            Simulate feed failure
          </button>
          <button
            className="btn"
            disabled={viewer || busy}
            onClick={() => replay(3, "outside.invalid")}
          >
            <LockKeyhole />
            Test unauthorized scope
          </button>
          <small>
            Local fixtures only. These checks do not contact external services.
          </small>
        </>
      );
    if (panel.startsWith("Import"))
      return (
        <form
          className="stack"
          onSubmit={(e) => upload(e, panel === "Import catalog")}
        >
          <p>
            {panel === "Import catalog"
              ? "Choose a KEV-style JSON file up to 8 MB. Only aggregate counts, dates and digest are saved."
              : "Use a lab CycloneDX 1.5 or SPDX 2.3 JSON file from samples. Maximum 250 KB."}
          </p>
          <input
            name="file"
            aria-label="Select JSON file"
            type="file"
            accept=".json"
            required
          />
          <button className="btn primary" disabled={busy}>
            Import file
          </button>
        </form>
      );
    if (panel === "Demo access")
      return (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const form = new FormData(e.currentTarget);
            run(async () => {
              set(
                await session(
                  String(form.get("role")),
                  String(form.get("pin")),
                ),
              );
              C([]);
              go(0);
            });
          }}
        >
          <p>
            Single-user simulation. Approval requires the temporary code shown
            in your terminal.
          </p>
          <select aria-label="Role" name="role" defaultValue={state.role}>
            {["Analyst", "Viewer", "Approver"].map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
          <input name="pin" placeholder="Approver code" type="password" />
          <button disabled={busy} className="btn primary">
            Switch role
          </button>
          {line("Storage", state.storage)}
          {line("Model mode", state.provider)}
          {line("Workspace revision", state.revision)}
        </form>
      );
    return (
      <>
        <p>
          Ask about one or two findings. Finding summaries use verified replay
          fields. General answers use local templates.
        </p>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            ask(prompt);
          }}
        >
          <textarea
            autoFocus
            value={prompt}
            required
            maxLength={300}
            onChange={(e) => T(e.target.value)}
            placeholder="Compare F-014 and F-031"
          />
          <button className="btn primary" disabled={busy}>
            <Send />
            {busy ? "Checking evidence…" : "Ask about this snapshot"}
          </button>
        </form>
        {!chat.length &&
          [
            "Why is F-014 critical?",
            "Compare F-014 and F-031",
            "Which vendor has the widest impact?",
            "Which findings need review?",
            "What changed since the last snapshot?",
          ].map((q) => (
            <button className="pick" key={q} onClick={() => ask(q)}>
              {q}
              <ArrowRight />
            </button>
          ))}
        {chat
          .filter((x) => x.a.revision === state.revision)
          .map(({ q, a }, i) => (
            <div className="stack chat" key={i}>
              <b>{q}</b>
              <div className="note">{a.answer}</div>
              <div className="row">
                {a.refs.map((r) => (
                  <button
                    key={r}
                    className="link"
                    onClick={() =>
                      found(r)
                        ? show(r)
                        : go(
                            (
                              { Vendors: 4, Signals: 6, Changes: 7 } as Record<
                                string,
                                number
                              >
                            )[r],
                          )
                    }
                  >
                    {r}
                    <ArrowUpRight />
                  </button>
                ))}
              </div>
              {a.cards?.map((c) => (
                <small key={c.id}>
                  {c.id} · {c.sources.join(" · ")}
                </small>
              ))}
              <small>
                {a.mode} · {a.trace.join(" → ")}
              </small>
            </div>
          ))}
      </>
    );
  }
  const err = error && (
    <div role="alert" className="warn">
      {error} <button onClick={() => location.reload()}>Reload</button>
    </div>
  );
  return (
    <>
      {menu && (
        <button
          aria-label="Dismiss navigation"
          className="scrim"
          onClick={() => M(false)}
        />
      )}
      <aside className={menu ? "show" : ""}>
        <div className="logo">
          <svg viewBox="0 0 40 36">
            <path fill="#65f3cf" d="M1 3H12L21 21L15 32Z" />
            <path fill="#22bc9e" d="M29 3H40L23 34H12Z" />
            <path fill="#fff" d="M16 3H25L20 12Z" />
          </svg>
          VEYRION
        </div>
        {pages.map(([name, Icon], i) => (
          <div key={name}>
            {[0, 2, 6].includes(i) && (
              <label>
                {i === 0 ? "Workspace" : i === 2 ? "Inventory" : "Monitoring"}
              </label>
            )}
            <button
              className={i === page ? "active" : ""}
              onClick={() => go(i)}
            >
              <Icon />
              {name}
              {i === 1 && <span className="badge">{fs.length}</span>}
            </button>
          </div>
        ))}
        <div className="push" />
        <button className="lab" onClick={() => show("Replay data")}>
          <div>
            <b>
              <i /> Synthetic lab
            </b>
            <small>
              {state.scope} · 0{state.snapshot} / 03
            </small>
          </div>
        </button>
        <button className="profile" onClick={() => show("Demo access")}>
          <span>AT</span>
          <div>
            Alen Thomas<small>{state.role} · Local</small>
          </div>
          <ChevronDown />
        </button>
      </aside>
      <main>
        <header className="spread">
          <div className="row">
            <button
              className="mobile"
              onClick={() => M(true)}
              aria-label="Open navigation"
            >
              <Menu />
            </button>
            <span className="crumb">
              Workspace <ChevronRight />
            </span>
            <b>{pages[page][0]}</b>
          </div>
          <div className="row">
            <button
              aria-label="Search"
              className="quick"
              onClick={() => show("Search")}
            >
              <Search />
              <span>Search inventory</span>
              <kbd>/</kbd>
            </button>
            <button onClick={() => openAsk()} className="ai">
              <Sparkles />
              Ask AI
            </button>
          </div>
        </header>
        <section>
          <div className="spread title">
            <div>
              <h1>{title}</h1>
              <p>
                Snapshot 0{state.snapshot} &nbsp; · &nbsp; {state.date} &nbsp; ·
                &nbsp; {state.scope}
              </p>
            </div>
            <div className="row">
              {!viewer && (
                <button onClick={() => show("Replay data")} className="btn">
                  <RefreshCw />
                  Replay data
                </button>
              )}
              <button onClick={exportReport} className="btn primary">
                <Download />
                Export report
              </button>
            </div>
          </div>
          {!panel && err}
          {state.stale && (
            <div className="warn">
              Feed unavailable. Showing the last successful snapshot. Reviews
              are paused until a successful replay.
            </div>
          )}
          {!!Object.keys(state.overlay).length && (
            <div className="note">
              Software overlay active. Replay a snapshot to reset it.
            </div>
          )}
          {content()}
        </section>
      </main>
      {panel && (
        <Drawer key={panel} close={() => show("")} name={panel}>
          {err}
          {drawer()}
        </Drawer>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
