import { useMemo, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Search } from "lucide-react";
import { Empty } from "@/components/ui";

export interface Column<T> {
  key: string; header: string; render?: (row: T) => ReactNode; value?: (row: T) => string | number | null;
  className?: string; sortable?: boolean;
}
export interface Filter<T> { key: string; label: string; options: { value: string; label: string }[]; match: (row: T, v: string) => boolean }

/* Tabla reutilizable con búsqueda de texto, filtros por desplegable, orden y paginación en cliente. */
export function DataTable<T>({ rows, columns, rowKey, filters = [], onRowClick, pageSize = 15, empty = "Sin resultados." }: {
  rows: T[]; columns: Column<T>[]; rowKey: (r: T) => string; filters?: Filter<T>[];
  onRowClick?: (r: T) => void; pageSize?: number; empty?: ReactNode;
}) {
  const [q, setQ] = useState("");
  const [fv, setFv] = useState<Record<string, string>>({});
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(null);
  const [page, setPage] = useState(0);

  const val = (c: Column<T>, r: T) => (c.value ? c.value(r) : (r as Record<string, unknown>)[c.key] as string | number | null);
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    let out = rows.filter((r) => filters.every((f) => !fv[f.key] || f.match(r, fv[f.key])));
    if (needle) out = out.filter((r) => columns.some((c) => String(val(c, r) ?? "").toLowerCase().includes(needle)));
    if (sort) {
      const c = columns.find((x) => x.key === sort.key);
      if (c) out = [...out].sort((a, b) => {
        const x = val(c, a) ?? "", y = val(c, b) ?? "";
        return (x < y ? -1 : x > y ? 1 : 0) * sort.dir;
      });
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, q, fv, sort, columns, filters]);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const cur = Math.min(page, pages - 1);
  const shown = filtered.slice(cur * pageSize, cur * pageSize + pageSize);

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <label className="relative">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-muted" />
          <input className="input w-56 pl-7" placeholder="Buscar…" value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} aria-label="Buscar" />
        </label>
        {filters.map((f) => (
          <select key={f.key} className="input w-auto" aria-label={f.label} value={fv[f.key] ?? ""}
            onChange={(e) => { setFv({ ...fv, [f.key]: e.target.value }); setPage(0); }}>
            <option value="">{f.label}: todos</option>
            {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        ))}
        <span className="ml-auto text-xs text-muted">{filtered.length} de {rows.length}</span>
      </div>
      {shown.length === 0 ? <Empty>{empty}</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted">
              <tr>
                {columns.map((c) => (
                  <th key={c.key} className={`py-2 pr-4 ${c.className ?? ""}`}>
                    {c.sortable === false ? c.header : (
                      <button className="inline-flex items-center gap-1 uppercase hover:text-text" onClick={() =>
                        setSort(sort?.key === c.key ? (sort.dir === 1 ? { key: c.key, dir: -1 } : null) : { key: c.key, dir: 1 })}>
                        {c.header}
                        {sort?.key === c.key && (sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
                      </button>
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {shown.map((r) => (
                <tr key={rowKey(r)} onClick={onRowClick ? () => onRowClick(r) : undefined}
                  className={onRowClick ? "cursor-pointer hover:bg-panel-2" : undefined}>
                  {columns.map((c) => <td key={c.key} className={`py-2 pr-4 ${c.className ?? ""}`}>{c.render ? c.render(r) : String(val(c, r) ?? "—")}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {pages > 1 && (
        <div className="mt-3 flex items-center justify-end gap-2 text-xs">
          <button className="btn btn-ghost" disabled={cur === 0} onClick={() => setPage(cur - 1)}>Anterior</button>
          <span className="text-muted">Página {cur + 1} / {pages}</span>
          <button className="btn btn-ghost" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)}>Siguiente</button>
        </div>
      )}
    </div>
  );
}
