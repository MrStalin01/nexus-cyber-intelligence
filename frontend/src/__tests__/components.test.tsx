import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import { HBars, StackedBars } from "@/components/Charts";
import { PlanView } from "@/pages/ToolsPage";

interface Row { id: string; tool: string; status: string }
const rows: Row[] = Array.from({ length: 23 }, (_, i) => ({ id: `j${i}`, tool: i % 2 ? "nmap" : "photon", status: i % 3 ? "done" : "error" }));
const cols: Column<Row>[] = [{ key: "id", header: "ID" }, { key: "tool", header: "Herramienta" }, { key: "status", header: "Estado" }];
const filters: Filter<Row>[] = [{ key: "tool", label: "Herramienta", options: [{ value: "nmap", label: "nmap" }], match: (r, v) => r.tool === v }];

describe("DataTable", () => {
  it("pagina, filtra y busca", () => {
    render(<DataTable rows={rows} columns={cols} rowKey={(r) => r.id} filters={filters} pageSize={10} />);
    expect(screen.getByText("23 de 23")).toBeTruthy();
    expect(screen.getByText("Página 1 / 3")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Herramienta"), { target: { value: "nmap" } });
    expect(screen.getByText("11 de 23")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Buscar"), { target: { value: "j13" } });
    expect(screen.getByText("1 de 23")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Buscar"), { target: { value: "zzz" } });
    expect(screen.getByText("Sin resultados.")).toBeTruthy();
  });
});

describe("gráficos", () => {
  it("muestra leyenda y estado vacío sin inventar datos", () => {
    render(<StackedBars data={[{ date: "2026-12-01", a: 0 }, { date: "2026-12-02", a: 0 }]}
      series={[{ key: "a", label: "Serie A", color: "red" }, { key: "b", label: "Serie B", color: "blue" }]} />);
    expect(screen.getByText("Serie A")).toBeTruthy();
    expect(screen.getByText("Sin trabajos en el periodo.")).toBeTruthy();
  });
  it("barras horizontales con valores", () => {
    render(<HBars data={[{ label: "nmap", value: 4 }, { label: "photon", value: 1 }]} />);
    expect(screen.getByTitle("nmap: 4")).toBeTruthy();
  });
});

describe("plan de instalación", () => {
  it("muestra los comandos exactos antes de confirmar", () => {
    render(<PlanView busy={false} error={null} onCancel={() => {}} onConfirm={() => {}} plan={{ tool_id: "photon", op: "install", method: "venv-git",
      supported: true, reason: null, requires_root: false, packages: [], location: "tools/photon", plan_id: "x", notes: [],
      steps: [{ description: "Clonar", argv: ["git", "clone", "--depth", "1", "https://github.com/s0md3v/Photon"], cwd: null, internal: null, manual: false }] }} />);
    expect(screen.getByText(/git clone --depth 1/)).toBeTruthy();
    expect(screen.getByText("Confirmar y ejecutar")).toBeTruthy();
  });
});

describe("stripAnsi", () => {
  it("quita colores ANSI de la salida de herramientas", async () => {
    const { stripAnsi } = await import("@/components/JobViewer");
    expect(stripAnsi("\x1b[92m[+]\x1b[0m Internal: 3")).toBe("[+] Internal: 3");
  });
});
