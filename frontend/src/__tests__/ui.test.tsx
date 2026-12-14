import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { NAV } from "@/components/nav";
import { IntegrationBadge, StateBadge } from "@/components/ui";

describe("navegación", () => {
  it("respeta el orden y las 13 secciones del requisito", () => {
    expect(NAV.map((n) => n.label)).toEqual([
      "Dashboard", "OSINT", "IP Intelligence", "Network Scanner", "Web Security", "Threat Intelligence",
      "Geo Intelligence", "DNS & Domains", "File Forensics", "Utilities", "Tool Manager", "Reports", "Settings",
    ]);
  });
});

describe("insignias de estado", () => {
  it("muestra estados reales en español", () => {
    render(<><StateBadge state="not_installed" /><StateBadge state="available" /><IntegrationBadge status="planned" /></>);
    expect(screen.getByText("No instalado")).toBeTruthy();
    expect(screen.getByText("Disponible")).toBeTruthy();
    expect(screen.getByText("Integración pendiente")).toBeTruthy();
  });
});
