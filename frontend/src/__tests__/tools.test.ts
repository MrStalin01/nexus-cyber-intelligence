import { describe, expect, it } from "vitest";
import { analyzeUrl, base64ToBytes, bytesToHex, bytesToText, decodeJwt, fmtV6, generatePassword, hexToBytes, parseTimestamp, passwordEntropy, subnet, utf8ToBase64 } from "@/lib/tools";

describe("utilidades", () => {
  it("Base64 y hex con UTF-8", () => {
    expect(utf8ToBase64("año €")).toBe("YcOxbyDigqw=");
    expect(bytesToText(base64ToBytes("YcOxbyDigqw")).text).toBe("año €");
    expect(utf8ToBase64("??>", true)).toBe("Pz8-");
    expect(bytesToHex(hexToBytes("de:ad BE-ef"))).toBe("deadbeef");
    expect(() => hexToBytes("abc")).toThrow();
    expect(bytesToText(Uint8Array.from([0xff, 0x41])).binary).toBe(true);
  });
  it("subredes IPv4 e IPv6", () => {
    const s = subnet("192.168.1.77/26");
    expect([s.network, s.broadcast, s.mask, s.first, s.last, s.usable, s.kind]).toEqual(["192.168.1.64/26", "192.168.1.127", "255.255.255.192", "192.168.1.65", "192.168.1.126", 62n, "Privada (RFC 1918)"]);
    expect(subnet("10.0.0.1/31").usable).toBe(2n);
    expect(subnet("8.8.8.8").kind).toBe("Pública");
    const v6 = subnet("2001:db8:abcd:12::1/48");
    expect([v6.network, v6.last, v6.kind]).toEqual(["2001:db8:abcd::/48", "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", "Documentación (2001:db8::/32)"]);
    expect(subnet("fe80::1/64").kind).toContain("Enlace local");
    expect(fmtV6(1n)).toBe("::1");
    expect(() => subnet("300.1.1.1/24")).toThrow();
    expect(() => subnet("10.0.0.0/33")).toThrow();
  });
  it("JWT", () => {
    const tok = `${utf8ToBase64('{"alg":"none"}', true)}.${utf8ToBase64('{"sub":"ana","exp":1000}', true)}.`;
    const j = decodeJwt(tok, 2_000_000);
    expect(j.payload.sub).toBe("ana");
    expect(j.warnings.join(" ")).toMatch(/none.*Sin firma.*Caducado/);
    expect(() => decodeJwt("a.b")).toThrow();
  });
  it("contraseñas", () => {
    const pw = generatePassword(24, ["lower", "upper", "digits", "symbols"], true);
    expect(pw).toHaveLength(24);
    expect(/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)).toBe(true);
    expect(/[O0Il1|]/.test(pw)).toBe(false);
    expect(passwordEntropy("password").label).toBe("Muy débil");
    expect(passwordEntropy(pw).bits).toBeGreaterThan(140);
  });
  it("URL y timestamps", () => {
    const u = analyzeUrl("http://paypal.com@203.0.113.5:8080/login?next=https://otro.example/");
    const t = u.flags.map((f) => f.text).join(" ");
    expect(t).toMatch(/IP/); expect(t).toMatch(/usuario@/); expect(t).toMatch(/8080/); expect(t).toMatch(/redirección/);
    expect(parseTimestamp("1700000000").toISOString()).toBe("2023-11-14T22:13:20.000Z");
    expect(parseTimestamp("1700000000000").toISOString()).toBe("2023-11-14T22:13:20.000Z");
    expect(() => parseTimestamp("ayer")).toThrow();
  });
});
