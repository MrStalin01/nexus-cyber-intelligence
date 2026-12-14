import { useEffect, type ReactNode } from "react";
import { X } from "lucide-react";

export default function Modal({ title, onClose, children, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/70 p-6 backdrop-blur-sm" onMouseDown={onClose}>
      <div role="dialog" aria-modal="true" className={`panel mt-[8vh] w-full ${wide ? "max-w-4xl" : "max-w-2xl"} p-5 shadow-2xl`} onMouseDown={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between gap-4">
          <h2 className="text-base font-semibold">{title}</h2>
          <button className="text-muted hover:text-text" onClick={onClose} aria-label="Cerrar"><X className="size-4" /></button>
        </div>
        {children}
      </div>
    </div>
  );
}
