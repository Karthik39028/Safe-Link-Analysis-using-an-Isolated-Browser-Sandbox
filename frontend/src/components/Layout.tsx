import { NavLink, Outlet } from "react-router-dom";
import {
  History,
  Info,
  LayoutDashboard,
  SearchCode,
  ShieldCheck,
} from "lucide-react";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/scan", label: "URL Scanner", icon: SearchCode, end: false },
  { to: "/history", label: "Scan History", icon: History, end: false },
  { to: "/about", label: "About", icon: Info, end: false },
];

export function Layout() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="sticky top-0 z-20 border-b border-navy-800 bg-navy-900 text-white">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6 lg:px-8">
          <NavLink to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent/15 ring-1 ring-accent/40">
              <ShieldCheck className="h-5 w-5 text-accent" />
            </div>
            <div>
              <span className="text-base font-bold tracking-tight text-white">
                SafeScope
              </span>
              <span className="hidden text-xs text-slate-400 sm:block">
                Isolated Browser Link Analysis
              </span>
            </div>
          </NavLink>

          <nav className="flex items-center gap-1 sm:gap-2" aria-label="Primary navigation">
            {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  `inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-accent text-navy-950"
                      : "text-slate-300 hover:bg-navy-800 hover:text-white"
                  }`
                }
              >
                <Icon className="h-4 w-4" />
                <span className="hidden sm:inline">{label}</span>
              </NavLink>
            ))}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        <Outlet />
      </main>

      <footer className="border-t border-slate-200 bg-white py-5 text-center text-xs text-slate-500">
        SafeScope — Untrusted URLs are analyzed strictly inside disposable, egress-filtered browser containers. Missing evidence is never treated as proof of safety.
      </footer>
    </div>
  );
}
