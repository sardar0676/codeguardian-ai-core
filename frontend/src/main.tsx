import { createRoot } from "react-dom/client";
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { History as HistoryIcon, LayoutDashboard, ShieldCheck, Upload } from "lucide-react";
import { Dashboard, History, NewScan, Results } from "./pages";
import "./index.css";

const nav = [["/", "Dashboard", LayoutDashboard], ["/new", "New Scan", Upload], ["/history", "History", HistoryIcon]] as const;

createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: 1 } } })}>
    <BrowserRouter>
      <div className="min-h-screen md:flex">
        <nav className="flex flex-wrap gap-2 bg-[#111827] p-4 md:w-56 md:flex-col">
          <p className="flex items-center gap-2 font-bold"><ShieldCheck className="text-cyan-400" />CodeGuardian</p>
          {nav.map(([to, label, Icon]) => <NavLink key={to} to={to} end className={({ isActive }) => `flex items-center gap-2 rounded-lg px-3 py-2 ${isActive ? "bg-indigo-500" : "text-slate-400"}`}><Icon size={18} />{label}</NavLink>)}
        </nav>
        <main className="min-w-0 flex-1 p-4 md:p-8">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/new" element={<NewScan />} />
            <Route path="/history" element={<History />} />
            <Route path="/scans/:id" element={<Results />} />
            <Route path="/scans/:id/findings/:n" element={<Results />} />
            <Route path="*" element={<p>Page not found.</p>} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  </QueryClientProvider>,
);
