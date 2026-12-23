// The signed-in shell: sidebar navigation plus the routed page.

import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useAuth } from "../auth";
import type { Role } from "../api/types";
import { SLOGAN } from "../brand";

interface NavItem {
  to: string;
  label: string;
  min?: Role; // hide links to admin-only pages from everyone else
  serviceAdmin?: boolean; // only for the service_admin role
}

const SECTIONS: { title: string; items: NavItem[] }[] = [
  {
    title: "Patching",
    items: [
      { to: "/servers", label: "Servers" },
      { to: "/dependencies", label: "Dependencies" },
      { to: "/jobs", label: "Jobs" },
      { to: "/deployments", label: "Deployments" },
      { to: "/baselines", label: "Baselines" },
      { to: "/schedules", label: "Schedules" },
    ],
  },
  {
    title: "Insight",
    items: [{ to: "/reports", label: "Reports" }],
  },
  {
    title: "Software",
    items: [
      { to: "/apps", label: "Third-party apps" },
      { to: "/discovery", label: "Discover apps" },
      { to: "/repositories", label: "Repositories" },
      { to: "/artifacts", label: "Artifacts" },
      { to: "/validation-scripts", label: "Validation scripts" },
    ],
  },
  {
    title: "Administration",
    items: [
      { to: "/agents", label: "Agents" },
      { to: "/import", label: "Import servers", min: "admin" },
      { to: "/credentials", label: "Credentials", min: "admin" },
      { to: "/ssh-certificates", label: "SSH certificates", min: "admin" },
      { to: "/snapshot-providers", label: "Snapshot providers", min: "admin" },
      { to: "/groups", label: "Groups" },
      { to: "/users", label: "Users", min: "admin" },
      { to: "/role-mappings", label: "Role mappings", min: "admin" },
      { to: "/settings", label: "Settings" },
      { to: "/service-accounts", label: "Service accounts", serviceAdmin: true },
      { to: "/audit", label: "Audit log", min: "admin" },
    ],
  },
];

export default function Layout() {
  const { user, can, isServiceAdmin } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();

  async function logout() {
    try {
      await api.post("/auth/logout");
    } finally {
      qc.clear(); // drop cached data from the old session
      navigate("/login");
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          Patchwright
          <div className="brand-slogan">{SLOGAN}</div>
        </div>
        <nav>
          {SECTIONS.map((sec) => {
            const items = sec.items.filter((i) => (!i.min || can(i.min)) && (!i.serviceAdmin || isServiceAdmin));
            if (items.length === 0) return null;
            return (
              <div key={sec.title} className="nav-section">
                <div className="nav-title">{sec.title}</div>
                {items.map((i) => (
                  <NavLink key={i.to} to={i.to} className="nav-link">
                    {i.label}
                  </NavLink>
                ))}
              </div>
            );
          })}
        </nav>
        <div className="sidebar-foot">
          <div className="who" title={user.email}>
            {user.display_name || user.username}
            <div className="muted small">{(user.roles ?? []).join(", ") || "group roles only"}</div>
          </div>
          <NavLink to="/my-sessions" className="small">
            My sessions
          </NavLink>
          <button className="btn btn-small" onClick={logout}>
            Sign out
          </button>
        </div>
      </aside>
      <main className="content">
        <Outlet />
        <footer className="app-footer muted small">
          Patchwright · <em>{SLOGAN}</em>
        </footer>
      </main>
    </div>
  );
}
