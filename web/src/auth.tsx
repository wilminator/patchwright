// Who is signed in, and what they're allowed to do.
//
// The server is the real gatekeeper; these checks only hide or disable
// buttons the user can't use so the UI doesn't offer actions that will 403.

import { createContext, useContext, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Navigate, useLocation } from "react-router-dom";
import { api } from "./api/client";
import type { Role, User } from "./api/types";

const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3, service_admin: 0 };

export interface Permissions {
  user: User;
  /** True for the service_admin role, which manages service accounts. */
  isServiceAdmin: boolean;
  /** True if the user holds `min` (or higher) globally. */
  can(min: Role): boolean;
  /**
   * True if the user holds `min` globally, or through a group-scoped role on
   * any of the given groups (e.g. "operator on group web-prod" may scan
   * servers in web-prod).
   */
  canOn(min: Role, groupIds: number[] | null | undefined): boolean;
}

export function permissionsFor(user: User): Permissions {
  const globalRank = Math.max(0, ...(user.roles ?? []).map((r) => RANK[r] ?? 0));
  const can = (min: Role) => globalRank >= RANK[min];
  return {
    user,
    isServiceAdmin: (user.roles ?? []).includes("service_admin"),
    can,
    canOn(min, groupIds) {
      if (can(min)) return true;
      const ids = new Set(groupIds ?? []);
      return (user.group_roles ?? []).some(
        (b) => b.group_id !== null && ids.has(b.group_id) && RANK[b.role] >= RANK[min],
      );
    },
  };
}

const AuthContext = createContext<Permissions | null>(null);

export function useMeQuery() {
  return useQuery({
    queryKey: ["me"],
    queryFn: () => api.get<User>("/auth/me"),
    retry: false,
    staleTime: 60_000,
  });
}

/** Wraps signed-in pages: shows a spinner, or sends you to /login. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const me = useMeQuery();
  const loc = useLocation();
  if (me.isPending) return <div className="page-loading">Loading…</div>;
  if (me.isError || !me.data) {
    const returnTo = encodeURIComponent(loc.pathname + loc.search);
    return <Navigate to={`/login?return_to=${returnTo}`} replace />;
  }
  return <AuthContext.Provider value={permissionsFor(me.data)}>{children}</AuthContext.Provider>;
}

export function useAuth(): Permissions {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth used outside RequireAuth");
  return ctx;
}
