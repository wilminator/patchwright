// Shared TanStack Query hooks for lists that several pages need.
// Query keys are arrays starting with the resource name, so invalidating
// ["servers"] refreshes every server query at once.

import { useQuery } from "@tanstack/react-query";
import { api, qs } from "./client";
import type { Artifact, ArtifactGroup, Credential, CredentialRotation, Group, List, Server } from "./types";

export function useServers(filters: Record<string, string | boolean> = {}) {
  return useQuery({
    queryKey: ["servers", filters],
    queryFn: async () => (await api.get<List<Server>>(`/servers${qs(filters)}`)).items ?? [],
  });
}

export function useCredentials(enabled = true) {
  return useQuery({
    queryKey: ["credentials"],
    queryFn: async () => (await api.get<List<Credential>>("/credentials")).items ?? [],
    enabled,
  });
}

export function useCredentialRotations(enabled = true) {
  return useQuery({
    queryKey: ["credential-rotation"],
    queryFn: async () => (await api.get<List<CredentialRotation>>("/credential-rotation")).items ?? [],
    enabled,
  });
}

export function useGroups() {
  return useQuery({
    queryKey: ["groups"],
    queryFn: async () => (await api.get<List<Group>>("/groups")).items ?? [],
  });
}

/** id -> name lookup, for showing server names in job and audit tables. */
export function useServerNames(): Map<number, string> {
  const q = useServers();
  return new Map((q.data ?? []).map((s) => [s.id, s.name]));
}

/**
 * Every artifact version, newest first within a name. The API groups
 * versions by name (GET /artifacts returns ArtifactGroup items); most
 * screens want the flat list.
 */
export function useArtifacts(enabled = true) {
  return useQuery({
    queryKey: ["artifacts"],
    queryFn: async (): Promise<Artifact[]> =>
      ((await api.get<List<ArtifactGroup>>("/artifacts")).items ?? []).flatMap((g) => g.versions ?? []),
    enabled,
  });
}
