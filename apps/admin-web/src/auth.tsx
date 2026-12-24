import { createContext, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, get, post } from "./api";

export type Me = {
  user: { id: string; email: string; display_name: string; roles: string[] };
  permissions: string[];
};

type AuthState = {
  me: Me | null;
  loading: boolean;
  can: (perm: string) => boolean;
  signIn: (email: string, password: string) => Promise<void>;
  signOut: () => Promise<void>;
};

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await get<Me>("/auth/me");
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
  });
  const value: AuthState = {
    me: q.data ?? null,
    loading: q.isLoading,
    // UI hiding is for usability only; the API enforces every permission.
    can: (perm) => !!q.data?.permissions.includes(perm),
    // Keep the ["me"] query in the cache: clearing it detaches the observer above, so the screen would not switch
    // until a reload. Drop every other query (another user's data) and set "me" from the response instead.
    signIn: async (email, password) => {
      const r = await post<Me & { csrf_token?: string }>("/auth/login", { email, password });
      qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "me" });
      qc.setQueryData<Me | null>(["me"], { user: r.user, permissions: r.permissions });
    },
    signOut: async () => {
      try {
        await post("/auth/logout");
      } finally {
        qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "me" });
        qc.setQueryData<Me | null>(["me"], null);
      }
    },
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("AuthProvider missing");
  return v;
}
