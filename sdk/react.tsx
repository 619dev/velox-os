import {
  createContext,
  useContext,
  useEffect,
  useSyncExternalStore,
} from "react";
import type { Session } from "./core";
export const VeloxContext = createContext<Session | null>(null);
const empty = () => null;
const ignore = () => () => {};
export function useVelox() {
  const session = useContext(VeloxContext);
  return useSyncExternalStore(
    session?.subscribe ?? ignore,
    session?.snapshot ?? empty,
    empty
  );
}
export function useWindow() {
  const state = useVelox();
  if (!state) return null;
  const { width, height, safeArea, viewport, keyboard } = state;
  return { width, height, safeArea, viewport, keyboard };
}
export function useLifecycle() {
  const state = useVelox();
  return state && { visibility: state.visibility, focused: state.focused };
}
// Only repeatable reads belong in an effect. Mutations require user actions.
export function useQuery(
  query: (s: Session, signal: AbortSignal) => Promise<void>,
  onError: (error: unknown) => void
) {
  const session = useContext(VeloxContext);
  useEffect(() => {
    if (!session) return;
    const controller = new AbortController();
    void query(session, controller.signal).catch((e) => {
      if (!controller.signal.aborted) onError(e);
    });
    return () => controller.abort();
  }, [session, query, onError]);
}
