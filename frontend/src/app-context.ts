import { createContext } from 'react'
import type { Domain } from './api'

// The app-state context lives in its own module (not state.tsx) on purpose.
// Vite/React Fast Refresh cannot preserve a context's identity across an HMR
// update of a module that exports both the provider component and hooks. When
// `createContext` sat in state.tsx, editing that file minted a fresh `Ctx`
// while the already-mounted <AppProvider> still held the old one, so `useApp`
// read null and threw "useApp must be used within AppProvider" until a full
// reload. Keeping the context object here — a module that essentially never
// changes — makes its identity stable across edits to state.tsx.

export interface AppState {
  domains: Domain[]
  loading: boolean
  selectedId: number | null
  selected: Domain | null
  select: (id: number | null) => void
  refreshDomains: () => Promise<void>
}

export const AppCtx = createContext<AppState | null>(null)
