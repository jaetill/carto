export const DEBUG_MODE = false;

// Single-user local tool (see ADR-0002). The server-backed build talks to the
// local carto API. Override the URL with VITE_LOCAL_API — e.g. to bind to a LAN
// address for a standalone-network demo.
export const API_BASE = import.meta.env.VITE_LOCAL_API || 'http://127.0.0.1:8787';
