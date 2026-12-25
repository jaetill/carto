// request-guard.mjs — who may talk to the local API.
//
// The server only listens on 127.0.0.1, but every web page open in the browser
// can reach that address too. Without this check any site could read the
// engagement data (and, through /exec, run commands).

const LOCAL = new Set(['localhost', '127.0.0.1']);

function isLocal(value) {
  try {
    return LOCAL.has(new URL(value).hostname);
  } catch {
    return false;
  }
}

/** True for the Carto UI and for local command-line tools, false for other sites. */
export function requestAllowed(headers) {
  // A site can point its own name at 127.0.0.1 (DNS rebinding). The browser then
  // sends no Origin on a GET, but Host still carries that name.
  if (!isLocal(`http://${headers.host}`)) return false;
  // Command-line tools send no Origin.
  return headers.origin === undefined || isLocal(headers.origin);
}
