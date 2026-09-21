import { getText, HttpError } from '../util/http'
import { hostBelongsToDomain, normalizeHost } from '../util/validate'

// Passive subdomain discovery via crt.name — a certificate-transparency mirror
// that indexes the same CT logs as crt.sh but answers far more reliably (crt.sh
// frequently 502s or serves an HTML "busy" 200). It is the HTTP API behind the
// `subfaster` tool; we query it directly, no binary needed.
//
// Response is plain text: one host per line (apex + discovered subdomains),
// e.g. GET https://crt.name/v1/search?apex=example.com -> "example.com\nwww.example.com\n..."
export async function crtNameSubdomains(domain: string, signal?: AbortSignal): Promise<string[]> {
  const url = `https://crt.name/v1/search?apex=${encodeURIComponent(domain)}`

  let text: string
  try {
    text = await getText(url, { timeoutMs: 25_000, accept: 'text/plain', signal })
  } catch (err) {
    if (err instanceof HttpError) throw new Error(`crt.name unavailable (HTTP ${err.status})`)
    const msg = err instanceof Error ? err.message : String(err)
    throw new Error(/abort/i.test(msg) ? 'crt.name timed out' : `crt.name error: ${msg}`)
  }

  // A healthy body is a newline-delimited host list. Guard against an HTML error
  // page slipping through with a 200 (mirror the crt.sh non-JSON handling).
  if (text.trimStart().startsWith('<')) throw new Error('crt.name returned a non-plaintext response')

  const hosts = new Set<string>()
  for (const line of text.split('\n')) {
    const host = normalizeHost(line)
    if (host && hostBelongsToDomain(host, domain)) hosts.add(host)
  }
  return [...hosts]
}
