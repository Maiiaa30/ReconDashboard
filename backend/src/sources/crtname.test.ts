import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../util/http', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../util/http')>()
  return { ...actual, getText: vi.fn() }
})

import { getText } from '../util/http'
import { crtNameSubdomains } from './crtname'

const mockGetText = vi.mocked(getText)

describe('crtNameSubdomains', () => {
  beforeEach(() => mockGetText.mockReset())

  it('parses the newline-delimited host list and keeps only in-scope hosts', async () => {
    mockGetText.mockResolvedValue(
      'example.com\nwww.example.com\napi.example.com\nWWW.EXAMPLE.COM\nevil.com\nnot-a-host\n',
    )
    const hosts = await crtNameSubdomains('example.com')
    expect(hosts).toContain('example.com')
    expect(hosts).toContain('www.example.com')
    expect(hosts).toContain('api.example.com')
    // out-of-scope apex dropped
    expect(hosts).not.toContain('evil.com')
    // case-folded duplicate not double-counted
    expect(hosts.filter((h) => h === 'www.example.com')).toHaveLength(1)
  })

  it('queries the apex endpoint', async () => {
    mockGetText.mockResolvedValue('example.com\n')
    await crtNameSubdomains('example.com')
    expect(mockGetText).toHaveBeenCalledWith(
      'https://crt.name/v1/search?apex=example.com',
      expect.objectContaining({ accept: 'text/plain' }),
    )
  })

  it('treats an HTML error page (200) as a failure, not an empty result', async () => {
    mockGetText.mockResolvedValue('<html><body>error</body></html>')
    await expect(crtNameSubdomains('example.com')).rejects.toThrow(/non-plaintext/)
  })
})
