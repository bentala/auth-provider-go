export type Branding = {
  logoUrl: string
  primaryHex: string
}

export type CreateRealmRequest = {
  key: string
  name: string
  logoUrl?: string
  primaryHex?: string
}

export async function fetchBranding(realmKey: string): Promise<Branding> {
  const res = await fetch(`/realms/${encodeURIComponent(realmKey)}/branding`)
  if (!res.ok) throw new Error('failed to load branding')
  return (await res.json()) as Branding
}

export async function createRealm(body: CreateRealmRequest): Promise<{ id: string; key: string; name: string }> {
  const res = await fetch('/admin/realms', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error('create realm failed')
  return (await res.json()) as { id: string; key: string; name: string }
}

