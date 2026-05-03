import { useEffect, useState } from 'react'
import { fetchBranding } from '../api'

export function LoginPage(props: {
  realmKey: string
  onRealmKeyChange: (v: string) => void
  onLogin: () => void
}) {
  const [logoUrl, setLogoUrl] = useState<string>('')
  const [primaryHex, setPrimaryHex] = useState<string>('#2563eb')
  const [error, setError] = useState<string>('')

  useEffect(() => {
    let alive = true
    setError('')
    fetchBranding(props.realmKey)
      .then((b) => {
        if (!alive) return
        setLogoUrl(b.logoUrl || '')
        setPrimaryHex(b.primaryHex || '#2563eb')
        document.documentElement.style.setProperty('--primary', b.primaryHex || '#2563eb')
      })
      .catch(() => {
        if (!alive) return
        setLogoUrl('')
        setPrimaryHex('#2563eb')
        document.documentElement.style.setProperty('--primary', '#2563eb')
        setError('Realm tidak ditemukan atau backend belum jalan.')
      })
    return () => {
      alive = false
    }
  }, [props.realmKey])

  return (
    <div className="mx-auto flex min-h-full max-w-md flex-col justify-center px-6 py-10">
      <div className="rounded-2xl border bg-white p-6 shadow-sm">
        <div className="flex items-center gap-3">
          {logoUrl ? (
            <img src={logoUrl} alt="logo" className="h-10 w-10 rounded object-contain" />
          ) : (
            <div className="h-10 w-10 rounded bg-primary" />
          )}
          <div>
            <div className="text-sm text-slate-500">Login Admin</div>
            <div className="text-lg font-semibold text-slate-900">{props.realmKey}</div>
          </div>
        </div>

        <div className="mt-6 space-y-3">
          <label className="block text-sm font-medium text-slate-700">Realm Key</label>
          <input
            className="w-full rounded-lg border px-3 py-2 outline-none focus:ring-2 focus:ring-primary"
            value={props.realmKey}
            onChange={(e) => props.onRealmKeyChange(e.target.value)}
            placeholder="master"
          />
          <div className="text-xs text-slate-500">Primary color: {primaryHex}</div>
        </div>

        {error ? <div className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</div> : null}

        <button
          className="mt-6 w-full rounded-lg bg-primary px-4 py-2 text-white hover:opacity-90"
          onClick={props.onLogin}
        >
          Masuk
        </button>
        <div className="mt-3 text-xs text-slate-500">
          Ini skeleton UI. Untuk security admin, tambahkan autentikasi admin + RBAC.
        </div>
      </div>
    </div>
  )
}

