import { useState } from 'react'
import { createRealm } from '../api'

export function AdminDashboard() {
  const [key, setKey] = useState('demo')
  const [name, setName] = useState('Demo Realm')
  const [result, setResult] = useState<string>('')
  const [error, setError] = useState<string>('')

  async function onCreateRealm() {
    setError('')
    setResult('')
    try {
      const res = await createRealm({ key, name })
      setResult(`Realm dibuat: ${res.key} (${res.id})`)
    } catch (e) {
      setError('Gagal membuat realm')
    }
  }

  return (
    <div className="mx-auto max-w-4xl px-6 py-8">
      <div className="flex items-center justify-between">
        <div>
          <div className="text-sm text-slate-500">IAM Admin Console</div>
          <div className="text-2xl font-semibold text-slate-900">Dashboard</div>
        </div>
        <a className="text-sm text-primary underline" href="/docs" target="_blank" rel="noreferrer">
          OpenAPI / Swagger
        </a>
      </div>

      <div className="mt-8 grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border bg-white p-6 shadow-sm">
          <div className="text-lg font-semibold text-slate-900">Buat Realm</div>
          <div className="mt-4 space-y-3">
            <input
              className="w-full rounded-lg border px-3 py-2 outline-none focus:ring-2 focus:ring-primary"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder="realm key"
            />
            <input
              className="w-full rounded-lg border px-3 py-2 outline-none focus:ring-2 focus:ring-primary"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="realm name"
            />
            <button
              className="w-full rounded-lg bg-primary px-4 py-2 text-white hover:opacity-90"
              onClick={onCreateRealm}
            >
              Create
            </button>
            {result ? <div className="rounded-lg bg-emerald-50 p-3 text-sm text-emerald-700">{result}</div> : null}
            {error ? <div className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</div> : null}
          </div>
        </div>

        <div className="rounded-2xl border bg-white p-6 shadow-sm">
          <div className="text-lg font-semibold text-slate-900">TODO</div>
          <ul className="mt-4 list-disc space-y-2 pl-5 text-sm text-slate-700">
            <li>CRUD Clients</li>
            <li>List Users</li>
            <li>Role mapping</li>
            <li>Admin auth + RBAC</li>
          </ul>
        </div>
      </div>
    </div>
  )
}

