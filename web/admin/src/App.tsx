import { useMemo, useState } from 'react'
import { LoginPage } from './pages/Login'
import { AdminDashboard } from './pages/AdminDashboard'

export function App() {
  const [mode, setMode] = useState<'login' | 'dashboard'>('login')
  const [realmKey, setRealmKey] = useState<string>('master')

  const content = useMemo(() => {
    if (mode === 'login') {
      return (
        <LoginPage
          realmKey={realmKey}
          onRealmKeyChange={setRealmKey}
          onLogin={() => setMode('dashboard')}
        />
      )
    }
    return <AdminDashboard />
  }, [mode, realmKey])

  return <div className="min-h-full bg-slate-50">{content}</div>
}

