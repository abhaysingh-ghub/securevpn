import { ShieldCheck } from 'lucide-react'

export function AuthLoadingScreen() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-base px-6">
      <div className="text-center">
        <div className="mx-auto mb-5 flex h-14 w-14 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-accent">
          <ShieldCheck
            size={28}
            aria-hidden="true"
          />
        </div>

        <p className="font-mono text-xs tracking-[0.08em] text-accent">
          Validating secure session
          <span className="text-mute">
            {' ... '}
          </span>
        </p>
      </div>
    </main>
  )
}
