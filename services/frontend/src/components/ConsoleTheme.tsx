import { createContext, useContext, useLayoutEffect, useState, type ReactNode } from 'react'
import { Moon, Sun } from 'lucide-react'

type Theme='light'|'dark'
const preferenceKey='zerohackvpn.console-theme.v1'
const Context=createContext<{theme:Theme;setTheme:(theme:Theme)=>void}|null>(null)

function initialTheme():Theme {
  try { return localStorage.getItem(preferenceKey)==='dark' ? 'dark' : 'light' }
  catch { return 'light' }
}

export function ConsoleThemeProvider({children}:{children:ReactNode}) {
  const [theme,setTheme]=useState<Theme>(initialTheme)
  useLayoutEffect(()=>{
    document.documentElement.dataset.consoleTheme=theme
    try { localStorage.setItem(preferenceKey,theme) } catch { /* Switching still works without storage. */ }
    return ()=>{delete document.documentElement.dataset.consoleTheme}
  },[theme])
  return <Context.Provider value={{theme,setTheme}}>{children}</Context.Provider>
}

export function ConsoleThemeToggle() {
  const context=useContext(Context)
  if (!context) return null
  return <div className="vx-theme-toggle inline-flex shrink-0 items-center gap-0.5 rounded-md border border-edge bg-raise p-0.5" role="group" aria-label="Dashboard appearance">
    {(['light','dark'] as const).map(theme=>{
      const selected=context.theme===theme, Icon=theme==='light' ? Sun : Moon
      return <button key={theme} type="button" aria-label={`${theme==='light' ? 'Light' : 'Dark'} theme`} aria-pressed={selected}
        onClick={()=>context.setTheme(theme)}
        className={`inline-flex items-center gap-1 rounded px-1.5 py-1 font-mono text-[11px] transition ${selected ? 'bg-action text-white' : 'text-dim hover:bg-panel hover:text-ink'}`}>
        <Icon size={12} aria-hidden="true" />{theme==='light' ? 'Light' : 'Dark'}
      </button>
    })}
  </div>
}
